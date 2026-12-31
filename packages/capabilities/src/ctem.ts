// Continuous Threat Exposure Management (CTEM) blast-radius and crown-jewel
// risk prioritization engine.
//
// Computes deterministic 0-100 composite risk scores for open findings by
// combining severity, attack-path reachability to crown-jewel data stores
// (graph targets, DSPM PII/financial/credentials, cloud crown jewels, critical
// services), internet & production deployment exposure, CISA KEV/EPSS intel,
// secret exposure, PQC harvest-now-decrypt-later risk, and remediation SLA
// breach status. Results are persisted in `ctem_risk_scores`.

import {
  FINDING_SOURCES,
  FINDING_STATUSES,
  PanoptesError,
  SEVERITIES,
  type CtemRiskScore,
  type FindingSource,
  type FindingStatus,
  type ReachabilityStatus,
  type Severity,
  ctemRiskScoreFromRow,
  ctemRiskScoreSchema,
  extractFindingReachability,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { evaluateFindingSla, loadEffectiveSlaMap } from './compliance-v2.js';
import {
  cursorSchema,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import { isLive } from './fleet-shared.js';
import {
  GRAPH_EDGE_KINDS,
  GRAPH_NODE_KINDS,
  type ChainFinding,
  type GraphEdgeInput,
  type GraphNodeInput,
  type TargetValue,
} from './graph/model.js';
import { computeBlastRadius, type FindingBlastRadius } from './graph/paths.js';
import { reachabilityRiskAdjustment } from './risk-score.js';

const BASE_SEVERITY_SCORE: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 45,
  high: 32,
  medium: 20,
  low: 10,
  info: 4,
});

const SECRET_PREFIXES = [
  'gitleaks:',
  'kingfisher:',
  'trivy_secret:',
  'history:',
  'dspm:exposed_credentials',
  'dspm:plaintext_credentials',
] as const;

export interface CtemScoreInputs {
  readonly severity: Severity;
  readonly source: FindingSource;
  readonly rule_id: string;
  readonly internet_exposed: boolean;
  readonly live_in_prod: boolean;
  readonly staging_only: boolean;
  readonly authenticated_exposure: boolean;
  readonly direct_crown_jewel: boolean;
  readonly blast_radius_nodes: number;
  readonly reachable_crown_jewels: number;
  readonly kev: boolean;
  readonly malicious_package: boolean;
  readonly epss: number | null;
  readonly sla_breached: boolean;
  readonly sla_at_risk: boolean;
  readonly pqc_deprecated: boolean;
  readonly pqc_vulnerable_2030: boolean;
  readonly reachability?: ReachabilityStatus | null;
}

export interface ComputedCtemScore {
  readonly composite_score: number;
  readonly blast_radius_nodes: number;
  readonly reachable_crown_jewels: number;
  readonly crown_jewel_weight: number;
  readonly exposure_multiplier: number;
  readonly factors: Record<string, unknown>;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

/** Deterministic 0-100 CTEM composite risk score matching the Wave 2 blueprint formula. */
export function computeCtemScore(input: CtemScoreInputs): ComputedCtemScore {
  const base = BASE_SEVERITY_SCORE[input.severity];

  const totalJewels = input.reachable_crown_jewels + (input.direct_crown_jewel ? 1 : 0);
  const rawCrownWeight =
    1 + Math.min(0.75, input.reachable_crown_jewels * 0.25) + (input.direct_crown_jewel ? 0.25 : 0);
  const crownJewelWeight = round2(Math.min(2.0, Math.max(1.0, rawCrownWeight)));

  let exposureMultiplier = 1.0;
  if (input.internet_exposed && input.live_in_prod) {
    exposureMultiplier = 1.75;
  } else if (input.internet_exposed || input.live_in_prod) {
    exposureMultiplier = 1.5;
  } else if (input.authenticated_exposure || input.staging_only) {
    exposureMultiplier = 1.25;
  }

  const kevBonus = input.kev || input.malicious_package ? 15 : 0;
  const clampedEpss =
    input.epss !== null && Number.isFinite(input.epss) ? Math.min(1, Math.max(0, input.epss)) : 0;
  const epssBonus = round2(clampedEpss * 10);
  const blastRadiusBonus = round2(Math.min(15, Math.max(0, input.blast_radius_nodes) * 1.5));

  const lowerRule = input.rule_id.toLowerCase();
  const isSecret = SECRET_PREFIXES.some((prefix) => lowerRule.startsWith(prefix));
  const secretBonus = isSecret ? 8 : 0;

  const isPqc =
    input.source === 'pqc' || lowerRule.startsWith('pqc:') || lowerRule.startsWith('pqc_tls:');
  const pqcHarvestBonus =
    isPqc || input.pqc_deprecated || input.pqc_vulnerable_2030
      ? input.pqc_deprecated
        ? 6
        : input.internet_exposed || totalJewels > 0
          ? 5
          : 3
      : 0;

  const slaBreachBonus = input.sla_breached ? 10 : input.sla_at_risk ? 4 : 0;
  const reachabilityAdj = reachabilityRiskAdjustment(input.reachability, {
    inKev: input.kev,
    maliciousPackage: input.malicious_package,
  });
  const reachabilityDelta = reachabilityAdj?.delta ?? 0;

  const rawScore =
    base * crownJewelWeight * exposureMultiplier +
    kevBonus +
    epssBonus +
    blastRadiusBonus +
    secretBonus +
    pqcHarvestBonus +
    slaBreachBonus +
    reachabilityDelta;
  const compositeScore = round2(Math.min(100, Math.max(0, rawScore)));

  return {
    composite_score: compositeScore,
    blast_radius_nodes: Math.max(0, Math.trunc(input.blast_radius_nodes)),
    reachable_crown_jewels: Math.max(0, Math.trunc(totalJewels)),
    crown_jewel_weight: crownJewelWeight,
    exposure_multiplier: exposureMultiplier,
    factors: {
      base_severity_score: base,
      crown_jewel_weight: crownJewelWeight,
      exposure_multiplier: exposureMultiplier,
      kev_bonus: kevBonus,
      epss_bonus: epssBonus,
      blast_radius_bonus: blastRadiusBonus,
      secret_bonus: secretBonus,
      pqc_harvest_bonus: pqcHarvestBonus,
      sla_breach_bonus: slaBreachBonus,
      reachability_status: reachabilityAdj?.status ?? null,
      reachability_delta: reachabilityDelta,
      reachability_reason: reachabilityAdj?.reason ?? null,
      internet_exposed: input.internet_exposed,
      live_in_prod: input.live_in_prod,
      direct_crown_jewel: input.direct_crown_jewel,
      is_secret: isSecret,
      is_pqc: isPqc,
      sla_breached: input.sla_breached,
      sla_at_risk: input.sla_at_risk,
    },
  };
}

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function parseEpss(evidence: Record<string, unknown>): number | null {
  const raw = evidence.epss ?? evidence.epss_score;
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
  if (typeof raw === 'string') {
    const n = Number(raw);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function isMaliciousAdvisory(ruleId: string, evidence: Record<string, unknown>): boolean {
  if (ruleId.startsWith('MAL-')) return true;
  const aliases = Array.isArray(evidence.aliases) ? evidence.aliases : [];
  return aliases.some((a) => typeof a === 'string' && a.startsWith('MAL-'));
}

const nodeKindSet = new Set<string>(GRAPH_NODE_KINDS);
const edgeKindSet = new Set<string>(GRAPH_EDGE_KINDS);
const targetValueSchema = z.object({ value: z.number(), reason: z.string() });

interface FindingForCtemRow {
  id: string;
  asset_id: string;
  asset_key: string;
  asset_kind: string;
  parent_key: string | null;
  source: FindingSource;
  rule_id: string;
  severity: Severity;
  status: FindingStatus;
  title: string;
  first_seen_at: Date;
  location: Record<string, unknown> | null;
  evidence: Record<string, unknown> | null;
  seen_on: Record<string, unknown> | null;
}

/** One statement for each finding is a round trip each, which can outlast the caller's deadline. */
const SCORES_PER_STATEMENT = 1_000;

export const ctemRecompute = defineCapability({
  name: 'ctem.recompute',
  title: 'Recompute CTEM blast-radius risk scores',
  description:
    'Deterministically recomputes CTEM composite risk scores, downstream blast-radius node counts, crown-jewel reachability, exposure multipliers, and SLA breach flags across open findings and persists them in ctem_risk_scores.',
  scope: 'admin',
  write: true,
  input: z.strictObject({
    include_resolved: z.boolean().default(false),
  }),
  output: z.object({
    computed_at: z.date(),
    scored: z.int().min(0),
    critical_priority: z.int().min(0),
    high_priority: z.int().min(0),
    sla_breached: z.int().min(0),
    crown_jewel_exposed: z.int().min(0),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const slaMap = await loadEffectiveSlaMap(db, null);

    const [
      findingRows,
      graphNodeRows,
      graphEdgeRows,
      markRows,
      dspmRows,
      cloudResourceRows,
      criticalServiceRepos,
      deployedRows,
      pqcAssetRows,
      openChainRows,
    ] = await Promise.all([
      db<FindingForCtemRow[]>`
        select f.id, f.asset_id, a.key as asset_key, a.kind as asset_kind,
               parent.key as parent_key, f.source, f.rule_id, f.severity, f.status,
               f.title, f.first_seen_at, f.location, f.evidence, f.seen_on
        from findings f
        join assets a on a.id = f.asset_id
        left join assets parent on parent.id = a.parent_id
        where ${
          input.include_resolved
            ? db`true`
            : db`f.status in ('open', 'triaged', 'awaiting_promotion', 'accepted_risk')`
        }`,
      db<
        {
          id: string;
          kind: string;
          key: string;
          natural_key: string;
          label: string;
          repo: string;
          branch: string;
          attrs: Record<string, unknown>;
        }[]
      >`
        select id, kind, key, natural_key, label, repo, branch, attrs
        from graph_nodes
        where gone_at is null`,
      db<
        {
          id: string;
          kind: string;
          from_node: string;
          to_node: string;
          strength: string;
          inferred: boolean;
          evidence: Record<string, unknown>;
          attrs: Record<string, unknown>;
          repo: string;
          branch: string;
        }[]
      >`
        select id, kind, from_node, to_node, strength::text, inferred, evidence, attrs, repo, branch
        from graph_edges
        where gone_at is null`,
      db<{ natural_key: string; target: boolean; reason: string }[]>`
        select natural_key, target, reason from graph_target_marks`,
      db<
        {
          asset_id: string | null;
          repo_name: string | null;
          resource_key: string;
          data_class: string;
          exposure: string;
        }[]
      >`
        select dc.asset_id, r.name as repo_name, dc.resource_key, dc.data_class, dc.exposure
        from data_classifications dc
        left join repos r on r.id = dc.repo_id
        where dc.data_class in ('pii', 'financial', 'credentials')`,
      db<
        {
          asset_id: string | null;
          name: string;
          exposure: string;
          crown_jewel: boolean;
        }[]
      >`
        select asset_id, name, exposure, crown_jewel
        from cloud_resources cr where ${isLive(db)}`,
      db<{ repository: string }[]>`
        select distinct sw.repository
        from service_workspaces sw
        join services s on s.id = sw.service_id
        where s.archived_at is null and s.criticality = 'critical'`,
      db<{ repo_name: string; environment: string }[]>`
        select distinct repo_name, environment from deployed_commits`,
      db<{ finding_id: string | null; pqc_status: string }[]>`
        select finding_id, pqc_status from pqc_crypto_assets where finding_id is not null`,
      db<{ repo: string; entry_label: string; target_label: string; steps: unknown }[]>`
        select c.repo, en.label as entry_label, tn.label as target_label, c.steps
        from chains c
        join graph_nodes en on en.id = c.entry_node
        join graph_nodes tn on tn.id = c.target_node
        where c.status = 'open'`,
    ]);

    const prodRepos = new Set(
      deployedRows.filter((r) => r.environment === 'production').map((r) => r.repo_name)
    );
    const stagingRepos = new Set(
      deployedRows.filter((r) => r.environment === 'staging').map((r) => r.repo_name)
    );
    const criticalRepos = new Set(criticalServiceRepos.map((r) => r.repository));

    const crownJewelAssetIds = new Set<string>();
    const publicCloudAssetIds = new Set<string>();
    const authCloudAssetIds = new Set<string>();
    for (const cr of cloudResourceRows) {
      if (cr.asset_id === null) continue;
      if (cr.crown_jewel) crownJewelAssetIds.add(cr.asset_id);
      if (cr.exposure === 'public') publicCloudAssetIds.add(cr.asset_id);
      if (cr.exposure === 'authenticated') authCloudAssetIds.add(cr.asset_id);
    }

    const dspmCrownAssetIds = new Set<string>();
    const dspmCrownRepos = new Set<string>();
    const dspmPublicRepos = new Set<string>();
    const dspmTableKeys = new Set<string>();
    for (const row of dspmRows) {
      if (row.asset_id !== null) dspmCrownAssetIds.add(row.asset_id);
      if (row.repo_name !== null) {
        dspmCrownRepos.add(row.repo_name);
        if (row.exposure === 'public') dspmPublicRepos.add(row.repo_name);
      }
      dspmTableKeys.add(`table:${row.resource_key}`);
    }

    const pqcStatusByFinding = new Map<string, string>();
    for (const row of pqcAssetRows) {
      if (row.finding_id !== null) pqcStatusByFinding.set(row.finding_id, row.pqc_status);
    }

    // Track findings explicitly referenced in stored open attack-path chain steps.
    const chainExposedFindings = new Set<string>();
    const chainCrownTargetsByFinding = new Map<string, Set<string>>();
    for (const chain of openChainRows) {
      const steps = Array.isArray(chain.steps) ? chain.steps : [];
      for (const rawStep of steps) {
        const step = asRecord(rawStep);
        const ids = Array.isArray(step.finding_ids) ? step.finding_ids : [];
        for (const fid of ids) {
          if (typeof fid !== 'string') continue;
          if (chain.entry_label.toLowerCase().includes('anonymous')) {
            chainExposedFindings.add(fid);
          }
          const targets = chainCrownTargetsByFinding.get(fid) ?? new Set<string>();
          targets.add(chain.target_label);
          chainCrownTargetsByFinding.set(fid, targets);
        }
      }
    }

    // Build per-(repo, branch) graph inputs for blast-radius traversal.
    const nodeById = new Map(graphNodeRows.map((n) => [n.id, n]));
    const graphsByScope = new Map<
      string,
      { nodes: GraphNodeInput[]; edges: GraphEdgeInput[]; repo: string }
    >();
    const markByNatural = new Map<string, { target: boolean; reason: string }>();
    for (const mark of markRows) {
      const sep = mark.natural_key.indexOf('|');
      const bare = sep >= 0 ? mark.natural_key.slice(sep + 1) : mark.natural_key;
      markByNatural.set(mark.natural_key, { target: mark.target, reason: mark.reason });
      markByNatural.set(bare, { target: mark.target, reason: mark.reason });
    }

    for (const row of graphNodeRows) {
      if (!nodeKindSet.has(row.kind)) continue;
      const scopeKey = `${row.repo}\0${row.branch}`;
      const bucket = graphsByScope.get(scopeKey) ?? { nodes: [], edges: [], repo: row.repo };
      const sep = row.natural_key.indexOf('|');
      const bareNatural = sep >= 0 ? row.natural_key.slice(sep + 1) : row.natural_key;
      const parsedTarget = targetValueSchema.safeParse(row.attrs.target);
      const target: TargetValue | undefined = parsedTarget.success ? parsedTarget.data : undefined;
      bucket.nodes.push({
        natural: bareNatural,
        kind: row.kind as GraphNodeInput['kind'],
        label: row.label,
        attrs: row.attrs,
        ...(target === undefined ? {} : { target }),
      });
      graphsByScope.set(scopeKey, bucket);
    }

    for (const row of graphEdgeRows) {
      if (!edgeKindSet.has(row.kind)) continue;
      const fromNode = nodeById.get(row.from_node);
      const toNode = nodeById.get(row.to_node);
      if (!fromNode || !toNode) continue;
      const scopeKey = `${row.repo}\0${row.branch}`;
      const bucket = graphsByScope.get(scopeKey);
      if (!bucket) continue;
      const fromBare = fromNode.natural_key.includes('|')
        ? fromNode.natural_key.slice(fromNode.natural_key.indexOf('|') + 1)
        : fromNode.natural_key;
      const toBare = toNode.natural_key.includes('|')
        ? toNode.natural_key.slice(toNode.natural_key.indexOf('|') + 1)
        : toNode.natural_key;
      bucket.edges.push({
        kind: row.kind as GraphEdgeInput['kind'],
        from: fromBare,
        to: toBare,
        strength: Number(row.strength),
        inferred: row.inferred,
        evidence: row.evidence,
        attrs: row.attrs,
      });
    }

    // Group findings by repo to compute blast radius against each branch graph.
    const blastByFinding = new Map<string, FindingBlastRadius>();
    const chainFindingsByRepo = new Map<string, ChainFinding[]>();
    for (const f of findingRows) {
      const effectiveKey = f.parent_key ?? f.asset_key;
      if (!effectiveKey.startsWith('repo:')) continue;
      const repoName = effectiveKey.slice(5);
      const list = chainFindingsByRepo.get(repoName) ?? [];
      list.push({
        id: f.id,
        source: f.source,
        rule_id: f.rule_id,
        status: f.status,
        severity: f.severity,
        title: f.title,
        evidence: asRecord(f.evidence),
        location: f.location === null ? null : asRecord(f.location),
      });
      chainFindingsByRepo.set(repoName, list);
    }

    for (const bucket of graphsByScope.values()) {
      const repoFindings = chainFindingsByRepo.get(bucket.repo);
      if (!repoFindings || repoFindings.length === 0) continue;
      const computed = computeBlastRadius({
        nodes: bucket.nodes,
        edges: bucket.edges,
        findings: repoFindings,
        crownJewels: dspmTableKeys,
        marks: markByNatural,
      });
      for (const [fid, br] of computed) {
        const existing = blastByFinding.get(fid);
        if (
          existing === undefined ||
          br.reachable_crown_jewels > existing.reachable_crown_jewels ||
          br.blast_radius_nodes > existing.blast_radius_nodes
        ) {
          blastByFinding.set(fid, br);
        }
      }
    }

    let criticalPriority = 0;
    let highPriority = 0;
    let slaBreachedCount = 0;
    let crownJewelExposedCount = 0;

    let scores: {
      finding_id: string;
      composite_score: number;
      blast_radius_nodes: number;
      reachable_crown_jewels: number;
      crown_jewel_weight: number;
      exposure_multiplier: number;
      sla_due_at: string;
      sla_breached: boolean;
      factors: Record<string, unknown>;
    }[] = [];
    const saveScores = async (): Promise<void> => {
      ctx.assertActive?.();
      await db`
        insert into ctem_risk_scores
          (finding_id, composite_score, blast_radius_nodes, reachable_crown_jewels,
           crown_jewel_weight, exposure_multiplier, sla_due_at, sla_breached, factors, computed_at)
        select finding_id, composite_score, blast_radius_nodes, reachable_crown_jewels,
               crown_jewel_weight, exposure_multiplier, sla_due_at, sla_breached, factors,
               ${now}::timestamptz
        from jsonb_to_recordset(${db.json(scores)}::jsonb) as r(
          finding_id uuid, composite_score numeric, blast_radius_nodes integer,
          reachable_crown_jewels integer, crown_jewel_weight numeric, exposure_multiplier numeric,
          sla_due_at timestamptz, sla_breached boolean, factors jsonb)
        on conflict (finding_id) do update set
          composite_score = excluded.composite_score,
          blast_radius_nodes = excluded.blast_radius_nodes,
          reachable_crown_jewels = excluded.reachable_crown_jewels,
          crown_jewel_weight = excluded.crown_jewel_weight,
          exposure_multiplier = excluded.exposure_multiplier,
          sla_due_at = excluded.sla_due_at,
          sla_breached = excluded.sla_breached,
          factors = excluded.factors,
          computed_at = excluded.computed_at`;
      scores = [];
    };

    // In id order, so that two recomputes at once lock the stored scores in the same order.
    findingRows.sort((a, b) => (a.id < b.id ? -1 : 1));
    for (const finding of findingRows) {
      const evidence = asRecord(finding.evidence);
      const location = asRecord(finding.location);
      const seenOn = asRecord(finding.seen_on);
      const effectiveKey = finding.parent_key ?? finding.asset_key;
      const repoName = effectiveKey.startsWith('repo:') ? effectiveKey.slice(5) : null;

      const blast = blastByFinding.get(finding.id);
      const chainTargets = chainCrownTargetsByFinding.get(finding.id);
      const blastNodes =
        (blast?.blast_radius_nodes ?? 0) + (chainTargets !== undefined ? chainTargets.size : 0);
      const reachableJewels = Math.max(blast?.reachable_crown_jewels ?? 0, chainTargets?.size ?? 0);

      const directCrownJewel =
        crownJewelAssetIds.has(finding.asset_id) ||
        dspmCrownAssetIds.has(finding.asset_id) ||
        (repoName !== null && (criticalRepos.has(repoName) || dspmCrownRepos.has(repoName))) ||
        finding.rule_id.startsWith('dspm:');

      const isPublicAsset =
        finding.asset_kind === 'domain' ||
        finding.asset_kind === 'site' ||
        finding.asset_kind === 'edge_function' ||
        publicCloudAssetIds.has(finding.asset_id) ||
        (repoName !== null && dspmPublicRepos.has(repoName)) ||
        finding.rule_id.startsWith('surface:') ||
        finding.rule_id.startsWith('nuclei_passive:') ||
        finding.rule_id.startsWith('pqc_tls:') ||
        finding.rule_id.startsWith('crawl:') ||
        evidence.exposure === 'public';

      const internetExposed =
        isPublicAsset || blast?.internet_exposed === true || chainExposedFindings.has(finding.id);

      const branch =
        typeof location.branch === 'string'
          ? location.branch
          : (Object.keys(seenOn).find((b) => ['main', 'master', 'production'].includes(b)) ?? null);
      const liveInProd =
        repoName !== null &&
        prodRepos.has(repoName) &&
        (branch === null || ['main', 'master', 'production'].includes(branch));
      const stagingOnly =
        !liveInProd &&
        repoName !== null &&
        (stagingRepos.has(repoName) || branch === 'staging' || branch === 'stage');
      const authenticatedExposure =
        !internetExposed &&
        (authCloudAssetIds.has(finding.asset_id) || evidence.exposure === 'authenticated');

      const isResolved =
        finding.status === 'fixed' ||
        finding.status === 'false_positive' ||
        finding.status === 'retired';
      const sla = evaluateFindingSla(finding.first_seen_at, finding.severity, now, slaMap);
      const slaBreached = !isResolved && sla.breached;
      const slaAtRisk = !isResolved && sla.atRisk;

      const pqcStatus = pqcStatusByFinding.get(finding.id);
      const findingReachability = extractFindingReachability(finding.evidence);
      const scored = computeCtemScore({
        severity: finding.severity,
        source: finding.source,
        rule_id: finding.rule_id,
        internet_exposed: internetExposed,
        live_in_prod: liveInProd,
        staging_only: stagingOnly,
        authenticated_exposure: authenticatedExposure,
        direct_crown_jewel: directCrownJewel,
        blast_radius_nodes: blastNodes,
        reachable_crown_jewels: reachableJewels,
        kev: evidence.kev === true,
        malicious_package: isMaliciousAdvisory(finding.rule_id, evidence),
        epss: parseEpss(evidence),
        sla_breached: slaBreached,
        sla_at_risk: slaAtRisk,
        pqc_deprecated: pqcStatus === 'deprecated_now',
        pqc_vulnerable_2030: pqcStatus === 'vulnerable_2030',
        reachability: findingReachability?.status ?? null,
      });

      const finalScore = isResolved ? 0 : scored.composite_score;
      const factors = {
        ...scored.factors,
        crown_jewel_names: [
          ...(blast?.crown_jewel_names ?? []),
          ...(chainTargets ? [...chainTargets] : []),
        ].slice(0, 10),
        sla_hours_remaining: sla.hoursRemaining,
        resolved: isResolved,
      };

      scores.push({
        finding_id: finding.id,
        composite_score: finalScore,
        blast_radius_nodes: scored.blast_radius_nodes,
        reachable_crown_jewels: scored.reachable_crown_jewels,
        crown_jewel_weight: scored.crown_jewel_weight,
        exposure_multiplier: scored.exposure_multiplier,
        sla_due_at: sla.dueAt.toISOString(),
        sla_breached: slaBreached,
        factors,
      });
      if (scores.length === SCORES_PER_STATEMENT) await saveScores();

      if (finalScore >= 80) criticalPriority += 1;
      else if (finalScore >= 60) highPriority += 1;
      if (slaBreached) slaBreachedCount += 1;
      if (!isResolved && scored.reachable_crown_jewels > 0) crownJewelExposedCount += 1;
    }
    if (scores.length > 0) await saveScores();

    return {
      computed_at: now,
      scored: findingRows.length,
      critical_priority: criticalPriority,
      high_priority: highPriority,
      sla_breached: slaBreachedCount,
      crown_jewel_exposed: crownJewelExposedCount,
    };
  },
});

const scoreCursorPart = z.string().regex(/^(?:100(?:\.00?)?|[0-9]{1,2}(?:\.[0-9]{1,2})?)$/);
const ctemListCursorSchema = cursorSchema(z.tuple([scoreCursorPart, cursorUuidPart]));

const ctemPriorityItemSchema = ctemRiskScoreSchema.extend({
  title: untrustedTextSchema,
  severity: z.enum(SEVERITIES),
  status: z.enum(FINDING_STATUSES),
  source: z.enum(FINDING_SOURCES),
  rule_id: z.string(),
  asset_key: z.string(),
});

export type CtemPriorityItem = z.output<typeof ctemPriorityItemSchema>;

export const ctemPrioritiesList = defineCapability({
  name: 'ctem.priorities_list',
  title: 'List CTEM prioritized findings',
  description:
    'Lists findings ranked by deterministic CTEM composite risk score, blast-radius nodes, crown-jewel reachability, and SLA breach status.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    min_score: z.number().min(0).max(100).optional(),
    sla_breached: z.boolean().optional(),
    crown_jewels_only: z.boolean().optional(),
    severity: z.enum(SEVERITIES).optional(),
    source: z.enum(FINDING_SOURCES).optional(),
    include_resolved: z.boolean().default(false),
    limit: pageLimitSchema,
    cursor: ctemListCursorSchema.optional(),
  }),
  output: pageSchema(ctemPriorityItemSchema),
  async handler(ctx, input) {
    const [afterScore, afterId] = input.cursor ?? [null, null];
    const rows = await ctx.db`
      select c.*,
             to_char(c.composite_score, 'FM990.00') as score_key,
             f.title, f.severity, f.status, f.source, f.rule_id, a.key as asset_key
      from ctem_risk_scores c
      join findings f on f.id = c.finding_id
      join assets a on a.id = f.asset_id
      where true
        ${input.include_resolved ? ctx.db`` : ctx.db`and f.status not in ('fixed', 'false_positive', 'retired')`}
        ${input.min_score === undefined ? ctx.db`` : ctx.db`and c.composite_score >= ${input.min_score}`}
        ${input.sla_breached === undefined ? ctx.db`` : ctx.db`and c.sla_breached = ${input.sla_breached}`}
        ${input.crown_jewels_only === true ? ctx.db`and c.reachable_crown_jewels > 0` : ctx.db``}
        ${input.severity === undefined ? ctx.db`` : ctx.db`and f.severity = ${input.severity}`}
        ${input.source === undefined ? ctx.db`` : ctx.db`and f.source = ${input.source}`}
        ${
          afterScore === null
            ? ctx.db``
            : ctx.db`and (c.composite_score < ${Number(afterScore)}::numeric
                      or (c.composite_score = ${Number(afterScore)}::numeric and c.finding_id > ${afterId}::uuid))`
        }
      order by c.composite_score desc, c.finding_id asc
      limit ${input.limit + 1}`;

    return pageFrom(
      rows,
      input.limit,
      (raw): CtemPriorityItem => {
        const base: CtemRiskScore = ctemRiskScoreFromRow(raw);
        const extra = z
          .object({
            title: z.string(),
            severity: z.enum(SEVERITIES),
            status: z.enum(FINDING_STATUSES),
            source: z.enum(FINDING_SOURCES),
            rule_id: z.string(),
            asset_key: z.string(),
          })
          .parse(raw);
        return {
          ...base,
          title: untrusted(extra.title),
          severity: extra.severity,
          status: extra.status,
          source: extra.source,
          rule_id: extra.rule_id,
          asset_key: extra.asset_key,
        };
      },
      (raw) => {
        const key = z.object({ score_key: z.string(), finding_id: z.guid() }).parse(raw);
        return [key.score_key, key.finding_id];
      }
    );
  },
});

const crownJewelEntrySchema = z.object({
  origin: z.enum(['cloud_resource', 'dspm', 'graph_mark', 'critical_service']),
  name: untrustedTextSchema,
  detail: untrustedTextSchema,
  exposure: z.string(),
});

export const ctemCrownJewelsSummary = defineCapability({
  name: 'ctem.crown_jewels_summary',
  title: 'Summarize CTEM crown-jewel exposure',
  description:
    'Aggregates crown-jewel assets across cloud resources, DSPM sensitive data classifications, admin graph target marks, and critical services alongside top CTEM risk findings and SLA breaches.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    top_findings_limit: z.int().min(1).max(50).default(10),
  }),
  output: z.object({
    as_of: z.date(),
    counts: z.object({
      cloud_crown_jewels: z.int().min(0),
      dspm_sensitive_stores: z.int().min(0),
      graph_marked_targets: z.int().min(0),
      critical_services: z.int().min(0),
      total_crown_jewels: z.int().min(0),
      scored_open_findings: z.int().min(0),
      findings_reaching_crown_jewels: z.int().min(0),
      sla_breached_findings: z.int().min(0),
      max_composite_score: z.number().min(0).max(100),
      avg_composite_score: z.number().min(0).max(100),
    }),
    crown_jewels: z.array(crownJewelEntrySchema),
    top_risks: z.array(ctemPriorityItemSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const asOf = ctx.now();
    const [cloudRows, dspmRows, markRows, serviceRows, statsRows, topRows] = await Promise.all([
      db<{ name: string; provider: string; resource_kind: string; exposure: string }[]>`
        select name, provider, resource_kind, exposure
        from cloud_resources cr
        where crown_jewel = true and ${isLive(db)}
        order by last_seen_at desc limit 50`,
      db<{ resource_key: string; data_class: string; exposure: string }[]>`
        select resource_key, data_class, exposure
        from data_classifications
        where data_class in ('pii', 'financial', 'credentials')
        order by updated_at desc limit 50`,
      db<{ natural_key: string; reason: string }[]>`
        select natural_key, reason
        from graph_target_marks
        where target = true
        order by marked_at desc limit 50`,
      db<{ name: string; sensitivity: string }[]>`
        select name, sensitivity
        from services
        where archived_at is null and criticality = 'critical'
        order by name limit 50`,
      db<
        {
          scored_open: number;
          reaching_jewels: number;
          sla_breached: number;
          max_score: string | null;
          avg_score: string | null;
        }[]
      >`
        select
          count(*)::int as scored_open,
          count(*) filter (where c.reachable_crown_jewels > 0)::int as reaching_jewels,
          count(*) filter (where c.sla_breached)::int as sla_breached,
          max(c.composite_score)::text as max_score,
          round(avg(c.composite_score), 2)::text as avg_score
        from ctem_risk_scores c
        join findings f on f.id = c.finding_id
        where f.status not in ('fixed', 'false_positive', 'retired')`,
      db`
        select c.*, f.title, f.severity, f.status, f.source, f.rule_id, a.key as asset_key
        from ctem_risk_scores c
        join findings f on f.id = c.finding_id
        join assets a on a.id = f.asset_id
        where f.status not in ('fixed', 'false_positive', 'retired')
        order by c.composite_score desc, c.finding_id asc
        limit ${input.top_findings_limit}`,
    ]);

    const crownJewels = [
      ...cloudRows.map((r) => ({
        origin: 'cloud_resource' as const,
        name: untrusted(r.name),
        detail: untrusted(`${r.provider} ${r.resource_kind}`),
        exposure: r.exposure,
      })),
      ...dspmRows.map((r) => ({
        origin: 'dspm' as const,
        name: untrusted(r.resource_key),
        detail: untrusted(`data class: ${r.data_class}`),
        exposure: r.exposure,
      })),
      ...markRows.map((r) => ({
        origin: 'graph_mark' as const,
        name: untrusted(r.natural_key),
        detail: untrusted(r.reason),
        exposure: 'unknown',
      })),
      ...serviceRows.map((r) => ({
        origin: 'critical_service' as const,
        name: untrusted(r.name),
        detail: untrusted(`sensitivity: ${r.sensitivity}`),
        exposure: 'unknown',
      })),
    ];

    const stats = statsRows[0];
    const topRisks = topRows.map((raw) => {
      const base = ctemRiskScoreFromRow(raw);
      const extra = z
        .object({
          title: z.string(),
          severity: z.enum(SEVERITIES),
          status: z.enum(FINDING_STATUSES),
          source: z.enum(FINDING_SOURCES),
          rule_id: z.string(),
          asset_key: z.string(),
        })
        .parse(raw);
      return {
        ...base,
        title: untrusted(extra.title),
        severity: extra.severity,
        status: extra.status,
        source: extra.source,
        rule_id: extra.rule_id,
        asset_key: extra.asset_key,
      };
    });

    if (stats === undefined) {
      throw new PanoptesError('internal', 'Failed to summarize CTEM scores.');
    }

    return {
      as_of: asOf,
      counts: {
        cloud_crown_jewels: cloudRows.length,
        dspm_sensitive_stores: dspmRows.length,
        graph_marked_targets: markRows.length,
        critical_services: serviceRows.length,
        total_crown_jewels: crownJewels.length,
        scored_open_findings: stats.scored_open,
        findings_reaching_crown_jewels: stats.reaching_jewels,
        sla_breached_findings: stats.sla_breached,
        max_composite_score: stats.max_score === null ? 0 : Number(stats.max_score),
        avg_composite_score: stats.avg_score === null ? 0 : Number(stats.avg_score),
      },
      crown_jewels: crownJewels,
      top_risks: topRisks,
    };
  },
});

export const ctemCapabilities = [
  ctemRecompute,
  ctemPrioritiesList,
  ctemCrownJewelsSummary,
] as const;
