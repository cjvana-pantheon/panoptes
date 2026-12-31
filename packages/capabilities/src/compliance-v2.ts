// Declarative 7-framework compliance evaluator, remediation SLA policy engine,
// and deterministic SHA-256 audit evidence exporter.
//
// Evaluates Panoptes findings, posture checks, PQC codebase CBOM assets, live
// TLS 1.3 probes, SBOM snapshots, behavioral detection rules, approved desk
// control evidence, and severity SLAs across SOC 2, ISO/IEC 27001:2022,
// NIST CSF 2.0, CIS v8.1, OWASP ASVS, OWASP LLM/MCP, and NSA CNSA 2.0 PQC.
// Every control reports an honest status (`pass`, `fail`, `warn`, `not_run`):
// a check that has never produced evidence is never called a pass.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  COMPLIANCE_EXPORT_FORMATS,
  COMPLIANCE_EXPORT_FRAMEWORKS,
  COMPLIANCE_FRAMEWORKS,
  CONTROL_DRILL_KINDS,
  CONTROL_DRILL_OUTCOMES,
  CONTROL_EXPIRING_SOON_DAYS,
  FINDING_SOURCES,
  POSTURE_CHECK_ENGINES,
  PanoptesError,
  SEVERITIES,
  type ComplianceExportFormat,
  type ComplianceExportFramework,
  type ComplianceFramework,
  type ControlDrillKind,
  type ControlDrillOutcome,
  type FindingSource,
  type PostureCheckEngine,
  type Severity,
  complianceEvidenceExportFromRow,
  complianceEvidenceExportSchema,
  complianceSlaRuleFromRow,
  complianceSlaRuleSchema,
  controlRuleMappingFromRow,
  csvCell,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  type ClockPolicy,
  buildClockReconciliationSummary,
  clockPolicySchema,
  loadClockPolicy,
} from './clock-policy.js';
import {
  type ComplianceCoverageScope,
  type ResolvedServiceScope,
  buildCoverageScope,
  complianceCoverageScopeSchema,
  findingMatchesServiceScopeSql,
  matchesRulePrefix,
  resolveServiceScope,
} from './compliance-scope.js';
import {
  CURSOR_TIME_FORMAT,
  type HandlerCtx,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import { ruleDirectory } from './detect/registry.js';
import {
  type AccessReviewScopeHealth,
  evaluateAccessReviewScopeHealth,
} from './governance-access.js';
import {
  type InstallationIdentity,
  formatInstallationLabel,
  installationIdentitySchema,
  resolveInstallationIdentity,
} from './installation.js';

export const COMPLIANCE_EVIDENCE_NOTE =
  'Automated compliance status summarizes recorded Panoptes findings, posture checks, PQC scans, SBOM snapshots, detection rules, and desk evidence slots. A passing or not_run control is not an external audit attestation.';

export const NOT_AUDIT_ATTESTATION_NOTICE =
  'Automated check coverage summarizes recorded Panoptes findings, posture checks, PQC scans, SBOM snapshots, detection rules, desk control references, and drill logs within the stated scope only. It is NOT an external audit attestation, SOC 2 report, or compliance certification.';

export const COMPLIANCE_CONTROL_STATUSES = ['pass', 'fail', 'warn', 'not_run'] as const;
export type ComplianceControlStatus = (typeof COMPLIANCE_CONTROL_STATUSES)[number];

export const COMPLIANCE_EVIDENCE_TYPES = [
  'findings',
  'posture_checks',
  'pqc_assets',
  'pqc_tls',
  'sbom',
  'detections',
  'desk_control',
] as const;

export const COMPLIANCE_CATALOG_FILES: Readonly<Record<ComplianceFramework, string>> =
  Object.freeze({
    soc2: 'soc2.json',
    iso27001: 'iso27001.json',
    nist_csf_2: 'nist-csf-2.json',
    cis: 'cis.json',
    owasp_asvs: 'owasp-asvs.json',
    owasp_llm: 'owasp-llm.json',
    cnsa2_pqc: 'cnsa2-pqc.json',
  });

export const ACCESS_REVIEW_CONTROLS_BY_FRAMEWORK: Readonly<
  Partial<Record<ComplianceFramework, readonly string[]>>
> = Object.freeze({
  soc2: ['CC6.1', 'CC6.2', 'CC6.3'],
  iso27001: ['A.5.15', 'A.5.18', 'A.8.2'],
  nist_csf_2: ['PR.AA-01', 'PR.AA-05'],
  cis: ['CIS-5', 'CIS-6'],
});

const catalogMilestoneSchema = z.strictObject({
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  label: z.string().min(1).max(120),
  description: z.string().min(1).max(400),
});

const catalogMappingSchema = z.strictObject({
  rule_prefix: z.string().min(1).max(120),
  finding_source: z.enum(FINDING_SOURCES).nullable(),
});

const catalogControlSchema = z.strictObject({
  id: z.string().regex(/^[A-Za-z0-9._-]{1,40}$/),
  title: z.string().min(1).max(200),
  category: z.string().min(1).max(120),
  description: z.string().min(1).max(600),
  desk_control_id: z
    .string()
    .regex(/^[A-Z0-9.-]{1,40}$/)
    .nullable(),
  evidence_types: z.array(z.enum(COMPLIANCE_EVIDENCE_TYPES)).min(1),
  posture_engines: z.array(z.enum(POSTURE_CHECK_ENGINES)).optional(),
  detection_keys: z.array(z.string().min(1).max(80)).optional(),
  mappings: z.array(catalogMappingSchema),
});

export const complianceCatalogSchema = z.strictObject({
  id: z.enum(COMPLIANCE_FRAMEWORKS),
  name: z.string().min(1).max(160),
  version: z.string().min(1).max(80),
  url: z.url(),
  description: z.string().min(1).max(800),
  milestones: z.array(catalogMilestoneSchema).optional(),
  controls: z.array(catalogControlSchema).min(1).max(100),
});

export type ComplianceCatalog = z.output<typeof complianceCatalogSchema>;
export type ComplianceControlSpec = z.output<typeof catalogControlSchema>;
export type ComplianceMilestone = z.output<typeof catalogMilestoneSchema>;

export interface CatalogBuiltinRule {
  readonly framework: ComplianceFramework;
  readonly control_id: string;
  readonly control_title: string;
  readonly desk_control_id: string | null;
  readonly rule_prefix: string;
  readonly finding_source: FindingSource | null;
}

let cachedCatalogs: ReadonlyMap<ComplianceFramework, ComplianceCatalog> | undefined;

export function frameworksDirectory(): string {
  return path.resolve(ruleDirectory('detections'), '../frameworks');
}

function loadCatalogMap(): ReadonlyMap<ComplianceFramework, ComplianceCatalog> {
  if (cachedCatalogs !== undefined) return cachedCatalogs;
  const dir = frameworksDirectory();
  const map = new Map<ComplianceFramework, ComplianceCatalog>();
  for (const framework of COMPLIANCE_FRAMEWORKS) {
    const filePath = path.join(dir, COMPLIANCE_CATALOG_FILES[framework]);
    const raw: unknown = JSON.parse(readFileSync(filePath, 'utf8'));
    const parsed = complianceCatalogSchema.parse(raw);
    if (parsed.id !== framework) {
      throw new Error(
        `Compliance catalog ${filePath} declares id ${parsed.id}, expected ${framework}`
      );
    }
    const ids = new Set<string>();
    for (const control of parsed.controls) {
      if (ids.has(control.id)) {
        throw new Error(`Duplicate control id ${control.id} in ${filePath}`);
      }
      ids.add(control.id);
    }
    map.set(framework, parsed);
  }
  cachedCatalogs = map;
  return map;
}

export function loadComplianceCatalog(framework: ComplianceFramework): ComplianceCatalog {
  const catalog = loadCatalogMap().get(framework);
  if (catalog === undefined) {
    throw new PanoptesError('not_found', `Unknown compliance framework: ${framework}`);
  }
  return catalog;
}

export function loadAllComplianceCatalogs(): readonly ComplianceCatalog[] {
  const map = loadCatalogMap();
  return COMPLIANCE_FRAMEWORKS.map((framework) => {
    const catalog = map.get(framework);
    if (catalog === undefined) {
      throw new Error(`Missing compliance catalog: ${framework}`);
    }
    return catalog;
  });
}

/** Builds flat built-in control-to-rule mappings from the 7 validated JSON catalogs. */
export function catalogBuiltinRuleMappings(): readonly CatalogBuiltinRule[] {
  const rules: CatalogBuiltinRule[] = [];
  for (const catalog of loadAllComplianceCatalogs()) {
    for (const control of catalog.controls) {
      for (const mapping of control.mappings) {
        rules.push({
          framework: catalog.id,
          control_id: control.id,
          control_title: control.title,
          desk_control_id: control.desk_control_id,
          rule_prefix: mapping.rule_prefix,
          finding_source: mapping.finding_source,
        });
      }
    }
  }
  return Object.freeze(rules);
}

export interface EffectiveSlaRule {
  readonly framework: ComplianceFramework | null;
  readonly severity: Severity;
  readonly remediate_within_hours: number;
  readonly retest_within_hours: number;
  readonly escalate_at_pct: number;
}

const DEFAULT_SLA_HOURS: Readonly<
  Record<Severity, { remediate: number; retest: number; escalate: number }>
> = Object.freeze({
  critical: { remediate: 72, retest: 24, escalate: 80 },
  high: { remediate: 336, retest: 72, escalate: 80 },
  medium: { remediate: 720, retest: 168, escalate: 80 },
  low: { remediate: 2160, retest: 336, escalate: 80 },
  info: { remediate: 4320, retest: 720, escalate: 80 },
});

/** Loads effective severity SLA rules, preferring framework overrides over global defaults. */
export async function loadEffectiveSlaMap(
  db: TransactionSql,
  framework: ComplianceFramework | null = null
): Promise<Map<Severity, EffectiveSlaRule>> {
  const rows = await db`
    select * from compliance_sla_rules
    where framework is null
      ${framework === null ? db`` : db`or framework = ${framework}`}
    order by framework nulls first, severity`;
  const effective = new Map<Severity, EffectiveSlaRule>();
  for (const severity of SEVERITIES) {
    const fallback = DEFAULT_SLA_HOURS[severity];
    effective.set(severity, {
      framework: null,
      severity,
      remediate_within_hours: fallback.remediate,
      retest_within_hours: fallback.retest,
      escalate_at_pct: fallback.escalate,
    });
  }
  for (const raw of rows) {
    const rule = complianceSlaRuleFromRow(raw);
    if (rule.framework === null || rule.framework === framework) {
      effective.set(rule.severity, {
        framework: rule.framework,
        severity: rule.severity,
        remediate_within_hours: rule.remediate_within_hours,
        retest_within_hours: rule.retest_within_hours,
        escalate_at_pct: rule.escalate_at_pct,
      });
    }
  }
  return effective;
}

export function evaluateFindingSla(
  firstSeenAt: Date,
  severity: Severity,
  now: Date,
  slaMap: ReadonlyMap<Severity, EffectiveSlaRule>
): { dueAt: Date; breached: boolean; atRisk: boolean; hoursRemaining: number } {
  const rule = slaMap.get(severity) ?? {
    framework: null,
    severity,
    remediate_within_hours: DEFAULT_SLA_HOURS[severity].remediate,
    retest_within_hours: DEFAULT_SLA_HOURS[severity].retest,
    escalate_at_pct: DEFAULT_SLA_HOURS[severity].escalate,
  };
  const windowMs = rule.remediate_within_hours * 3_600_000;
  const dueAt = new Date(firstSeenAt.getTime() + windowMs);
  const elapsedMs = Math.max(0, now.getTime() - firstSeenAt.getTime());
  const breached = now.getTime() > dueAt.getTime();
  const atRisk = !breached && elapsedMs >= (windowMs * rule.escalate_at_pct) / 100;
  const hoursRemaining = Math.round(((dueAt.getTime() - now.getTime()) / 3_600_000) * 100) / 100;
  return { dueAt, breached, atRisk, hoursRemaining };
}

function matchesPrefix(ruleId: string, prefix: string): boolean {
  return matchesRulePrefix(ruleId, prefix);
}

const EXPIRING_SOON_MS = CONTROL_EXPIRING_SOON_DAYS * 86_400_000;

const latestDrillSummarySchema = z.object({
  id: z.guid(),
  drill_kind: z.enum(CONTROL_DRILL_KINDS),
  title: untrustedTextSchema,
  outcome: z.enum(CONTROL_DRILL_OUTCOMES),
  owner_name: untrustedTextSchema.nullable(),
  performed_at: z.date(),
  reviewed_at: z.date().nullable(),
  next_due_at: z.date().nullable(),
  expires_at: z.date().nullable(),
  expired: z.boolean(),
});

async function requireActiveAdmin(ctx: HandlerCtx): Promise<string> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  return account.id;
}

const controlScoreSchema = z.object({
  control_id: z.string(),
  control_title: untrustedTextSchema,
  category: z.string(),
  description: z.string(),
  status: z.enum(COMPLIANCE_CONTROL_STATUSES),
  desk_control_id: z.string().nullable(),
  desk_approved_evidence: z.int().min(0),
  evidence_owner: untrustedTextSchema.nullable(),
  last_reviewed_at: z.date().nullable(),
  earliest_expiry_at: z.date().nullable(),
  expiring_soon_count: z.int().min(0),
  expired_evidence_count: z.int().min(0),
  drill_count: z.int().min(0),
  latest_drill: latestDrillSummarySchema.nullable(),
  evidence_count: z.int().min(0),
  open_findings: z.int().min(0),
  accepted_risk_findings: z.int().min(0),
  sla_breaches: z.int().min(0),
  sla_at_risk: z.int().min(0),
  posture_passed: z.int().min(0),
  posture_failed: z.int().min(0),
  posture_warned: z.int().min(0),
  empty_scope_warning: z.boolean(),
  scope_warnings: z.array(z.string()),
  rule_prefixes: z.array(z.string()),
  by_severity: z.object({
    critical: z.int().min(0),
    high: z.int().min(0),
    medium: z.int().min(0),
    low: z.int().min(0),
    info: z.int().min(0),
  }),
});

const frameworkScorecardSchema = z.object({
  framework: z.enum(COMPLIANCE_FRAMEWORKS),
  name: z.string(),
  version: z.string(),
  url: z.url(),
  description: z.string(),
  total_controls: z.int().min(0),
  pass_controls: z.int().min(0),
  fail_controls: z.int().min(0),
  warn_controls: z.int().min(0),
  not_run_controls: z.int().min(0),
  readiness_pct: z.number().min(0).max(100),
  automated_coverage_pct: z.number().min(0).max(100),
  coverage_scope: complianceCoverageScopeSchema,
  not_audit_attestation_notice: z.string(),
  open_findings: z.int().min(0),
  sla_breaches: z.int().min(0),
  sla_at_risk: z.int().min(0),
  unique_evidence_count: z.int().min(0),
  deduped_evidence_count: z.int().min(0),
  drills_recorded: z.int().min(0),
  expiring_soon_evidence: z.int().min(0),
  expired_evidence: z.int().min(0),
  empty_scope_warning: z.boolean(),
  scope_warnings: z.array(z.string()),
  milestones: z.array(catalogMilestoneSchema),
  controls: z.array(controlScoreSchema),
});

export type FrameworkScorecard = z.output<typeof frameworkScorecardSchema>;

interface FindingStatusAggRow {
  source: FindingSource;
  rule_id: string;
  status: string;
  n: number;
}

interface OpenFindingSlaAggRow {
  source: FindingSource;
  rule_id: string;
  severity: Severity;
  open_count: number;
  breached_count: number;
  at_risk_count: number;
}

interface PostureCheckAggRow {
  engine: PostureCheckEngine;
  check_id: string;
  status: string;
  n: number;
}

const SCORECARD_SQL_GROUP_LIMIT = 10_000;
const SCORECARD_POSTURE_GROUP_LIMIT = 5_000;

interface EffectiveControlRule {
  control_id: string;
  control_title: string;
  desk_control_id: string | null;
  rule_prefix: string;
  finding_source: FindingSource | null;
  enabled: boolean;
}

function pqcControlMatchesAsset(controlId: string, primitive: string, assetType: string): boolean {
  switch (controlId) {
    case 'CNSA-KEM':
      return primitive === 'kem' || primitive === 'tls';
    case 'CNSA-SIG':
      return primitive === 'signature' || assetType === 'jwt';
    case 'CNSA-SYM':
      return primitive === 'symmetric';
    case 'CNSA-HASH':
      return primitive === 'hash' || primitive === 'kdf';
    case 'CNSA-CERT':
      return assetType === 'certificate' || assetType === 'key';
    case 'CNSA-CBOM':
    case 'CNSA-AGILITY':
      return true;
    default:
      return true;
  }
}

interface DeskControlMetaRow {
  control_id: string;
  approved: number;
  expiring_soon: number;
  expired: number;
  owner_name: string | null;
  last_reviewed_at: Date | null;
  earliest_expiry_at: Date | null;
}

interface ControlDrillSummaryRow {
  id: string;
  framework: ComplianceFramework;
  control_id: string;
  service_id: string | null;
  drill_kind: ControlDrillKind;
  title: string;
  outcome: ControlDrillOutcome;
  owner_name: string | null;
  performed_at: Date;
  reviewed_at: Date | null;
  next_due_at: Date | null;
  expires_at: Date | null;
}

/** A completed drill dated after the evaluation day is no result yet, so it counts from that day. */
const drillCounts = (drill: ControlDrillSummaryRow, asOf: Date): boolean =>
  drill.outcome === 'scheduled' ||
  drill.performed_at.toISOString().slice(0, 10) <= asOf.toISOString().slice(0, 10);

/**
 * The drills of one control that decide its status: the newest completed one of each kind and
 * service. A renewal or retest replaces the result and expiry of an older drill, which stays in the
 * history. A scheduled drill is a plan, so it replaces nothing. Rows must come newest first.
 */
function decidingDrills(newestFirst: readonly ControlDrillSummaryRow[]): ControlDrillSummaryRow[] {
  const newest = new Map<string, ControlDrillSummaryRow>();
  for (const drill of newestFirst) {
    if (drill.outcome === 'scheduled') continue;
    const key = `${drill.drill_kind}\0${drill.service_id ?? ''}`;
    if (!newest.has(key)) newest.set(key, drill);
  }
  return [...newest.values()];
}

/** Totals over several frameworks that count each finding, evidence slot and drill once. */
interface DistinctTotals {
  open_findings: number;
  sla_breaches: number;
  sla_at_risk: number;
  expiring_soon_evidence: number;
  expired_evidence: number;
}

interface ScorecardEvaluation {
  readonly scorecards: FrameworkScorecard[];
  readonly totals: DistinctTotals;
  /** Framework rules that replace a global rule, in framework order and then critical first. */
  readonly slaOverrides: EffectiveSlaRule[];
}

async function evaluateScorecards(
  db: TransactionSql,
  asOf: Date,
  targetFrameworks: readonly ComplianceFramework[],
  scope: ResolvedServiceScope
): Promise<ScorecardEvaluation> {
  const isServiceScoped = scope.mode === 'service';
  const serviceRepos = [...scope.repositories];
  const expiringCutoff = new Date(asOf.getTime() + EXPIRING_SOON_MS);

  const [
    overrideRows,
    nonOpenFindingRows,
    postureRows,
    deskMetaRows,
    drillRows,
    pqcAssetRows,
    pqcTlsRows,
    sbomRows,
    detectionRows,
    slaRuleRows,
    accessScopeHealth,
  ] = await Promise.all([
    db`
      select * from control_rule_mappings
      where framework = any(${[...targetFrameworks]}::text[])
      order by framework, control_id, rule_prefix`,
    db<FindingStatusAggRow[]>`
      select f.source, f.rule_id, f.status, count(*)::int as n
      from findings f
      join assets a on a.id = f.asset_id
      left join assets parent_a on parent_a.id = a.parent_id and parent_a.kind = 'repo'
      where f.status in ('accepted_risk', 'fixed', 'false_positive')
        and ${findingMatchesServiceScopeSql(db, scope)}
      group by f.source, f.rule_id, f.status
      limit ${SCORECARD_SQL_GROUP_LIMIT}`,
    isServiceScoped
      ? serviceRepos.length === 0
        ? Promise.resolve<PostureCheckAggRow[]>([])
        : db<PostureCheckAggRow[]>`
            with latest as (
              select distinct on (pc.engine, pc.check_id, coalesce(pc.cloud_resource_id, '00000000-0000-0000-0000-000000000000'::uuid), coalesce(pc.repo_id, '00000000-0000-0000-0000-000000000000'::uuid))
                     pc.engine, pc.check_id, pc.status
              from posture_checks pc
              join repos r on r.id = pc.repo_id
              where r.name = any(${serviceRepos}::text[])
              order by pc.engine, pc.check_id, coalesce(pc.cloud_resource_id, '00000000-0000-0000-0000-000000000000'::uuid),
                       coalesce(pc.repo_id, '00000000-0000-0000-0000-000000000000'::uuid), pc.checked_at desc, pc.id desc
            )
            select engine, check_id, status, count(*)::int as n
            from latest
            group by engine, check_id, status
            limit ${SCORECARD_POSTURE_GROUP_LIMIT}`
      : db<PostureCheckAggRow[]>`
          with latest as (
            select distinct on (engine, check_id, coalesce(cloud_resource_id, '00000000-0000-0000-0000-000000000000'::uuid), coalesce(repo_id, '00000000-0000-0000-0000-000000000000'::uuid))
                   engine, check_id, status
            from posture_checks
            order by engine, check_id, coalesce(cloud_resource_id, '00000000-0000-0000-0000-000000000000'::uuid),
                     coalesce(repo_id, '00000000-0000-0000-0000-000000000000'::uuid), checked_at desc, id desc
          )
          select engine, check_id, status, count(*)::int as n
          from latest
          group by engine, check_id, status
          limit ${SCORECARD_POSTURE_GROUP_LIMIT}`,
    db<DeskControlMetaRow[]>`
      with latest as (
        select distinct on (c.framework, c.control_id, c.slot)
               c.control_id, c.slot, c.action, c.expires_at, c.reviewed_at, c.at,
               left(o.display_name, 120) as slot_owner_name,
               left(eo.display_name, 120) as evidence_owner_name
        from control_changes c
        left join accounts o on o.id = c.owner_account_id and o.disabled_at is null
        left join accounts eo on eo.id = c.evidence_owner_account_id and eo.disabled_at is null
        where ${
          isServiceScoped ? db`c.service_id = ${scope.serviceId}::uuid` : db`c.service_id is null`
        }
        order by c.framework, c.control_id, c.slot, c.revision desc
      )
      select control_id,
             count(*) filter (where slot > 0 and action = 'approve' and expires_at > ${asOf})::int as approved,
             count(*) filter (
               where slot > 0 and action in ('approve', 'submit', 'correct')
                 and expires_at > ${asOf} and expires_at <= ${expiringCutoff}
             )::int as expiring_soon,
             count(*) filter (
               where slot > 0 and (action = 'expire' or expires_at <= ${asOf})
             )::int as expired,
             coalesce(
               max(slot_owner_name) filter (where slot = 0),
               max(evidence_owner_name) filter (where slot > 0)
             ) as owner_name,
             max(coalesce(reviewed_at, case when action in ('approve', 'return') then at end)) filter (where slot > 0) as last_reviewed_at,
             coalesce(
               min(expires_at) filter (where slot > 0 and action <> 'expire' and expires_at > ${asOf}),
               max(expires_at) filter (where slot > 0)
             ) as earliest_expiry_at
      from latest
      group by control_id`,
    db<ControlDrillSummaryRow[]>`
      select d.id, d.framework, d.control_id, d.service_id, d.drill_kind, d.title, d.outcome,
             left(o.display_name, 120) as owner_name,
             d.performed_at, d.reviewed_at, d.next_due_at, d.expires_at
      from control_drills d
      left join accounts o on o.id = d.owner_account_id and o.disabled_at is null
      where d.framework = any(${[...targetFrameworks]}::text[])
        ${isServiceScoped ? db`and d.service_id = ${scope.serviceId}::uuid` : db``}
      -- A dated drill is stored at 12:00 UTC, so on one day only the recording time gives the order.
      order by (d.performed_at at time zone 'UTC')::date desc, d.created_at desc, d.id desc`,
    isServiceScoped
      ? serviceRepos.length === 0
        ? Promise.resolve<
            { primitive: string; asset_type: string; pqc_status: string; n: number }[]
          >([])
        : db<{ primitive: string; asset_type: string; pqc_status: string; n: number }[]>`
            select p.primitive, p.asset_type, p.pqc_status, count(*)::int as n
            from pqc_crypto_assets p
            join repos r on r.id = p.repo_id
            where r.name = any(${serviceRepos}::text[])
            group by p.primitive, p.asset_type, p.pqc_status`
      : db<{ primitive: string; asset_type: string; pqc_status: string; n: number }[]>`
          select primitive, asset_type, pqc_status, count(*)::int as n
          from pqc_crypto_assets
          group by primitive, asset_type, pqc_status`,
    isServiceScoped
      ? Promise.resolve<{ cnsa2_verdict: string; n: number }[]>([])
      : db<{ cnsa2_verdict: string; n: number }[]>`
          with latest as (
            select distinct on (hostname, port) cnsa2_verdict
            from pqc_tls_probes
            order by hostname, port, probed_at desc, id desc
          )
          select cnsa2_verdict, count(*)::int as n
          from latest
          group by cnsa2_verdict`,
    isServiceScoped
      ? serviceRepos.length === 0
        ? Promise.resolve<{ format: string; n: number }[]>([])
        : db<{ format: string; n: number }[]>`
            select s.format, count(*)::int as n
            from sbom_snapshots s
            join repos r on r.id = s.repo_id
            where r.name = any(${serviceRepos}::text[])
            group by s.format`
      : db<{ format: string; n: number }[]>`
          select format, count(*)::int as n
          from sbom_snapshots
          group by format`,
    isServiceScoped
      ? Promise.resolve<{ key: string; enabled: boolean }[]>([])
      : db<{ key: string; enabled: boolean }[]>`
          select key, enabled from detections`,
    db`select * from compliance_sla_rules`,
    evaluateAccessReviewScopeHealth(db, asOf),
  ]);

  const deskMetaByControl = new Map(deskMetaRows.map((row) => [row.control_id, row]));
  const drillsByFwControl = new Map<string, ControlDrillSummaryRow[]>();
  for (const drill of drillRows) {
    const key = `${drill.framework}\0${drill.control_id}`;
    const list = drillsByFwControl.get(key) ?? [];
    list.push(drill);
    drillsByFwControl.set(key, list);
  }
  const enabledDetections = new Set(
    detectionRows.filter((row) => row.enabled).map((row) => row.key)
  );
  const sbomTotal = sbomRows.reduce((acc, row) => acc + row.n, 0);
  const cbomTotal = sbomRows
    .filter((row) => row.format === 'cbom_cyclonedx_1_7')
    .reduce((acc, row) => acc + row.n, 0);

  const pqcTlsByVerdict = new Map(pqcTlsRows.map((row) => [row.cnsa2_verdict, row.n]));
  const pqcTlsTotal = pqcTlsRows.reduce((acc, row) => acc + row.n, 0);
  const pqcTlsLegacy = pqcTlsByVerdict.get('legacy_insecure') ?? 0;
  const pqcTlsClassical = pqcTlsByVerdict.get('classical_only') ?? 0;
  const pqcTlsReady =
    (pqcTlsByVerdict.get('compliant') ?? 0) + (pqcTlsByVerdict.get('hybrid_ready') ?? 0);

  // Build per-framework SLA lookup maps.
  const globalSla = new Map<Severity, EffectiveSlaRule>();
  for (const severity of SEVERITIES) {
    const fallback = DEFAULT_SLA_HOURS[severity];
    globalSla.set(severity, {
      framework: null,
      severity,
      remediate_within_hours: fallback.remediate,
      retest_within_hours: fallback.retest,
      escalate_at_pct: fallback.escalate,
    });
  }
  const frameworkSlaOverrides = new Map<ComplianceFramework, Map<Severity, EffectiveSlaRule>>();
  for (const raw of slaRuleRows) {
    const rule = complianceSlaRuleFromRow(raw);
    const effectiveRule: EffectiveSlaRule = {
      framework: rule.framework,
      severity: rule.severity,
      remediate_within_hours: rule.remediate_within_hours,
      retest_within_hours: rule.retest_within_hours,
      escalate_at_pct: rule.escalate_at_pct,
    };
    if (rule.framework === null) {
      globalSla.set(rule.severity, effectiveRule);
    } else {
      let fwMap = frameworkSlaOverrides.get(rule.framework);
      if (fwMap === undefined) {
        fwMap = new Map();
        frameworkSlaOverrides.set(rule.framework, fwMap);
      }
      fwMap.set(rule.severity, effectiveRule);
    }
  }

  const overridesByFramework = new Map<
    ComplianceFramework,
    ReturnType<typeof controlRuleMappingFromRow>[]
  >();
  for (const raw of overrideRows) {
    const row = controlRuleMappingFromRow(raw);
    const list = overridesByFramework.get(row.framework) ?? [];
    list.push(row);
    overridesByFramework.set(row.framework, list);
  }

  // Precompute bounded SQL open-finding + SLA aggregations once per distinct effective SLA profile.
  const slaFingerprint = (slaMap: ReadonlyMap<Severity, EffectiveSlaRule>): string =>
    SEVERITIES.map((sev) => {
      const rule = slaMap.get(sev)!;
      return `${sev}:${rule.remediate_within_hours}:${rule.escalate_at_pct}`;
    }).join('|');

  const frameworkSlaMaps = new Map<ComplianceFramework, Map<Severity, EffectiveSlaRule>>();
  const uniqueSlaProfiles = new Map<string, Map<Severity, EffectiveSlaRule>>();
  for (const framework of targetFrameworks) {
    const slaMap = new Map<Severity, EffectiveSlaRule>(globalSla);
    for (const [sev, override] of frameworkSlaOverrides.get(framework) ?? []) {
      slaMap.set(sev, override);
    }
    frameworkSlaMaps.set(framework, slaMap);
    const key = slaFingerprint(slaMap);
    if (!uniqueSlaProfiles.has(key)) {
      uniqueSlaProfiles.set(key, slaMap);
    }
  }

  const openFindingAggByProfile = new Map<string, OpenFindingSlaAggRow[]>();
  await Promise.all(
    [...uniqueSlaProfiles.entries()].map(async ([profileKey, slaMap]) => {
      const severities = [...SEVERITIES];
      const breachedBefore = severities.map((sev) => {
        const rule = slaMap.get(sev)!;
        return new Date(asOf.getTime() - rule.remediate_within_hours * 3_600_000);
      });
      const atRiskBefore = severities.map((sev) => {
        const rule = slaMap.get(sev)!;
        const windowMs = rule.remediate_within_hours * 3_600_000;
        return new Date(asOf.getTime() - (windowMs * rule.escalate_at_pct) / 100);
      });
      const rows = await db<OpenFindingSlaAggRow[]>`
        with cutoffs(severity, breached_before, at_risk_at_or_before) as (
          select * from unnest(
            ${severities}::text[],
            ${breachedBefore}::timestamptz[],
            ${atRiskBefore}::timestamptz[]
          )
        )
        select f.source,
               f.rule_id,
               f.severity,
               count(*)::int as open_count,
               count(*) filter (where f.first_seen_at < c.breached_before)::int as breached_count,
               count(*) filter (
                 where f.first_seen_at >= c.breached_before
                   and f.first_seen_at <= c.at_risk_at_or_before
               )::int as at_risk_count
        from findings f
        join assets a on a.id = f.asset_id
        left join assets parent_a on parent_a.id = a.parent_id and parent_a.kind = 'repo'
        join cutoffs c on c.severity = f.severity
        where f.status not in ('fixed', 'false_positive', 'accepted_risk', 'retired')
          and ${findingMatchesServiceScopeSql(db, scope)}
        group by f.source, f.rule_id, f.severity
        limit ${SCORECARD_SQL_GROUP_LIMIT}`;
      openFindingAggByProfile.set(profileKey, rows);
    })
  );

  // One finding or desk slot can support several frameworks. Totals over all of them count it once.
  const matchedOpenBuckets = new Map<string, { open: number; breached: number; late: number }>();
  const matchedDeskControls = new Set<string>();
  const totals: DistinctTotals = {
    open_findings: 0,
    sla_breaches: 0,
    sla_at_risk: 0,
    expiring_soon_evidence: 0,
    expired_evidence: 0,
  };

  const scorecards = targetFrameworks.map((framework) => {
    const catalog = loadComplianceCatalog(framework);
    const slaMap = frameworkSlaMaps.get(framework)!;
    const openFindingAggRows = openFindingAggByProfile.get(slaFingerprint(slaMap)) ?? [];

    // Merge catalog mappings with database overrides.
    const ruleMap = new Map<string, EffectiveControlRule>();
    const controlSpecs = new Map<string, ComplianceControlSpec>();
    for (const spec of catalog.controls) {
      controlSpecs.set(spec.id, spec);
      for (const m of spec.mappings) {
        ruleMap.set(`${spec.id}\0${m.rule_prefix.toLowerCase()}`, {
          control_id: spec.id,
          control_title: spec.title,
          desk_control_id: spec.desk_control_id,
          rule_prefix: m.rule_prefix,
          finding_source: m.finding_source,
          enabled: true,
        });
      }
    }
    for (const ov of overridesByFramework.get(framework) ?? []) {
      ruleMap.set(`${ov.control_id}\0${ov.rule_prefix.toLowerCase()}`, {
        control_id: ov.control_id,
        control_title: ov.control_title.text,
        desk_control_id: ov.desk_control_id,
        rule_prefix: ov.rule_prefix,
        finding_source: ov.finding_source,
        enabled: ov.enabled,
      });
    }

    const rulesByControl = new Map<string, EffectiveControlRule[]>();
    const customControls = new Map<string, { title: string; desk_control_id: string | null }>();
    for (const rule of ruleMap.values()) {
      if (!rule.enabled) continue;
      const list = rulesByControl.get(rule.control_id) ?? [];
      list.push(rule);
      rulesByControl.set(rule.control_id, list);
      if (!controlSpecs.has(rule.control_id)) {
        customControls.set(rule.control_id, {
          title: rule.control_title,
          desk_control_id: rule.desk_control_id,
        });
      }
    }

    const allControlIds = [
      ...catalog.controls.map((c) => c.id),
      ...[...customControls.keys()].sort(),
    ];

    // Track distinct matched evidence across controls so framework-level totals count each
    // finding, posture check, PQC asset, TLS probe, SBOM, detection, desk slot, and drill once.
    const fwMatchedOpenBuckets = new Map<string, OpenFindingSlaAggRow>();
    const fwMatchedNonOpenBuckets = new Map<string, FindingStatusAggRow>();
    const fwMatchedPostureBuckets = new Map<string, PostureCheckAggRow>();
    const fwMatchedPqcAssetBuckets = new Map<
      string,
      { primitive: string; asset_type: string; pqc_status: string; n: number }
    >();
    const fwMatchedDetectionKeys = new Set<string>();
    const fwMatchedDeskControls = new Set<string>();
    const fwMatchedDrills = new Map<string, ControlDrillSummaryRow>();
    let fwDrillsExpired = 0;
    let fwDrillsExpiringSoon = 0;
    let fwCountedTls = false;
    let fwCountedSbomAll = false;
    let fwCountedCbomOnly = false;
    const accessReviewControlIds = new Set(ACCESS_REVIEW_CONTROLS_BY_FRAMEWORK[framework] ?? []);
    const accessHealth: AccessReviewScopeHealth = accessScopeHealth;

    const controls = allControlIds.map((controlId) => {
      const spec = controlSpecs.get(controlId);
      const custom = customControls.get(controlId);
      const title = spec?.title ?? custom?.title ?? controlId;
      const category = spec?.category ?? 'Custom Override';
      const description = spec?.description ?? 'Administrator-defined control rule mapping.';
      const deskControlId = spec?.desk_control_id ?? custom?.desk_control_id ?? null;
      const evidenceTypes = new Set(spec?.evidence_types ?? ['findings']);
      const rules = rulesByControl.get(controlId) ?? [];

      let openFindings = 0;
      let acceptedRiskFindings = 0;
      let resolvedFindings = 0;
      let slaBreaches = 0;
      let slaAtRisk = 0;
      const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

      for (const agg of nonOpenFindingRows) {
        const hit = rules.some(
          (rule) =>
            (rule.finding_source === null || rule.finding_source === agg.source) &&
            matchesPrefix(agg.rule_id, rule.rule_prefix)
        );
        if (!hit) continue;
        if (agg.status === 'accepted_risk') {
          acceptedRiskFindings += agg.n;
        } else {
          resolvedFindings += agg.n;
        }
        const bucketKey = `${agg.source}\0${agg.rule_id}\0${agg.status}`;
        if (!fwMatchedNonOpenBuckets.has(bucketKey)) {
          fwMatchedNonOpenBuckets.set(bucketKey, agg);
        }
      }

      for (const agg of openFindingAggRows) {
        const hit = rules.some(
          (rule) =>
            (rule.finding_source === null || rule.finding_source === agg.source) &&
            matchesPrefix(agg.rule_id, rule.rule_prefix)
        );
        if (!hit) continue;
        openFindings += agg.open_count;
        bySeverity[agg.severity] += agg.open_count;
        slaBreaches += agg.breached_count;
        slaAtRisk += agg.at_risk_count;
        const bucketKey = `${agg.source}\0${agg.rule_id}\0${agg.severity}`;
        if (!fwMatchedOpenBuckets.has(bucketKey)) {
          fwMatchedOpenBuckets.set(bucketKey, agg);
        }
      }

      // Evaluate matching posture checks (by engine + rule prefix or engine membership).
      let posturePassed = 0;
      let postureFailed = 0;
      let postureWarned = 0;
      if (evidenceTypes.has('posture_checks')) {
        const engineSet = new Set(spec?.posture_engines ?? []);
        for (const check of postureRows) {
          const matchesRule = rules.some((rule) => matchesPrefix(check.check_id, rule.rule_prefix));
          const matchesEngine =
            engineSet.has(check.engine) &&
            (rules.length === 0 ||
              matchesRule ||
              check.engine === 'cspm' ||
              check.engine === 'kspm' ||
              check.engine === 'host_cis' ||
              check.engine === 'trivy_config');
          if (!matchesRule && !matchesEngine) continue;
          if (check.status === 'pass') posturePassed += check.n;
          else if (check.status === 'fail') postureFailed += check.n;
          else if (check.status === 'warn' || check.status === 'error') postureWarned += check.n;
          else continue;
          const checkKey = `${check.engine}\0${check.check_id}\0${check.status}`;
          if (!fwMatchedPostureBuckets.has(checkKey)) {
            fwMatchedPostureBuckets.set(checkKey, check);
          }
        }
      }

      // Evaluate PQC codebase CBOM assets & live TLS probes.
      let pqcDeprecated = 0;
      let pqcVulnerable2030 = 0;
      let pqcSafeOrHybrid = 0;
      if (evidenceTypes.has('pqc_assets')) {
        for (const row of pqcAssetRows) {
          if (
            framework === 'cnsa2_pqc' &&
            !pqcControlMatchesAsset(controlId, row.primitive, row.asset_type)
          ) {
            continue;
          }
          if (row.pqc_status === 'deprecated_now') pqcDeprecated += row.n;
          else if (row.pqc_status === 'vulnerable_2030') pqcVulnerable2030 += row.n;
          else pqcSafeOrHybrid += row.n;
          const assetKey = `${row.primitive}\0${row.asset_type}\0${row.pqc_status}`;
          if (!fwMatchedPqcAssetBuckets.has(assetKey)) {
            fwMatchedPqcAssetBuckets.set(assetKey, row);
          }
        }
      }
      const tlsEvidence = evidenceTypes.has('pqc_tls') ? pqcTlsTotal : 0;
      const tlsFail = evidenceTypes.has('pqc_tls') ? pqcTlsLegacy : 0;
      const tlsWarn = evidenceTypes.has('pqc_tls') ? pqcTlsClassical : 0;
      const tlsPass = evidenceTypes.has('pqc_tls') ? pqcTlsReady : 0;
      if (tlsEvidence > 0) {
        fwCountedTls = true;
      }

      // Evaluate SBOM / CBOM evidence.
      const sbomEvidence = evidenceTypes.has('sbom')
        ? controlId === 'CNSA-CBOM'
          ? cbomTotal
          : sbomTotal
        : 0;
      if (sbomEvidence > 0) {
        if (controlId === 'CNSA-CBOM') fwCountedCbomOnly = true;
        else fwCountedSbomAll = true;
      }

      // Evaluate enabled behavioral detection rules (deduplicated per control & framework).
      const mappedDetections = [...new Set(spec?.detection_keys ?? [])];
      let enabledMappedDetections = 0;
      if (evidenceTypes.has('detections')) {
        for (const key of mappedDetections) {
          if (enabledDetections.has(key)) {
            enabledMappedDetections += 1;
            fwMatchedDetectionKeys.add(key);
          }
        }
      }

      // Approved, non-expired desk control evidence slots + owner/review/expiry metadata.
      const deskMeta = deskControlId === null ? undefined : deskMetaByControl.get(deskControlId);
      const approvedDesk = deskMeta?.approved ?? 0;
      const expiredDesk = deskMeta?.expired ?? 0;
      if (deskControlId !== null && deskMeta !== undefined) {
        fwMatchedDeskControls.add(deskControlId);
      }

      // Control drill records for (framework, controlId).
      const loggedDrills = drillsByFwControl.get(`${framework}\0${controlId}`) ?? [];
      const controlDrills = loggedDrills.filter((drill) => drillCounts(drill, asOf));
      let passedValidDrills = 0;
      let drillIssues = 0;
      let drillExpired = 0;
      let drillExpiringSoon = 0;
      let evaluatedDrills = 0;
      let latestDrillReviewedAt: Date | null = null;
      let earliestDrillExpiry: Date | null = null;
      for (const drill of loggedDrills) fwMatchedDrills.set(drill.id, drill);
      for (const drill of controlDrills) {
        if (drill.outcome !== 'scheduled') evaluatedDrills += 1;
        if (
          drill.reviewed_at &&
          (latestDrillReviewedAt === null ||
            drill.reviewed_at.getTime() > latestDrillReviewedAt.getTime())
        ) {
          latestDrillReviewedAt = drill.reviewed_at;
        }
      }
      for (const drill of decidingDrills(controlDrills)) {
        const isExpired = drill.expires_at !== null && drill.expires_at.getTime() <= asOf.getTime();
        const isExpiringSoon =
          !isExpired &&
          drill.expires_at !== null &&
          drill.expires_at.getTime() <= expiringCutoff.getTime();
        if (isExpired) drillExpired += 1;
        if (isExpiringSoon) drillExpiringSoon += 1;
        if (drill.outcome === 'issues_found') {
          drillIssues += 1;
        } else if (drill.outcome === 'passed' && !isExpired) {
          passedValidDrills += 1;
        }
        if (
          drill.expires_at &&
          (earliestDrillExpiry === null ||
            drill.expires_at.getTime() < earliestDrillExpiry.getTime())
        ) {
          earliestDrillExpiry = drill.expires_at;
        }
      }
      fwDrillsExpired += drillExpired;
      fwDrillsExpiringSoon += drillExpiringSoon;
      const newestDrill = controlDrills[0] ?? null;
      const latestDrill =
        newestDrill === null
          ? null
          : latestDrillSummarySchema.parse({
              id: newestDrill.id,
              drill_kind: newestDrill.drill_kind,
              title: untrusted(newestDrill.title),
              outcome: newestDrill.outcome,
              owner_name:
                newestDrill.owner_name === null ? null : untrusted(newestDrill.owner_name),
              performed_at: newestDrill.performed_at,
              reviewed_at: newestDrill.reviewed_at,
              next_due_at: newestDrill.next_due_at,
              expires_at: newestDrill.expires_at,
              expired:
                newestDrill.expires_at !== null &&
                newestDrill.expires_at.getTime() <= asOf.getTime(),
            });

      const ownerName = deskMeta?.owner_name ?? newestDrill?.owner_name ?? null;
      const lastReviewedAt =
        deskMeta?.last_reviewed_at && latestDrillReviewedAt
          ? deskMeta.last_reviewed_at.getTime() >= latestDrillReviewedAt.getTime()
            ? deskMeta.last_reviewed_at
            : latestDrillReviewedAt
          : (deskMeta?.last_reviewed_at ?? latestDrillReviewedAt ?? null);
      const earliestExpiryAt =
        deskMeta?.earliest_expiry_at && earliestDrillExpiry
          ? deskMeta.earliest_expiry_at.getTime() <= earliestDrillExpiry.getTime()
            ? deskMeta.earliest_expiry_at
            : earliestDrillExpiry
          : (deskMeta?.earliest_expiry_at ?? earliestDrillExpiry ?? null);
      const expiringSoonCount = (deskMeta?.expiring_soon ?? 0) + drillExpiringSoon;
      const expiredEvidenceCount = expiredDesk + drillExpired;

      const positiveEvidence =
        resolvedFindings +
        posturePassed +
        pqcSafeOrHybrid +
        tlsPass +
        sbomEvidence +
        enabledMappedDetections +
        approvedDesk +
        passedValidDrills;

      // Count each distinct evidence item once per control (no TLS pass or expired-drill double-count).
      const totalEvidence =
        resolvedFindings +
        openFindings +
        acceptedRiskFindings +
        posturePassed +
        postureFailed +
        postureWarned +
        pqcSafeOrHybrid +
        pqcDeprecated +
        pqcVulnerable2030 +
        tlsEvidence +
        sbomEvidence +
        enabledMappedDetections +
        approvedDesk +
        expiredDesk +
        evaluatedDrills;

      const isAccessReviewControl = accessReviewControlIds.has(controlId);
      const controlEmptyScopeWarning = isAccessReviewControl && accessHealth.empty_scope_warning;
      const controlScopeWarnings = controlEmptyScopeWarning ? [...accessHealth.scope_warnings] : [];

      let status: ComplianceControlStatus;
      if (openFindings > 0 || postureFailed > 0 || pqcDeprecated > 0 || tlsFail > 0) {
        status = 'fail';
      } else if (
        acceptedRiskFindings > 0 ||
        postureWarned > 0 ||
        pqcVulnerable2030 > 0 ||
        tlsWarn > 0 ||
        slaAtRisk > 0 ||
        drillIssues > 0 ||
        expiredEvidenceCount > 0
      ) {
        status = 'warn';
      } else if (positiveEvidence > 0) {
        status = controlEmptyScopeWarning ? 'warn' : 'pass';
      } else {
        status = 'not_run';
      }

      return controlScoreSchema.parse({
        control_id: controlId,
        control_title: untrusted(title),
        category,
        description,
        status,
        desk_control_id: deskControlId,
        desk_approved_evidence: approvedDesk,
        evidence_owner: ownerName === null ? null : untrusted(ownerName),
        last_reviewed_at: lastReviewedAt,
        earliest_expiry_at: earliestExpiryAt,
        expiring_soon_count: expiringSoonCount,
        expired_evidence_count: expiredEvidenceCount,
        drill_count: loggedDrills.length,
        latest_drill: latestDrill,
        evidence_count: totalEvidence,
        open_findings: openFindings,
        accepted_risk_findings: acceptedRiskFindings,
        sla_breaches: slaBreaches,
        sla_at_risk: slaAtRisk,
        posture_passed: posturePassed,
        posture_failed: postureFailed,
        posture_warned: postureWarned,
        empty_scope_warning: controlEmptyScopeWarning,
        scope_warnings: controlScopeWarnings,
        rule_prefixes: [...new Set(rules.map((r) => r.rule_prefix))].sort(),
        by_severity: bySeverity,
      });
    });

    const passCount = controls.filter((c) => c.status === 'pass').length;
    const failCount = controls.filter((c) => c.status === 'fail').length;
    const warnCount = controls.filter((c) => c.status === 'warn').length;
    const notRunCount = controls.filter((c) => c.status === 'not_run').length;
    const readinessPct =
      controls.length === 0 ? 0 : Math.round((passCount / controls.length) * 1000) / 10;

    let fwOpenCount = 0;
    let fwBreachedCount = 0;
    let fwAtRiskCount = 0;
    for (const [key, bucket] of fwMatchedOpenBuckets) {
      fwOpenCount += bucket.open_count;
      fwBreachedCount += bucket.breached_count;
      fwAtRiskCount += bucket.at_risk_count;
      // Both SLA counts are "first seen before a cutoff", so in one bucket the strictest framework's
      // findings include those of every other framework and the largest count is the distinct one.
      const seen = matchedOpenBuckets.get(key) ?? { open: 0, breached: 0, late: 0 };
      matchedOpenBuckets.set(key, {
        open: Math.max(seen.open, bucket.open_count),
        breached: Math.max(seen.breached, bucket.breached_count),
        late: Math.max(seen.late, bucket.breached_count + bucket.at_risk_count),
      });
    }

    let fwUniqueEvidence = fwOpenCount;
    for (const bucket of fwMatchedNonOpenBuckets.values()) {
      fwUniqueEvidence += bucket.n;
    }
    for (const check of fwMatchedPostureBuckets.values()) {
      fwUniqueEvidence += check.n;
    }
    for (const asset of fwMatchedPqcAssetBuckets.values()) {
      fwUniqueEvidence += asset.n;
    }
    if (fwCountedTls) {
      fwUniqueEvidence += pqcTlsTotal;
    }
    if (fwCountedSbomAll) {
      fwUniqueEvidence += sbomTotal;
    } else if (fwCountedCbomOnly) {
      fwUniqueEvidence += cbomTotal;
    }
    fwUniqueEvidence += fwMatchedDetectionKeys.size;

    let fwExpiringSoon = fwDrillsExpiringSoon;
    let fwExpired = fwDrillsExpired;
    totals.expiring_soon_evidence += fwDrillsExpiringSoon;
    totals.expired_evidence += fwDrillsExpired;
    for (const deskId of fwMatchedDeskControls) {
      const meta = deskMetaByControl.get(deskId);
      if (!meta) continue;
      matchedDeskControls.add(deskId);
      fwUniqueEvidence += meta.approved + meta.expired;
      fwExpiringSoon += meta.expiring_soon;
      fwExpired += meta.expired;
    }
    for (const drill of fwMatchedDrills.values()) {
      if (drill.outcome !== 'scheduled' && drillCounts(drill, asOf)) fwUniqueEvidence += 1;
    }

    const fwHasAccessReviewControls = controls.some((c) =>
      accessReviewControlIds.has(c.control_id)
    );
    const fwScopeWarnings: string[] = [];
    if (fwHasAccessReviewControls && accessHealth.empty_scope_warning) {
      fwScopeWarnings.push(...accessHealth.scope_warnings);
    }
    if (isServiceScoped && scope.workspaces.length === 0) {
      fwScopeWarnings.push(
        `Service "${scope.serviceName ?? 'Unknown'}" has 0 attached workspaces. Attach at least one repository workspace before relying on service-scoped automated check coverage.`
      );
    }
    const fwEmptyScopeWarning = fwScopeWarnings.length > 0;

    return frameworkScorecardSchema.parse({
      framework,
      name: catalog.name,
      version: catalog.version,
      url: catalog.url,
      description: catalog.description,
      total_controls: controls.length,
      pass_controls: passCount,
      fail_controls: failCount,
      warn_controls: warnCount,
      not_run_controls: notRunCount,
      readiness_pct: readinessPct,
      automated_coverage_pct: readinessPct,
      coverage_scope: buildCoverageScope(scope, controls.length, notRunCount),
      not_audit_attestation_notice: NOT_AUDIT_ATTESTATION_NOTICE,
      open_findings: fwOpenCount,
      sla_breaches: fwBreachedCount,
      sla_at_risk: fwAtRiskCount,
      unique_evidence_count: fwUniqueEvidence,
      deduped_evidence_count: fwUniqueEvidence,
      drills_recorded: fwMatchedDrills.size,
      expiring_soon_evidence: fwExpiringSoon,
      expired_evidence: fwExpired,
      empty_scope_warning: fwEmptyScopeWarning,
      scope_warnings: fwScopeWarnings,
      milestones: catalog.milestones ?? [],
      controls,
    });
  });

  for (const bucket of matchedOpenBuckets.values()) {
    totals.open_findings += bucket.open;
    totals.sla_breaches += bucket.breached;
    totals.sla_at_risk += bucket.late - bucket.breached;
  }
  for (const deskId of matchedDeskControls) {
    const meta = deskMetaByControl.get(deskId);
    totals.expiring_soon_evidence += meta?.expiring_soon ?? 0;
    totals.expired_evidence += meta?.expired ?? 0;
  }
  const slaOverrides = targetFrameworks.flatMap((framework) =>
    [...SEVERITIES]
      .reverse()
      .map((severity) => frameworkSlaOverrides.get(framework)?.get(severity))
      .filter((rule): rule is EffectiveSlaRule => rule !== undefined)
  );
  return { scorecards, totals, slaOverrides };
}

const csvValue = (value: string | number | null): string =>
  typeof value === 'number' ? String(value) : csvCell(value ?? '');

/**
 * Readers skip lines that start with `#`, so a comment is not quoted as a whole. A spreadsheet still
 * splits it at its commas, so no part may start as a formula or open a quoted cell.
 */
const csvComment = (text: string): string =>
  `# ${text.replace(/[\r\n]+/g, ' ').replace(/,(?=\s*["=+\-@])/g, ",'")}\n`;

function renderEvidenceBundle(
  format: ComplianceExportFormat,
  framework: ComplianceExportFramework,
  asOf: Date,
  { scorecards, totals: distinct }: ScorecardEvaluation,
  slaRules: readonly EffectiveSlaRule[],
  slaOverrides: readonly EffectiveSlaRule[],
  coverageScope: ComplianceCoverageScope,
  clockPolicy: ClockPolicy,
  installation: InstallationIdentity
): { content: string; filename: string } {
  const day = asOf.toISOString().slice(0, 10);
  const scopeSlug =
    coverageScope.mode === 'service' && coverageScope.service_name
      ? `-${coverageScope.service_name.text
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-+|-+$/g, '')
          .slice(0, 40)}`
      : '';
  const totals = {
    frameworks: scorecards.length,
    total_controls: scorecards.reduce((n, f) => n + f.total_controls, 0),
    pass_controls: scorecards.reduce((n, f) => n + f.pass_controls, 0),
    fail_controls: scorecards.reduce((n, f) => n + f.fail_controls, 0),
    warn_controls: scorecards.reduce((n, f) => n + f.warn_controls, 0),
    not_run_controls: scorecards.reduce((n, f) => n + f.not_run_controls, 0),
    open_findings: distinct.open_findings,
    sla_breaches: distinct.sla_breaches,
    sla_at_risk: distinct.sla_at_risk,
    drills_recorded: scorecards.reduce((n, f) => n + f.drills_recorded, 0),
    expiring_soon_evidence: distinct.expiring_soon_evidence,
    expired_evidence: distinct.expired_evidence,
  };

  // One rule per severity only. An override here would replace the global rule for every framework.
  const clockReconciliation = buildClockReconciliationSummary(clockPolicy, slaRules);
  const listedSlaRules = [...slaRules, ...slaOverrides];

  if (format === 'json') {
    const payload = {
      format: 'panoptes-compliance-evidence-v2',
      installation,
      framework,
      as_of: asOf.toISOString(),
      note: COMPLIANCE_EVIDENCE_NOTE,
      not_audit_attestation_notice: NOT_AUDIT_ATTESTATION_NOTICE,
      coverage_scope: {
        ...coverageScope,
        service_name: coverageScope.service_name?.text ?? null,
        repositories: coverageScope.repositories.map((r) => r.text),
      },
      clock_policy: clockPolicy,
      clock_reconciliation: clockReconciliation,
      totals,
      sla_rules: listedSlaRules,
      frameworks: scorecards.map((fw) => ({
        framework: fw.framework,
        name: fw.name,
        version: fw.version,
        url: fw.url,
        total_controls: fw.total_controls,
        pass_controls: fw.pass_controls,
        fail_controls: fw.fail_controls,
        warn_controls: fw.warn_controls,
        not_run_controls: fw.not_run_controls,
        readiness_pct: fw.readiness_pct,
        automated_coverage_pct: fw.automated_coverage_pct,
        open_findings: fw.open_findings,
        sla_breaches: fw.sla_breaches,
        sla_at_risk: fw.sla_at_risk,
        unique_evidence_count: fw.unique_evidence_count,
        deduped_evidence_count: fw.deduped_evidence_count,
        drills_recorded: fw.drills_recorded,
        expiring_soon_evidence: fw.expiring_soon_evidence,
        expired_evidence: fw.expired_evidence,
        empty_scope_warning: fw.empty_scope_warning,
        scope_warnings: fw.scope_warnings,
        milestones: fw.milestones,
        controls: fw.controls.map((c) => ({
          ...c,
          control_title: c.control_title.text,
          evidence_owner: c.evidence_owner?.text ?? null,
          latest_drill: c.latest_drill
            ? {
                ...c.latest_drill,
                title: c.latest_drill.title.text,
                owner_name: c.latest_drill.owner_name?.text ?? null,
              }
            : null,
        })),
      })),
    };
    return {
      content: `${JSON.stringify(payload, null, 2)}\n`,
      filename: `panoptes-compliance-${framework}${scopeSlug}-${day}.json`,
    };
  }

  if (format === 'csv') {
    const header = [
      'framework',
      'control_id',
      'category',
      'control_title',
      'status',
      'open_findings',
      'accepted_risk_findings',
      'sla_breaches',
      'sla_at_risk',
      'evidence_count',
      'evidence_owner',
      'last_reviewed_at',
      'earliest_expiry_at',
      'drill_count',
      'latest_drill_outcome',
      'posture_passed',
      'posture_failed',
      'posture_warned',
      'desk_control_id',
      'desk_approved_evidence',
    ].join(',');
    const rows = scorecards.flatMap((fw) =>
      fw.controls.map((c) =>
        [
          fw.framework,
          c.control_id,
          c.category,
          c.control_title.text,
          c.status,
          c.open_findings,
          c.accepted_risk_findings,
          c.sla_breaches,
          c.sla_at_risk,
          c.evidence_count,
          c.evidence_owner?.text ?? null,
          c.last_reviewed_at?.toISOString() ?? null,
          c.earliest_expiry_at?.toISOString() ?? null,
          c.drill_count,
          c.latest_drill?.outcome ?? null,
          c.posture_passed,
          c.posture_failed,
          c.posture_warned,
          c.desk_control_id,
          c.desk_approved_evidence,
        ]
          .map(csvValue)
          .join(',')
      )
    );
    return {
      content:
        `# ${COMPLIANCE_EVIDENCE_NOTE}\n` +
        `# ${NOT_AUDIT_ATTESTATION_NOTICE}\n` +
        csvComment(`Installation: ${formatInstallationLabel(installation)}`) +
        csvComment(`Scope: ${coverageScope.summary}`) +
        `# Clock policy: ${clockPolicy.explanation}\n` +
        `# Clock starts: work_queue=${clockReconciliation.work_queue_clock_start}, framework_sla=${clockReconciliation.framework_sla_clock_start}\n` +
        `# Critical windows: workflow=${clockPolicy.work_queue_deadline.critical_hours}h (${clockPolicy.work_queue_deadline.critical_days}d), framework_sla=${clockPolicy.framework_remediation_sla.critical_hours}h, retest=${clockReconciliation.critical_retest_hours}h, escalate_at=${clockReconciliation.escalate_at_pct}% (${clockReconciliation.critical_at_risk_after_hours}h), due_week=${clockReconciliation.work_queue_week_window_days}d\n` +
        (slaOverrides.length === 0
          ? ''
          : `# Framework SLA overrides: ${slaOverrides
              .map((r) => `${r.framework} ${r.severity}=${r.remediate_within_hours}h`)
              .join('; ')}\n`) +
        `# Policy divergence warning: ${clockReconciliation.policy_divergence_warning ? (clockReconciliation.policy_divergence_summary ?? 'yes') : 'none'}\n` +
        `# Lifecycle rules: open/triaged active; awaiting_promotion tracks ${clockReconciliation.critical_retest_hours}h critical retest; dismissed (false_positive/accepted_risk/retired) excluded from breaches; reopened keeps first_seen_at; PR-only (pull:<repo>#<n>) included while active.\n` +
        `${header}\n${rows.join('\n')}\n`,
      filename: `panoptes-compliance-${framework}${scopeSlug}-${day}.csv`,
    };
  }

  if (format === 'oscal_summary') {
    const oscal = {
      'assessment-results': {
        'oscal-version': '1.1.2',
        metadata: {
          title: `Panoptes Automated Check Coverage Summary (${framework}) -- Not an Audit Attestation`,
          'last-modified': asOf.toISOString(),
          version: '2.0.0',
          remarks: `${COMPLIANCE_EVIDENCE_NOTE} ${NOT_AUDIT_ATTESTATION_NOTICE}`,
          props: [
            { name: 'instance_name', value: installation.instance_name },
            ...(installation.host ? [{ name: 'host', value: installation.host }] : []),
            ...(installation.public_origin
              ? [{ name: 'public_origin', value: installation.public_origin }]
              : []),
            { name: 'work_queue_clock_start', value: clockReconciliation.work_queue_clock_start },
            {
              name: 'framework_sla_clock_start',
              value: clockReconciliation.framework_sla_clock_start,
            },
            {
              name: 'critical_workflow_hours',
              value: String(clockPolicy.work_queue_deadline.critical_hours),
            },
            {
              name: 'critical_framework_sla_hours',
              value: String(clockPolicy.framework_remediation_sla.critical_hours),
            },
            {
              name: 'critical_retest_hours',
              value: String(clockReconciliation.critical_retest_hours),
            },
            { name: 'escalate_at_pct', value: String(clockReconciliation.escalate_at_pct) },
            {
              name: 'critical_at_risk_after_hours',
              value: String(clockReconciliation.critical_at_risk_after_hours),
            },
            {
              name: 'policy_divergence_warning',
              value: String(clockReconciliation.policy_divergence_warning),
            },
            ...(clockReconciliation.policy_divergence_summary
              ? [
                  {
                    name: 'policy_divergence_summary',
                    value: clockReconciliation.policy_divergence_summary,
                  },
                ]
              : []),
            {
              name: 'lifecycle_inclusion_rules',
              value: Object.entries(clockReconciliation.lifecycle_inclusion_rules)
                .map(([k, v]) => `${k}: ${v}`)
                .join(' | '),
            },
          ],
        },
        results: scorecards.map((fw) => ({
          title: `${fw.name} (${fw.version})`,
          start: asOf.toISOString(),
          props: [
            { name: 'framework_id', value: fw.framework },
            { name: 'scope_mode', value: coverageScope.mode },
            ...(coverageScope.service_id === null
              ? []
              : [{ name: 'service_id', value: coverageScope.service_id }]),
            ...(coverageScope.service_name === null
              ? []
              : [{ name: 'service_name', value: coverageScope.service_name.text }]),
            ...(coverageScope.repositories.length === 0
              ? []
              : [
                  {
                    name: 'repositories',
                    value: coverageScope.repositories.map((r) => r.text).join(','),
                  },
                ]),
            { name: 'automated_coverage_pct', value: String(fw.automated_coverage_pct) },
            { name: 'readiness_pct', value: String(fw.readiness_pct) },
            { name: 'open_findings', value: String(fw.open_findings) },
            { name: 'sla_breaches', value: String(fw.sla_breaches) },
            { name: 'sla_at_risk', value: String(fw.sla_at_risk) },
            { name: 'unique_evidence_count', value: String(fw.unique_evidence_count) },
            { name: 'drills_recorded', value: String(fw.drills_recorded) },
            { name: 'expiring_soon_evidence', value: String(fw.expiring_soon_evidence) },
            { name: 'expired_evidence', value: String(fw.expired_evidence) },
            { name: 'empty_scope_warning', value: String(fw.empty_scope_warning) },
            {
              name: 'work_queue_critical_hours',
              value: String(clockPolicy.work_queue_deadline.critical_hours),
            },
            {
              name: 'framework_sla_critical_hours',
              value: String(
                slaOverrides.find((r) => r.framework === fw.framework && r.severity === 'critical')
                  ?.remediate_within_hours ?? clockPolicy.framework_remediation_sla.critical_hours
              ),
            },
          ],
          observations: fw.controls.map((c) => ({
            'control-id': c.control_id,
            title: c.control_title.text,
            status: c.status,
            'evidence-count': c.evidence_count,
            'evidence-owner': c.evidence_owner?.text ?? null,
            'last-reviewed-at': c.last_reviewed_at?.toISOString() ?? null,
            'earliest-expiry-at': c.earliest_expiry_at?.toISOString() ?? null,
            'expiring-soon-count': c.expiring_soon_count,
            'expired-evidence-count': c.expired_evidence_count,
            'drill-count': c.drill_count,
            'latest-drill-outcome': c.latest_drill?.outcome ?? null,
            'open-findings': c.open_findings,
            'accepted-risk-findings': c.accepted_risk_findings,
            'sla-breaches': c.sla_breaches,
            'sla-at-risk': c.sla_at_risk,
            'desk-approved-evidence': c.desk_approved_evidence,
          })),
        })),
      },
    };
    return {
      content: `${JSON.stringify(oscal, null, 2)}\n`,
      filename: `panoptes-oscal-${framework}${scopeSlug}-${day}.json`,
    };
  }

  // Markdown evidence summary (explicitly non-audit-attestation).
  const lines: string[] = [
    `# Panoptes Compliance Evidence Bundle (${framework}) -- Automated Check Coverage (Not an Audit Attestation)`,
    '',
    `- Installation: ${formatInstallationLabel(installation)}`,
    `- Generated at: ${asOf.toISOString()}`,
    `- Framework filter: ${framework}`,
    `- Evaluation scope: ${coverageScope.summary}`,
    `- Notice: ${COMPLIANCE_EVIDENCE_NOTE}`,
    `- Non-attestation boundary: ${NOT_AUDIT_ATTESTATION_NOTICE}`,
    `- Clock policy: ${clockPolicy.explanation}`,
    `- At-risk vs due-soon windows: ${clockPolicy.at_risk_vs_due_soon_note}`,
    '',
    '## Automated Check Coverage Summary (Not an Audit Attestation)',
    '',
    '| Framework | Version | Pass | Warn | Fail | Not Run | Automated Check Coverage | Open Findings | SLA Breaches | SLA At Risk | Unique Evidence |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const fw of scorecards) {
    lines.push(
      `| ${fw.name} | ${fw.version} | ${fw.pass_controls} | ${fw.warn_controls} | ${fw.fail_controls} | ${fw.not_run_controls} | ${fw.automated_coverage_pct}% | ${fw.open_findings} | ${fw.sla_breaches} | ${fw.sla_at_risk} | ${fw.unique_evidence_count} |`
    );
  }
  const allScopeWarnings = [...new Set(scorecards.flatMap((fw) => fw.scope_warnings))];
  if (allScopeWarnings.length > 0) {
    lines.push('', '## Scope Warnings', '');
    for (const warning of allScopeWarnings) {
      lines.push(`- ${warning}`);
    }
  }
  lines.push(
    '',
    '## Remediation SLA Policy vs Work Queue Deadlines (Dual-Clock Reconciliation)',
    '',
    `- Work queue critical deadline (workflow_policy, clock start \`${clockReconciliation.work_queue_clock_start}\`): ${clockPolicy.work_queue_deadline.critical_days} days (${clockPolicy.work_queue_deadline.critical_hours} hours); due=week window: next ${clockPolicy.work_queue_week_window_days} days`,
    `- Framework remediation critical SLA (compliance_sla_rules, clock start \`${clockReconciliation.framework_sla_clock_start}\`): ${clockPolicy.framework_remediation_sla.critical_hours} hours (retest ${clockReconciliation.critical_retest_hours} hours; at risk after ${clockPolicy.escalate_at_pct}% / ${clockPolicy.critical_at_risk_after_hours} hours)`,
    `- Policy divergence warning: ${clockReconciliation.policy_divergence_warning ? (clockReconciliation.policy_divergence_summary ?? 'Yes') : 'None (work queue and compliance SLA windows match)'}`,
    '',
    '### Earliest Applicable Deadline by Severity',
    '',
    '| Severity | Workflow Deadline (h) | Framework SLA (h) | Retest (h) | Escalate At (%) | At Risk After (h) | Governing Clock | Divergence |',
    '| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |',
    ...clockReconciliation.by_severity.map(
      (row) =>
        `| ${row.severity} | ${row.workflow_hours ?? 'None'} | ${row.framework_sla_hours} | ${row.retest_within_hours} | ${row.escalate_at_pct}% | ${row.at_risk_after_hours} | ${row.governing_clock} | ${row.policy_divergence_warning ? 'Yes' : 'No'} |`
    ),
    '',
    '### Lifecycle Inclusion and Exclusion Rules',
    '',
    ...Object.entries(clockReconciliation.lifecycle_inclusion_rules).map(
      ([stateKey, ruleText]) => `- **${stateKey}:** ${ruleText}`
    ),
    '',
    ...(slaOverrides.length === 0
      ? []
      : ['A framework row below replaces the global row of its severity for that framework.', '']),
    '| Severity | Scope | Remediate Within (Hours) | Retest Within (Hours) | Escalate At (%) |',
    '| --- | --- | ---: | ---: | ---: |'
  );
  for (const rule of listedSlaRules) {
    lines.push(
      `| ${rule.severity} | ${rule.framework ?? 'global'} | ${rule.remediate_within_hours} | ${rule.retest_within_hours} | ${rule.escalate_at_pct}% |`
    );
  }

  for (const fw of scorecards) {
    lines.push('', `## ${fw.name} (${fw.version})`, '');
    if (fw.milestones.length > 0) {
      lines.push('### Milestones', '');
      for (const m of fw.milestones) {
        lines.push(`- **${m.date} -- ${m.label}:** ${m.description}`);
      }
      lines.push('');
    }
    lines.push(
      '| Control | Category | Title | Status | Owner | Last Reviewed | Expiry | Drills | Open | Accepted | SLA Breaches | Evidence |',
      '| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |'
    );
    for (const c of fw.controls) {
      const safeTitle = c.control_title.text.replaceAll('|', '\\|');
      const safeOwner = (c.evidence_owner?.text ?? 'Unassigned').replaceAll('|', '\\|');
      const reviewed = c.last_reviewed_at ? c.last_reviewed_at.toISOString().slice(0, 10) : 'None';
      const expiry = c.earliest_expiry_at
        ? c.earliest_expiry_at.toISOString().slice(0, 10)
        : 'None';
      lines.push(
        `| ${c.control_id} | ${c.category} | ${safeTitle} | ${c.status} | ${safeOwner} | ${reviewed} | ${expiry} | ${c.drill_count} | ${c.open_findings} | ${c.accepted_risk_findings} | ${c.sla_breaches} | ${c.evidence_count} |`
      );
    }
  }
  lines.push('');
  return {
    content: lines.join('\n'),
    filename: `panoptes-compliance-${framework}${scopeSlug}-${day}.md`,
  };
}

export const complianceFrameworksList = defineCapability({
  name: 'compliance.frameworks_list',
  title: 'List compliance framework catalogs',
  description:
    'Returns metadata for all 7 declarative Panoptes compliance framework catalogs (SOC 2, ISO/IEC 27001:2022, NIST CSF 2.0, CIS v8.1, OWASP ASVS, OWASP LLM/MCP, and NSA CNSA 2.0 PQC) along with clock_policy contrasting work queue deadlines with framework remediation SLAs and an explicit non-attestation notice.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: z.object({
    items: z.array(
      z.object({
        framework: z.enum(COMPLIANCE_FRAMEWORKS),
        name: z.string(),
        version: z.string(),
        url: z.url(),
        description: z.string(),
        control_count: z.int().min(1),
        categories: z.array(z.string()),
        milestones: z.array(catalogMilestoneSchema),
      })
    ),
    clock_policy: clockPolicySchema,
    not_audit_attestation_notice: z.string(),
  }),
  async handler(ctx) {
    const items = loadAllComplianceCatalogs().map((catalog) => ({
      framework: catalog.id,
      name: catalog.name,
      version: catalog.version,
      url: catalog.url,
      description: catalog.description,
      control_count: catalog.controls.length,
      categories: [...new Set(catalog.controls.map((c) => c.category))],
      milestones: catalog.milestones ?? [],
    }));
    const clock_policy = await loadClockPolicy(ctx.db, null);
    return {
      items,
      clock_policy,
      not_audit_attestation_notice: NOT_AUDIT_ATTESTATION_NOTICE,
    };
  },
});

export const complianceScorecardGet = defineCapability({
  name: 'compliance.scorecard_get',
  title: 'Evaluate compliance framework scorecard',
  description:
    'Evaluates live Panoptes findings (excluding retired findings), posture checks, PQC assets, TLS 1.3 probes, SBOM snapshots, detection rules, approved desk control evidence, operational drills, and severity SLAs against one or all 7 compliance frameworks, either installation-wide or scoped to a single service_id. Includes explicit clock_policy, coverage_scope, and non-audit-attestation notice.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_FRAMEWORKS).optional(),
    service_id: z.guid().toLowerCase().nullable().optional(),
  }),
  output: z.object({
    as_of: z.date(),
    note: z.string(),
    not_audit_attestation_notice: z.string(),
    coverage_scope: complianceCoverageScopeSchema,
    clock_policy: clockPolicySchema,
    empty_scope_warning: z.boolean(),
    scope_warnings: z.array(z.string()),
    frameworks: z.array(frameworkScorecardSchema),
  }),
  async handler(ctx, input) {
    const asOf = ctx.now();
    const scope = await resolveServiceScope(ctx.db, input.service_id ?? null);
    const targetFrameworks: readonly ComplianceFramework[] =
      input.framework === undefined ? COMPLIANCE_FRAMEWORKS : [input.framework];
    const [{ scorecards: frameworks }, clock_policy] = await Promise.all([
      evaluateScorecards(ctx.db, asOf, targetFrameworks, scope),
      loadClockPolicy(ctx.db, input.framework ?? null),
    ]);
    const totalControls = frameworks.reduce((n, f) => n + f.total_controls, 0);
    const notRunControls = frameworks.reduce((n, f) => n + f.not_run_controls, 0);
    const scopeWarnings = [...new Set(frameworks.flatMap((f) => f.scope_warnings))];
    return {
      as_of: asOf,
      note: COMPLIANCE_EVIDENCE_NOTE,
      not_audit_attestation_notice: NOT_AUDIT_ATTESTATION_NOTICE,
      coverage_scope: buildCoverageScope(scope, totalControls, notRunControls),
      clock_policy,
      empty_scope_warning: scopeWarnings.length > 0,
      scope_warnings: scopeWarnings,
      frameworks,
    };
  },
});

export const complianceSlaList = defineCapability({
  name: 'compliance.sla_list',
  title: 'List compliance remediation SLA rules',
  description:
    'Returns global and framework-specific remediation, retest, and escalation SLA thresholds by severity.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_FRAMEWORKS).optional(),
  }),
  output: z.object({
    items: z.array(complianceSlaRuleSchema),
  }),
  async handler(ctx, input) {
    const rows = await ctx.db`
      select * from compliance_sla_rules
      where true
        ${
          input.framework === undefined
            ? ctx.db``
            : ctx.db`and (framework is null or framework = ${input.framework})`
        }
      order by framework nulls first,
        array_position(${[...SEVERITIES]}::text[], severity) desc`;
    return {
      items: rows.map(complianceSlaRuleFromRow),
    };
  },
});

export const complianceSlaSet = defineCapability({
  name: 'compliance.sla_set',
  title: 'Set compliance remediation SLA rule',
  description:
    'Creates or updates a global (framework = null) or framework-specific remediation, retest, and escalation SLA rule for a severity level. Requires an active administrator session.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_FRAMEWORKS).nullable().default(null),
    severity: z.enum(SEVERITIES),
    remediate_within_hours: z.int().min(1).max(8760),
    retest_within_hours: z.int().min(1).max(2160).default(72),
    escalate_at_pct: z.int().min(10).max(99).default(80),
  }),
  output: complianceSlaRuleSchema,
  async handler(ctx, input) {
    const adminId = await requireActiveAdmin(ctx);
    const now = ctx.now();
    const [saved] = await ctx.db`
      insert into compliance_sla_rules
        (framework, severity, remediate_within_hours, retest_within_hours, escalate_at_pct,
         updated_by, updated_at)
      values
        (${input.framework}, ${input.severity}, ${input.remediate_within_hours},
         ${input.retest_within_hours}, ${input.escalate_at_pct}, ${adminId}, ${now})
      on conflict (framework, severity) do update set
        remediate_within_hours = excluded.remediate_within_hours,
        retest_within_hours = excluded.retest_within_hours,
        escalate_at_pct = excluded.escalate_at_pct,
        updated_by = excluded.updated_by,
        updated_at = excluded.updated_at
      returning *`;
    if (!saved) {
      throw new PanoptesError('internal', 'Failed to save compliance SLA rule.');
    }
    return complianceSlaRuleFromRow(saved);
  },
});

export const complianceEvidenceExport = defineCapability({
  name: 'compliance.evidence_export',
  title: 'Export SHA-256 compliance evidence summary',
  description:
    'Generates a deterministic automated check coverage summary bundle in JSON, CSV, Markdown, or OSCAL summary format for one or all 7 frameworks (installation-wide or scoped to a single service_id), stores its SHA-256 content digest in compliance_evidence_exports, and returns the bundle with an explicit non-audit-attestation notice.',
  scope: 'run',
  write: true,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_EXPORT_FRAMEWORKS).default('all'),
    format: z.enum(COMPLIANCE_EXPORT_FORMATS).default('markdown'),
    service_id: z.guid().toLowerCase().nullable().optional(),
  }),
  output: z.object({
    export: complianceEvidenceExportSchema,
    installation: installationIdentitySchema,
    filename: z.string(),
    digest_sha256: z.string().regex(/^[0-9a-f]{64}$/),
    note: z.string(),
    not_audit_attestation_notice: z.string(),
    coverage_scope: complianceCoverageScopeSchema,
    content: untrustedTextSchema,
  }),
  async handler(ctx, input) {
    const asOf = ctx.now();
    const installation = resolveInstallationIdentity(ctx.env);
    const scope = await resolveServiceScope(ctx.db, input.service_id ?? null);
    const targetFrameworks: readonly ComplianceFramework[] =
      input.framework === 'all' ? COMPLIANCE_FRAMEWORKS : [input.framework];
    const [evaluation, slaMap, clockPolicy] = await Promise.all([
      evaluateScorecards(ctx.db, asOf, targetFrameworks, scope),
      loadEffectiveSlaMap(ctx.db, input.framework === 'all' ? null : input.framework),
      loadClockPolicy(ctx.db, input.framework === 'all' ? null : input.framework),
    ]);
    const slaRules = [...SEVERITIES]
      .reverse()
      .map((sev) => slaMap.get(sev))
      .filter((r): r is EffectiveSlaRule => r !== undefined);

    const { scorecards, totals } = evaluation;
    const totalControls = scorecards.reduce((n, f) => n + f.total_controls, 0);
    const notRunControls = scorecards.reduce((n, f) => n + f.not_run_controls, 0);
    const coverageScope = buildCoverageScope(scope, totalControls, notRunControls);

    const { content, filename } = renderEvidenceBundle(
      input.format,
      input.framework,
      asOf,
      evaluation,
      slaRules,
      // One framework's rules already include its overrides.
      input.framework === 'all' ? evaluation.slaOverrides : [],
      coverageScope,
      clockPolicy,
      installation
    );
    const digest = createHash('sha256').update(content, 'utf8').digest('hex');

    const summary = {
      installation,
      framework: input.framework,
      format: input.format,
      scope_mode: coverageScope.mode,
      service_id: coverageScope.service_id,
      service_name: coverageScope.service_name?.text ?? null,
      frameworks_evaluated: scorecards.length,
      total_controls: totalControls,
      pass_controls: scorecards.reduce((n, f) => n + f.pass_controls, 0),
      warn_controls: scorecards.reduce((n, f) => n + f.warn_controls, 0),
      fail_controls: scorecards.reduce((n, f) => n + f.fail_controls, 0),
      not_run_controls: notRunControls,
      open_findings: totals.open_findings,
      sla_breaches: totals.sla_breaches,
      as_of: asOf.toISOString(),
    };
    const createdBy = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    const [saved] = await ctx.db`
      insert into compliance_evidence_exports
        (framework, format, digest_sha256, summary, created_by, created_at)
      values
        (${input.framework}, ${input.format}, ${digest}, ${ctx.db.json(summary)}, ${createdBy}, ${asOf})
      returning *`;
    if (!saved) {
      throw new PanoptesError('internal', 'Failed to record compliance evidence export.');
    }
    return {
      export: complianceEvidenceExportFromRow(saved),
      installation,
      filename,
      digest_sha256: digest,
      note: COMPLIANCE_EVIDENCE_NOTE,
      not_audit_attestation_notice: NOT_AUDIT_ATTESTATION_NOTICE,
      coverage_scope: coverageScope,
      content: untrusted(content),
    };
  },
});

const exportCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const complianceEvidenceList = defineCapability({
  name: 'compliance.evidence_list',
  title: 'List compliance evidence export receipts',
  description:
    'Lists historical compliance evidence export receipts with their SHA-256 digests and summary metadata, newest first.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_EXPORT_FRAMEWORKS).optional(),
    format: z.enum(COMPLIANCE_EXPORT_FORMATS).optional(),
    limit: pageLimitSchema,
    cursor: exportCursorSchema.optional(),
  }),
  output: pageSchema(complianceEvidenceExportSchema),
  async handler(ctx, input) {
    const [afterAt, afterId] = input.cursor ?? [null, null];
    const rows = await ctx.db`
      select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
      from compliance_evidence_exports
      where true
        ${input.framework === undefined ? ctx.db`` : ctx.db`and framework = ${input.framework}`}
        ${input.format === undefined ? ctx.db`` : ctx.db`and format = ${input.format}`}
        ${
          afterAt === null
            ? ctx.db``
            : ctx.db`and (created_at, id) < (${afterAt}::timestamptz, ${afterId}::uuid)`
        }
      order by created_at desc, id desc
      limit ${input.limit + 1}`;
    return pageFrom(rows, input.limit, complianceEvidenceExportFromRow, (row) => [
      z.string().parse(row.stamp),
      z.guid().parse(row.id),
    ]);
  },
});

export const complianceV2Capabilities = [
  complianceFrameworksList,
  complianceScorecardGet,
  complianceSlaList,
  complianceSlaSet,
  complianceEvidenceExport,
  complianceEvidenceList,
] as const;
