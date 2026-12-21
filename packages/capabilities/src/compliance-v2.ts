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
  FINDING_SOURCES,
  POSTURE_CHECK_ENGINES,
  PanoptesError,
  SEVERITIES,
  type ComplianceExportFormat,
  type ComplianceExportFramework,
  type ComplianceFramework,
  type FindingSource,
  type PostureCheckEngine,
  type Severity,
  complianceEvidenceExportFromRow,
  complianceEvidenceExportSchema,
  complianceSlaRuleFromRow,
  complianceSlaRuleSchema,
  controlRuleMappingFromRow,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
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

export const COMPLIANCE_EVIDENCE_NOTE =
  'Automated compliance status summarizes recorded Panoptes findings, posture checks, PQC scans, SBOM snapshots, detection rules, and desk evidence slots. A passing or not_run control is not an external audit attestation.';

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
  const lowerRule = ruleId.toLowerCase();
  const lowerPrefix = prefix.toLowerCase();
  if (lowerPrefix.endsWith(':')) return lowerRule.startsWith(lowerPrefix);
  if (lowerPrefix.endsWith('-')) return lowerRule.startsWith(lowerPrefix);
  return lowerRule === lowerPrefix || lowerRule.startsWith(`${lowerPrefix}:`);
}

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
  evidence_count: z.int().min(0),
  open_findings: z.int().min(0),
  accepted_risk_findings: z.int().min(0),
  sla_breaches: z.int().min(0),
  sla_at_risk: z.int().min(0),
  posture_passed: z.int().min(0),
  posture_failed: z.int().min(0),
  posture_warned: z.int().min(0),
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
  open_findings: z.int().min(0),
  sla_breaches: z.int().min(0),
  sla_at_risk: z.int().min(0),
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

async function evaluateScorecards(
  db: TransactionSql,
  asOf: Date,
  targetFrameworks: readonly ComplianceFramework[]
): Promise<FrameworkScorecard[]> {
  const [
    overrideRows,
    nonOpenFindingRows,
    postureRows,
    deskEvidenceRows,
    pqcAssetRows,
    pqcTlsRows,
    sbomRows,
    detectionRows,
    slaRuleRows,
  ] = await Promise.all([
    db`
      select * from control_rule_mappings
      where framework = any(${[...targetFrameworks]}::text[])
      order by framework, control_id, rule_prefix`,
    db<FindingStatusAggRow[]>`
      select source, rule_id, status, count(*)::int as n
      from findings
      where status in ('accepted_risk', 'fixed', 'false_positive')
      group by source, rule_id, status
      limit ${SCORECARD_SQL_GROUP_LIMIT}`,
    db<PostureCheckAggRow[]>`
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
    db<{ control_id: string; approved: number }[]>`
      with latest as (
        select distinct on (framework, control_id, slot)
               control_id, action, expires_at
        from control_changes
        where slot > 0
        order by framework, control_id, slot, revision desc
      )
      select control_id,
             count(*) filter (where action = 'approve' and expires_at > ${asOf})::int as approved
      from latest
      group by control_id`,
    db<{ primitive: string; asset_type: string; pqc_status: string; n: number }[]>`
      select primitive, asset_type, pqc_status, count(*)::int as n
      from pqc_crypto_assets
      group by primitive, asset_type, pqc_status`,
    db<{ cnsa2_verdict: string; n: number }[]>`
      with latest as (
        select distinct on (hostname, port) cnsa2_verdict
        from pqc_tls_probes
        order by hostname, port, probed_at desc, id desc
      )
      select cnsa2_verdict, count(*)::int as n
      from latest
      group by cnsa2_verdict`,
    db<{ format: string; n: number }[]>`
      select format, count(*)::int as n
      from sbom_snapshots
      group by format`,
    db<{ key: string; enabled: boolean }[]>`
      select key, enabled from detections`,
    db`select * from compliance_sla_rules`,
  ]);

  const deskApproved = new Map(deskEvidenceRows.map((row) => [row.control_id, row.approved]));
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
        join cutoffs c on c.severity = f.severity
        where f.status not in ('fixed', 'false_positive', 'accepted_risk', 'retired')
        group by f.source, f.rule_id, f.severity
        limit ${SCORECARD_SQL_GROUP_LIMIT}`;
      openFindingAggByProfile.set(profileKey, rows);
    })
  );

  return targetFrameworks.map((framework) => {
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

    // Track distinct matched open-finding (source, rule_id, severity) buckets across controls so
    // framework-level totals count each matching finding exactly once.
    const fwMatchedOpenBuckets = new Map<string, OpenFindingSlaAggRow>();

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
        }
      }
      const tlsEvidence = evidenceTypes.has('pqc_tls') ? pqcTlsTotal : 0;
      const tlsFail = evidenceTypes.has('pqc_tls') ? pqcTlsLegacy : 0;
      const tlsWarn = evidenceTypes.has('pqc_tls') ? pqcTlsClassical : 0;
      const tlsPass = evidenceTypes.has('pqc_tls') ? pqcTlsReady : 0;

      // Evaluate SBOM / CBOM evidence.
      const sbomEvidence = evidenceTypes.has('sbom')
        ? controlId === 'CNSA-CBOM'
          ? cbomTotal
          : sbomTotal
        : 0;

      // Evaluate enabled behavioral detection rules.
      const mappedDetections = spec?.detection_keys ?? [];
      const enabledMappedDetections = evidenceTypes.has('detections')
        ? mappedDetections.filter((k) => enabledDetections.has(k)).length
        : 0;

      // Approved, non-expired desk control evidence slots.
      const approvedDesk = deskControlId === null ? 0 : (deskApproved.get(deskControlId) ?? 0);

      const positiveEvidence =
        resolvedFindings +
        posturePassed +
        pqcSafeOrHybrid +
        tlsPass +
        sbomEvidence +
        enabledMappedDetections +
        approvedDesk;

      const totalEvidence =
        positiveEvidence +
        openFindings +
        acceptedRiskFindings +
        postureFailed +
        postureWarned +
        pqcDeprecated +
        pqcVulnerable2030 +
        tlsEvidence;

      let status: ComplianceControlStatus;
      if (openFindings > 0 || postureFailed > 0 || pqcDeprecated > 0 || tlsFail > 0) {
        status = 'fail';
      } else if (
        acceptedRiskFindings > 0 ||
        postureWarned > 0 ||
        pqcVulnerable2030 > 0 ||
        tlsWarn > 0 ||
        slaAtRisk > 0
      ) {
        status = 'warn';
      } else if (positiveEvidence > 0) {
        status = 'pass';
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
        evidence_count: totalEvidence,
        open_findings: openFindings,
        accepted_risk_findings: acceptedRiskFindings,
        sla_breaches: slaBreaches,
        sla_at_risk: slaAtRisk,
        posture_passed: posturePassed,
        posture_failed: postureFailed,
        posture_warned: postureWarned,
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
    for (const bucket of fwMatchedOpenBuckets.values()) {
      fwOpenCount += bucket.open_count;
      fwBreachedCount += bucket.breached_count;
      fwAtRiskCount += bucket.at_risk_count;
    }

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
      open_findings: fwOpenCount,
      sla_breaches: fwBreachedCount,
      sla_at_risk: fwAtRiskCount,
      milestones: catalog.milestones ?? [],
      controls,
    });
  });
}

function csvCell(value: string | number | null): string {
  const text = value === null ? '' : String(value);
  if (/[",\r\n]/.test(text)) return `"${text.replaceAll('"', '""')}"`;
  return text;
}

function renderEvidenceBundle(
  format: ComplianceExportFormat,
  framework: ComplianceExportFramework,
  asOf: Date,
  scorecards: readonly FrameworkScorecard[],
  slaRules: readonly EffectiveSlaRule[]
): { content: string; filename: string } {
  const day = asOf.toISOString().slice(0, 10);
  const totals = {
    frameworks: scorecards.length,
    total_controls: scorecards.reduce((n, f) => n + f.total_controls, 0),
    pass_controls: scorecards.reduce((n, f) => n + f.pass_controls, 0),
    fail_controls: scorecards.reduce((n, f) => n + f.fail_controls, 0),
    warn_controls: scorecards.reduce((n, f) => n + f.warn_controls, 0),
    not_run_controls: scorecards.reduce((n, f) => n + f.not_run_controls, 0),
    open_findings: scorecards.reduce((n, f) => n + f.open_findings, 0),
    sla_breaches: scorecards.reduce((n, f) => n + f.sla_breaches, 0),
  };

  if (format === 'json') {
    const payload = {
      format: 'panoptes-compliance-evidence-v2',
      framework,
      as_of: asOf.toISOString(),
      note: COMPLIANCE_EVIDENCE_NOTE,
      totals,
      sla_rules: slaRules,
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
        open_findings: fw.open_findings,
        sla_breaches: fw.sla_breaches,
        sla_at_risk: fw.sla_at_risk,
        milestones: fw.milestones,
        controls: fw.controls.map((c) => ({
          ...c,
          control_title: c.control_title.text,
        })),
      })),
    };
    return {
      content: `${JSON.stringify(payload, null, 2)}\n`,
      filename: `panoptes-compliance-${framework}-${day}.json`,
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
          c.posture_passed,
          c.posture_failed,
          c.posture_warned,
          c.desk_control_id,
          c.desk_approved_evidence,
        ]
          .map(csvCell)
          .join(',')
      )
    );
    return {
      content: `# ${COMPLIANCE_EVIDENCE_NOTE}\n${header}\n${rows.join('\n')}\n`,
      filename: `panoptes-compliance-${framework}-${day}.csv`,
    };
  }

  if (format === 'oscal_summary') {
    const oscal = {
      'assessment-results': {
        'oscal-version': '1.1.2',
        metadata: {
          title: `Panoptes Automated Compliance Assessment Summary (${framework})`,
          'last-modified': asOf.toISOString(),
          version: '2.0.0',
          remarks: COMPLIANCE_EVIDENCE_NOTE,
        },
        results: scorecards.map((fw) => ({
          title: `${fw.name} (${fw.version})`,
          start: asOf.toISOString(),
          props: [
            { name: 'framework_id', value: fw.framework },
            { name: 'readiness_pct', value: String(fw.readiness_pct) },
            { name: 'open_findings', value: String(fw.open_findings) },
            { name: 'sla_breaches', value: String(fw.sla_breaches) },
          ],
          observations: fw.controls.map((c) => ({
            'control-id': c.control_id,
            title: c.control_title.text,
            status: c.status,
            'evidence-count': c.evidence_count,
            'open-findings': c.open_findings,
            'sla-breaches': c.sla_breaches,
            'desk-approved-evidence': c.desk_approved_evidence,
          })),
        })),
      },
    };
    return {
      content: `${JSON.stringify(oscal, null, 2)}\n`,
      filename: `panoptes-oscal-${framework}-${day}.json`,
    };
  }

  // Markdown audit evidence bundle.
  const lines: string[] = [
    `# Panoptes Compliance Evidence Bundle (${framework})`,
    '',
    `- Generated at: ${asOf.toISOString()}`,
    `- Scope: ${framework}`,
    `- Notice: ${COMPLIANCE_EVIDENCE_NOTE}`,
    '',
    '## Executive Summary',
    '',
    '| Framework | Version | Pass | Warn | Fail | Not Run | Readiness | Open Findings | SLA Breaches |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const fw of scorecards) {
    lines.push(
      `| ${fw.name} | ${fw.version} | ${fw.pass_controls} | ${fw.warn_controls} | ${fw.fail_controls} | ${fw.not_run_controls} | ${fw.readiness_pct}% | ${fw.open_findings} | ${fw.sla_breaches} |`
    );
  }
  lines.push(
    '',
    '## Remediation SLA Policy',
    '',
    '| Severity | Scope | Remediate Within (Hours) | Retest Within (Hours) | Escalate At (%) |',
    '| --- | --- | ---: | ---: | ---: |'
  );
  for (const rule of slaRules) {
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
      '| Control | Category | Title | Status | Open | Accepted | SLA Breaches | Evidence |',
      '| --- | --- | --- | --- | ---: | ---: | ---: | ---: |'
    );
    for (const c of fw.controls) {
      const safeTitle = c.control_title.text.replaceAll('|', '\\|');
      lines.push(
        `| ${c.control_id} | ${c.category} | ${safeTitle} | ${c.status} | ${c.open_findings} | ${c.accepted_risk_findings} | ${c.sla_breaches} | ${c.evidence_count} |`
      );
    }
  }
  lines.push('');
  return {
    content: lines.join('\n'),
    filename: `panoptes-compliance-${framework}-${day}.md`,
  };
}

export const complianceFrameworksList = defineCapability({
  name: 'compliance.frameworks_list',
  title: 'List compliance framework catalogs',
  description:
    'Returns metadata for all 7 declarative Panoptes compliance framework catalogs (SOC 2, ISO/IEC 27001:2022, NIST CSF 2.0, CIS v8.1, OWASP ASVS, OWASP LLM/MCP, and NSA CNSA 2.0 PQC).',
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
  }),
  handler() {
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
    return Promise.resolve({ items });
  },
});

export const complianceScorecardGet = defineCapability({
  name: 'compliance.scorecard_get',
  title: 'Evaluate compliance framework scorecard',
  description:
    'Evaluates live Panoptes findings, posture checks, PQC assets, TLS 1.3 probes, SBOM snapshots, detection rules, approved desk control evidence, and severity SLAs against one or all 7 compliance frameworks.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_FRAMEWORKS).optional(),
  }),
  output: z.object({
    as_of: z.date(),
    note: z.string(),
    frameworks: z.array(frameworkScorecardSchema),
  }),
  async handler(ctx, input) {
    const asOf = ctx.now();
    const targetFrameworks: readonly ComplianceFramework[] =
      input.framework === undefined ? COMPLIANCE_FRAMEWORKS : [input.framework];
    const frameworks = await evaluateScorecards(ctx.db, asOf, targetFrameworks);
    return {
      as_of: asOf,
      note: COMPLIANCE_EVIDENCE_NOTE,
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
  title: 'Export SHA-256 compliance audit evidence bundle',
  description:
    'Generates a deterministic compliance evidence bundle in JSON, CSV, Markdown, or OSCAL summary format for one or all 7 frameworks, stores its SHA-256 content digest in compliance_evidence_exports, and returns the bundle with an explicit non-attestation disclaimer.',
  scope: 'run',
  write: true,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_EXPORT_FRAMEWORKS).default('all'),
    format: z.enum(COMPLIANCE_EXPORT_FORMATS).default('markdown'),
  }),
  output: z.object({
    export: complianceEvidenceExportSchema,
    filename: z.string(),
    digest_sha256: z.string().regex(/^[0-9a-f]{64}$/),
    note: z.string(),
    content: untrustedTextSchema,
  }),
  async handler(ctx, input) {
    const asOf = ctx.now();
    const targetFrameworks: readonly ComplianceFramework[] =
      input.framework === 'all' ? COMPLIANCE_FRAMEWORKS : [input.framework];
    const scorecards = await evaluateScorecards(ctx.db, asOf, targetFrameworks);
    const slaMap = await loadEffectiveSlaMap(
      ctx.db,
      input.framework === 'all' ? null : input.framework
    );
    const slaRules = [...SEVERITIES]
      .reverse()
      .map((sev) => slaMap.get(sev))
      .filter((r): r is EffectiveSlaRule => r !== undefined);

    const { content, filename } = renderEvidenceBundle(
      input.format,
      input.framework,
      asOf,
      scorecards,
      slaRules
    );
    const digest = createHash('sha256').update(content, 'utf8').digest('hex');

    const summary = {
      framework: input.framework,
      format: input.format,
      frameworks_evaluated: scorecards.length,
      total_controls: scorecards.reduce((n, f) => n + f.total_controls, 0),
      pass_controls: scorecards.reduce((n, f) => n + f.pass_controls, 0),
      warn_controls: scorecards.reduce((n, f) => n + f.warn_controls, 0),
      fail_controls: scorecards.reduce((n, f) => n + f.fail_controls, 0),
      not_run_controls: scorecards.reduce((n, f) => n + f.not_run_controls, 0),
      open_findings: scorecards.reduce((n, f) => n + f.open_findings, 0),
      sla_breaches: scorecards.reduce((n, f) => n + f.sla_breaches, 0),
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
      filename,
      digest_sha256: digest,
      note: COMPLIANCE_EVIDENCE_NOTE,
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
