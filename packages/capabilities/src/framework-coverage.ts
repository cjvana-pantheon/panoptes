// Compliance framework control mapping, live finding coverage, and append-only
// operational drill records across SOC 2, ISO 27001, NIST CSF 2.0, CIS,
// OWASP ASVS, OWASP LLM/MCP, and NSA CNSA 2.0 PQC.
// Loads declarative baseline mappings from rules/frameworks/*.json, merged with
// administrator overrides in control_rule_mappings and linked to existing desk
// control records in control_changes and control_drills.

import {
  COMPLIANCE_FRAMEWORKS,
  CONTROL_DRILL_KINDS,
  CONTROL_DRILL_OUTCOMES,
  CONTROL_EXPIRING_SOON_DAYS,
  type ComplianceFramework,
  FINDING_SOURCES,
  type FindingSource,
  PanoptesError,
  REFERENCE_PATTERN,
  type Severity,
  controlRuleMappingFromRow,
  controlRuleMappingSchema,
  controlsRecords,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { auditText } from './audit.js';
import {
  buildCoverageScope,
  complianceCoverageScopeSchema,
  findingMatchesServiceScopeSql,
  matchesRulePrefix,
  resolveServiceScope,
} from './compliance-scope.js';
import {
  ACCESS_REVIEW_CONTROLS_BY_FRAMEWORK,
  catalogBuiltinRuleMappings,
  loadComplianceCatalog,
} from './compliance-v2.js';
import { evaluateAccessReviewScopeHealth } from './governance-access.js';
import {
  CURSOR_TIME_FORMAT,
  type HandlerCtx,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  identifierSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';

export interface BuiltinControlRule {
  readonly framework: ComplianceFramework;
  readonly control_id: string;
  readonly control_title: string;
  readonly desk_control_id: string | null;
  readonly rule_prefix: string;
  readonly finding_source: FindingSource | null;
}

export function builtinControlRuleMappings(): readonly BuiltinControlRule[] {
  return catalogBuiltinRuleMappings();
}

const COVERAGE_NOTE =
  'Automated check coverage summarizes open findings and recorded posture checks within the stated scope only. A passing or unverified status is not an external audit attestation.';

const controlCoverageSchema = z.object({
  control_id: z.string(),
  control_title: untrustedTextSchema,
  desk_control_id: z.string().nullable(),
  desk_approved_evidence: z.int().min(0),
  evidence_count: z.int().min(0),
  rule_prefixes: z.array(z.string()),
  open_findings: z.int().min(0),
  accepted_risk_findings: z.int().min(0),
  empty_scope_warning: z.boolean(),
  scope_warnings: z.array(z.string()),
  by_severity: z.object({
    critical: z.int().min(0),
    high: z.int().min(0),
    medium: z.int().min(0),
    low: z.int().min(0),
    info: z.int().min(0),
  }),
  status: z.enum(['failing', 'passing', 'unverified']),
});

const frameworkSummarySchema = z.object({
  framework: z.enum(COMPLIANCE_FRAMEWORKS),
  total_controls: z.int().min(0),
  failing_controls: z.int().min(0),
  passing_controls: z.int().min(0),
  unverified_controls: z.int().min(0),
  open_findings: z.int().min(0),
  unique_evidence_count: z.int().min(0),
  deduped_evidence_count: z.int().min(0),
  empty_scope_warning: z.boolean(),
  scope_warnings: z.array(z.string()),
  controls: z.array(controlCoverageSchema),
});

interface EffectiveRule {
  framework: ComplianceFramework;
  control_id: string;
  control_title: string;
  desk_control_id: string | null;
  rule_prefix: string;
  finding_source: FindingSource | null;
  enabled: boolean;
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

export const controlsFrameworkCoverage = defineCapability({
  name: 'controls.framework_coverage',
  title: 'Summarize compliance framework coverage',
  description:
    'Aggregates open and historical findings across SOC 2, ISO 27001, NIST CSF 2.0, CIS, OWASP ASVS, OWASP LLM and CNSA 2.0 control mappings (installation-wide or scoped to a single service) by combining deterministic built-in prefix mappings with database overrides and linked desk control evidence. Excludes retired findings from open and passing counts.',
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
    coverage_scope: complianceCoverageScopeSchema,
    empty_scope_warning: z.boolean(),
    scope_warnings: z.array(z.string()),
    frameworks: z.array(frameworkSummarySchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const asOf = ctx.now();
    const [scope, accessScopeHealth] = await Promise.all([
      resolveServiceScope(db, input.service_id ?? null),
      evaluateAccessReviewScopeHealth(db, asOf),
    ]);
    const targetFrameworks: readonly ComplianceFramework[] =
      input.framework === undefined ? COMPLIANCE_FRAMEWORKS : [input.framework];

    const overrideRows = await db`
      select * from control_rule_mappings
      where framework = any(${[...targetFrameworks]}::text[])
      order by framework, control_id, rule_prefix`;

    const merged = new Map<string, EffectiveRule>();
    for (const rule of builtinControlRuleMappings()) {
      if (!targetFrameworks.includes(rule.framework)) continue;
      merged.set(`${rule.framework}\0${rule.control_id}\0${rule.rule_prefix.toLowerCase()}`, {
        ...rule,
        enabled: true,
      });
    }
    for (const raw of overrideRows) {
      const row = controlRuleMappingFromRow(raw);
      merged.set(`${row.framework}\0${row.control_id}\0${row.rule_prefix.toLowerCase()}`, {
        framework: row.framework,
        control_id: row.control_id,
        control_title: row.control_title.text,
        desk_control_id: row.desk_control_id,
        rule_prefix: row.rule_prefix,
        finding_source: row.finding_source,
        enabled: row.enabled,
      });
    }

    const findingGroups = await db<
      { source: FindingSource; rule_id: string; status: string; severity: Severity; n: number }[]
    >`
      select f.source, f.rule_id, f.status, f.severity, count(*)::int as n
      from findings f
      join assets a on a.id = f.asset_id
      left join assets parent_a on parent_a.id = a.parent_id and parent_a.kind = 'repo'
      where f.status <> 'retired'
        and ${findingMatchesServiceScopeSql(db, scope)}
      group by f.source, f.rule_id, f.status, f.severity`;

    // Approved, non-expired desk control evidence slots per desk control_id.
    const deskEvidenceRows = await db<{ control_id: string; approved: number }[]>`
      with latest as (
        select distinct on (framework, control_id, slot)
               control_id, action, expires_at
        from control_changes
        where slot > 0
          ${
            scope.mode === 'service'
              ? db`and service_id = ${scope.serviceId}::uuid`
              : db`and service_id is null`
          }
        order by framework, control_id, slot, revision desc
      )
      select control_id,
             count(*) filter (where action = 'approve' and expires_at > ${asOf})::int as approved
      from latest
      group by control_id`;
    const deskApproved = new Map(deskEvidenceRows.map((row) => [row.control_id, row.approved]));

    const passedDrillRows = await db<
      { framework: ComplianceFramework; control_id: string; passed: number }[]
    >`
      select framework, control_id, count(*)::int as passed
      from control_drills
      where framework = any(${[...targetFrameworks]}::text[])
        and outcome = 'passed'
        and (expires_at is null or expires_at > ${asOf})
        ${scope.mode === 'service' ? db`and service_id = ${scope.serviceId}::uuid` : db``}
      group by framework, control_id`;
    const passedDrills = new Map(
      passedDrillRows.map((row) => [`${row.framework}\0${row.control_id}`, row.passed])
    );

    const frameworks = targetFrameworks.map((fw) => {
      const catalog = loadComplianceCatalog(fw);
      const controlsMap = new Map<
        string,
        {
          control_id: string;
          control_title: string;
          desk_control_id: string | null;
          rules: EffectiveRule[];
        }
      >();
      for (const spec of catalog.controls) {
        controlsMap.set(spec.id, {
          control_id: spec.id,
          control_title: spec.title,
          desk_control_id: spec.desk_control_id,
          rules: [],
        });
      }
      for (const rule of merged.values()) {
        if (rule.framework !== fw || !rule.enabled) continue;
        const existing = controlsMap.get(rule.control_id);
        if (existing) {
          existing.rules.push(rule);
        } else {
          controlsMap.set(rule.control_id, {
            control_id: rule.control_id,
            control_title: rule.control_title,
            desk_control_id: rule.desk_control_id,
            rules: [rule],
          });
        }
      }

      const fwOpenMatchedGroups = new Set<number>();
      const fwAnyMatchedGroups = new Set<number>();
      const fwMatchedDeskControls = new Set<string>();
      const accessReviewControlIds = new Set(ACCESS_REVIEW_CONTROLS_BY_FRAMEWORK[fw] ?? []);
      let fwOpenTotal = 0;
      let fwUniqueEvidence = 0;

      const controls = [...controlsMap.values()]
        .sort((a, b) => a.control_id.localeCompare(b.control_id))
        .map((control) => {
          let openCount = 0;
          let acceptedCount = 0;
          let matchedFindingsTotal = 0;
          let matchedResolvedHistory = false;
          const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
          for (let i = 0; i < findingGroups.length; i += 1) {
            const group = findingGroups[i];
            if (!group || group.status === 'retired') continue;
            const hit = control.rules.some(
              (rule) =>
                (rule.finding_source === null || rule.finding_source === group.source) &&
                matchesRulePrefix(group.rule_id, rule.rule_prefix)
            );
            if (!hit) continue;
            matchedFindingsTotal += group.n;
            if (!fwAnyMatchedGroups.has(i)) {
              fwAnyMatchedGroups.add(i);
              fwUniqueEvidence += group.n;
            }
            if (group.status === 'accepted_risk') {
              acceptedCount += group.n;
            } else if (group.status === 'fixed' || group.status === 'false_positive') {
              matchedResolvedHistory = true;
            } else {
              openCount += group.n;
              bySeverity[group.severity] += group.n;
              if (!fwOpenMatchedGroups.has(i)) {
                fwOpenMatchedGroups.add(i);
                fwOpenTotal += group.n;
              }
            }
          }
          const approvedCount =
            control.desk_control_id === null ? 0 : (deskApproved.get(control.desk_control_id) ?? 0);
          const drillPassCount = passedDrills.get(`${fw}\0${control.control_id}`) ?? 0;
          if (
            control.desk_control_id !== null &&
            approvedCount > 0 &&
            !fwMatchedDeskControls.has(control.desk_control_id)
          ) {
            fwMatchedDeskControls.add(control.desk_control_id);
            fwUniqueEvidence += approvedCount;
          }
          const isAccessReviewControl = accessReviewControlIds.has(control.control_id);
          const controlEmptyScopeWarning =
            isAccessReviewControl && accessScopeHealth.empty_scope_warning;
          const controlScopeWarnings = controlEmptyScopeWarning
            ? [...accessScopeHealth.scope_warnings]
            : [];
          const status =
            openCount > 0
              ? ('failing' as const)
              : matchedResolvedHistory || approvedCount > 0 || drillPassCount > 0
                ? ('passing' as const)
                : ('unverified' as const);
          return controlCoverageSchema.parse({
            control_id: control.control_id,
            control_title: untrusted(control.control_title),
            desk_control_id: control.desk_control_id,
            desk_approved_evidence: approvedCount,
            evidence_count: matchedFindingsTotal + approvedCount,
            rule_prefixes: [...new Set(control.rules.map((r) => r.rule_prefix))].sort(),
            open_findings: openCount,
            accepted_risk_findings: acceptedCount,
            empty_scope_warning: controlEmptyScopeWarning,
            scope_warnings: controlScopeWarnings,
            by_severity: bySeverity,
            status,
          });
        });

      const fwHasAccessControls = controls.some((c) => accessReviewControlIds.has(c.control_id));
      const fwEmptyScopeWarning = fwHasAccessControls && accessScopeHealth.empty_scope_warning;
      const fwScopeWarnings = fwEmptyScopeWarning ? [...accessScopeHealth.scope_warnings] : [];

      return frameworkSummarySchema.parse({
        framework: fw,
        total_controls: controls.length,
        failing_controls: controls.filter((c) => c.status === 'failing').length,
        passing_controls: controls.filter((c) => c.status === 'passing').length,
        unverified_controls: controls.filter((c) => c.status === 'unverified').length,
        open_findings: fwOpenTotal,
        unique_evidence_count: fwUniqueEvidence,
        deduped_evidence_count: fwUniqueEvidence,
        empty_scope_warning: fwEmptyScopeWarning,
        scope_warnings: fwScopeWarnings,
        controls,
      });
    });

    const totalControls = frameworks.reduce((n, f) => n + f.total_controls, 0);
    const unverifiedControls = frameworks.reduce((n, f) => n + f.unverified_controls, 0);
    const topEmptyScopeWarning = frameworks.some((f) => f.empty_scope_warning);
    const topScopeWarnings = [...new Set(frameworks.flatMap((f) => f.scope_warnings))];

    return {
      as_of: asOf,
      note: COVERAGE_NOTE,
      coverage_scope: buildCoverageScope(scope, totalControls, unverifiedControls),
      empty_scope_warning: topEmptyScopeWarning,
      scope_warnings: topScopeWarnings,
      frameworks,
    };
  },
});

export const controlsMappingSet = defineCapability({
  name: 'controls.mapping_set',
  title: 'Set a compliance rule mapping',
  description:
    'Adds, updates or disables a database override mapping a finding rule prefix to a SOC 2, ISO 27001, NIST CSF 2.0, CIS, OWASP ASVS, OWASP LLM or CNSA 2.0 control identifier and optional desk control link.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_FRAMEWORKS),
    control_id: z.string().regex(/^[A-Za-z0-9._-]{1,40}$/),
    control_title: storedTextSchema(1, 200).refine(
      (value) => value.trim().length > 0 && auditText(value) === value
    ),
    desk_control_id: z
      .string()
      .regex(/^[A-Z0-9.-]{1,40}$/)
      .nullable()
      .optional(),
    rule_prefix: identifierSchema,
    finding_source: z.enum(FINDING_SOURCES).nullable().optional(),
    enabled: z.boolean().default(true),
    notes: storedTextSchema(1, 500)
      .refine((value) => value.trim().length > 0 && auditText(value) === value)
      .nullable()
      .optional(),
  }),
  output: controlRuleMappingSchema,
  async handler(ctx, input) {
    const adminId = await requireActiveAdmin(ctx);
    const { db } = ctx;
    const now = ctx.now();
    const [saved] = await db`
      insert into control_rule_mappings
        (framework, control_id, control_title, desk_control_id, rule_prefix, finding_source,
         enabled, notes, updated_by, created_at, updated_at)
      values
        (${input.framework}, ${input.control_id}, ${input.control_title.trim()},
         ${input.desk_control_id ?? null}, ${input.rule_prefix}, ${input.finding_source ?? null},
         ${input.enabled}, ${input.notes?.trim() ?? null}, ${adminId}, ${now}, ${now})
      on conflict (framework, control_id, rule_prefix) do update set
        control_title = excluded.control_title,
        desk_control_id = excluded.desk_control_id,
        finding_source = excluded.finding_source,
        enabled = excluded.enabled,
        notes = excluded.notes,
        updated_by = excluded.updated_by,
        updated_at = excluded.updated_at
      returning *`;
    if (!saved) throw new PanoptesError('internal', 'Failed to store control rule mapping.');
    return controlRuleMappingFromRow(saved);
  },
});

const DAY_MS = 86_400_000;
const EXPIRING_WINDOW_MS = CONTROL_EXPIRING_SOON_DAYS * DAY_MS;

export const controlDrillItemSchema = z.object({
  id: z.guid(),
  framework: z.enum(COMPLIANCE_FRAMEWORKS),
  control_id: z.string(),
  service_id: z.guid().nullable(),
  service_name: untrustedTextSchema.nullable(),
  drill_kind: z.enum(CONTROL_DRILL_KINDS),
  title: untrustedTextSchema,
  owner_name: untrustedTextSchema.nullable(),
  owner_active: z.boolean(),
  outcome: z.enum(CONTROL_DRILL_OUTCOMES),
  performed_at: z.date(),
  reviewed_at: z.date().nullable(),
  next_due_at: z.date().nullable(),
  expires_at: z.date().nullable(),
  expired: z.boolean(),
  expiring_soon: z.boolean(),
  evidence_ref: untrustedTextSchema.nullable(),
  notes: untrustedTextSchema.nullable(),
  recorded_by_name: untrustedTextSchema,
  created_at: z.date(),
});

function drillFromJoinedRow(raw: Record<string, unknown>, asOf: Date) {
  const row = controlsRecords.control_drills.fromRow(raw);
  const expired = row.expires_at !== null && row.expires_at.getTime() <= asOf.getTime();
  const expiring_soon =
    !expired &&
    row.expires_at !== null &&
    row.expires_at.getTime() - asOf.getTime() <= EXPIRING_WINDOW_MS;
  return controlDrillItemSchema.parse({
    id: row.id,
    framework: row.framework,
    control_id: row.control_id,
    service_id: row.service_id,
    service_name:
      typeof raw.service_name === 'string' && raw.service_name ? untrusted(raw.service_name) : null,
    drill_kind: row.drill_kind,
    title: row.title,
    owner_name:
      typeof raw.owner_name === 'string' && raw.owner_name ? untrusted(raw.owner_name) : null,
    owner_active: raw.owner_active === true,
    outcome: row.outcome,
    performed_at: row.performed_at,
    reviewed_at: row.reviewed_at,
    next_due_at: row.next_due_at,
    expires_at: row.expires_at,
    expired,
    expiring_soon,
    evidence_ref: row.evidence_ref,
    notes: row.notes,
    recorded_by_name: untrusted(z.string().parse(raw.recorded_by_name)),
    created_at: row.created_at,
  });
}

const drillCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const controlsDrillsList = defineCapability({
  name: 'controls.drills_list',
  title: 'List compliance drill records',
  description:
    'Lists append-only operational drill records (incident response, backup restore, access review, key rotation, failover, tabletop) filtered by framework, control, service, kind, or outcome. Newest performed drills first.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_FRAMEWORKS).optional(),
    control_id: z
      .string()
      .regex(/^[A-Za-z0-9._-]{1,40}$/)
      .optional(),
    service_id: z.guid().toLowerCase().nullable().optional(),
    drill_kind: z.enum(CONTROL_DRILL_KINDS).optional(),
    outcome: z.enum(CONTROL_DRILL_OUTCOMES).optional(),
    limit: pageLimitSchema,
    cursor: drillCursorSchema.optional(),
  }),
  output: pageSchema(controlDrillItemSchema),
  async handler(ctx, input) {
    const asOf = ctx.now();
    const { db } = ctx;
    if (input.service_id) {
      await resolveServiceScope(db, input.service_id);
    }
    const [afterAt, afterId] = input.cursor ?? [null, null];
    const rows = await db`
      select d.*,
             left(s.name, 120) as service_name,
             left(o.display_name, 120) as owner_name,
             (o.id is not null and o.disabled_at is null) as owner_active,
             left(r.display_name, 120) as recorded_by_name,
             to_char(d.performed_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
      from control_drills d
      join accounts r on r.id = d.recorded_by
      left join accounts o on o.id = d.owner_account_id
      left join services s on s.id = d.service_id
      where true
        ${input.framework === undefined ? db`` : db`and d.framework = ${input.framework}`}
        ${input.control_id === undefined ? db`` : db`and d.control_id = ${input.control_id}`}
        ${
          input.service_id === undefined || input.service_id === null
            ? db``
            : db`and d.service_id = ${input.service_id}::uuid`
        }
        ${input.drill_kind === undefined ? db`` : db`and d.drill_kind = ${input.drill_kind}`}
        ${input.outcome === undefined ? db`` : db`and d.outcome = ${input.outcome}`}
        ${
          afterAt === null
            ? db``
            : db`and (d.performed_at, d.id) < (${afterAt}::timestamptz, ${afterId}::uuid)`
        }
      order by d.performed_at desc, d.id desc
      limit ${input.limit + 1}`;
    return pageFrom(
      rows,
      input.limit,
      (raw) => drillFromJoinedRow(raw, asOf),
      (raw) => [z.string().parse(raw.stamp), z.guid().parse(raw.id)]
    );
  },
});

function parseDrillUtcDate(rawDate: string | null | undefined, label: string): Date | null {
  if (!rawDate) return null;
  const ts = Date.parse(`${rawDate}T00:00:00Z`) + DAY_MS;
  if (!Number.isFinite(ts)) {
    throw new PanoptesError('invalid_input', `Invalid ${label} date.`);
  }
  return new Date(ts);
}

export const controlsDrillsRecord = defineCapability({
  name: 'controls.drills_record',
  title: 'Record an operational control drill',
  description:
    'Appends an immutable drill or tabletop exercise record (incident response, backup restore, access review, key rotation, failover, or tabletop) for a declared framework control and optional service scope. Requires an active signed-in administrator.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_FRAMEWORKS),
    control_id: z.string().regex(/^[A-Za-z0-9._-]{1,40}$/),
    service_id: z.guid().toLowerCase().nullable().optional(),
    drill_kind: z.enum(CONTROL_DRILL_KINDS),
    title: storedTextSchema(1, 200).refine(
      (value) => value.trim().length > 0 && auditText(value) === value
    ),
    owner_account_id: z.guid().toLowerCase().nullable().optional(),
    outcome: z.enum(CONTROL_DRILL_OUTCOMES),
    performed_date: z.iso.date().optional(),
    reviewed: z.boolean().default(true),
    next_due_date: z.iso.date().nullable().optional(),
    valid_through: z.iso.date().nullable().optional(),
    evidence_ref: storedTextSchema(1, 96)
      .refine((v) => REFERENCE_PATTERN.test(v.trim()) && auditText(v) === v)
      .nullable()
      .optional(),
    notes: storedTextSchema(1, 1000)
      .refine((v) => v.trim().length > 0 && auditText(v) === v)
      .nullable()
      .optional(),
  }),
  output: controlDrillItemSchema,
  async handler(ctx, input) {
    const adminId = await requireActiveAdmin(ctx);
    const { db } = ctx;
    const now = ctx.now();

    const catalog = loadComplianceCatalog(input.framework);
    if (!catalog.controls.some((c) => c.id === input.control_id)) {
      throw new PanoptesError(
        'invalid_input',
        `Control ${input.control_id} is not declared in ${input.framework}.`
      );
    }
    const scope = await resolveServiceScope(db, input.service_id ?? null, { requireActive: true });
    const ownerAccountId = input.owner_account_id ?? adminId;
    if (ownerAccountId !== null) {
      const [ownerRow] = await db<{ id: string }[]>`
        select id from accounts where id = ${ownerAccountId} and disabled_at is null for share`;
      if (!ownerRow) {
        throw new PanoptesError('invalid_input', 'Choose an active drill owner.');
      }
    }

    const performedAt = input.performed_date
      ? new Date(Date.parse(`${input.performed_date}T12:00:00Z`))
      : now;
    if (!Number.isFinite(performedAt.getTime())) {
      throw new PanoptesError('invalid_input', 'Invalid performed_date.');
    }
    const nextDueAt = parseDrillUtcDate(input.next_due_date, 'next_due_date');
    const expiresAt = parseDrillUtcDate(input.valid_through, 'valid_through');
    if (nextDueAt && nextDueAt.getTime() < performedAt.getTime()) {
      throw new PanoptesError('invalid_input', 'next_due_date must be on or after the drill date.');
    }
    if (expiresAt && expiresAt.getTime() < performedAt.getTime()) {
      throw new PanoptesError('invalid_input', 'valid_through must be on or after the drill date.');
    }
    const reviewedAt = input.reviewed && input.outcome !== 'scheduled' ? now : null;

    const [inserted] = await db<{ id: string }[]>`
      insert into control_drills
        (framework, control_id, service_id, drill_kind, title, owner_account_id, outcome,
         performed_at, reviewed_at, next_due_at, expires_at, evidence_ref, notes, recorded_by, created_at)
      values
        (${input.framework}, ${input.control_id}, ${scope.serviceId}, ${input.drill_kind},
         ${input.title.trim()}, ${ownerAccountId}, ${input.outcome},
         ${performedAt}, ${reviewedAt}, ${nextDueAt}, ${expiresAt},
         ${input.evidence_ref?.trim() ?? null}, ${input.notes?.trim() ?? null}, ${adminId}, ${now})
      returning id`;
    if (!inserted) {
      throw new PanoptesError('internal', 'Failed to store control drill record.');
    }
    const [joined] = await db`
      select d.*,
             left(s.name, 120) as service_name,
             left(o.display_name, 120) as owner_name,
             (o.id is not null and o.disabled_at is null) as owner_active,
             left(r.display_name, 120) as recorded_by_name
      from control_drills d
      join accounts r on r.id = d.recorded_by
      left join accounts o on o.id = d.owner_account_id
      left join services s on s.id = d.service_id
      where d.id = ${inserted.id}`;
    if (!joined) {
      throw new PanoptesError('internal', 'Failed to read stored control drill record.');
    }
    return drillFromJoinedRow(joined, now);
  },
});

export const frameworkCoverageCapabilities = [
  controlsFrameworkCoverage,
  controlsMappingSet,
] as const;

export const controlsDrillsCapabilities = [controlsDrillsList, controlsDrillsRecord] as const;
