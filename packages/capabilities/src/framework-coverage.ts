// Compliance framework control mapping and live finding coverage across SOC 2,
// ISO 27001, NIST CSF 2.0, CIS, OWASP ASVS, OWASP LLM/MCP, and NSA CNSA 2.0 PQC.
// Loads declarative baseline mappings from rules/frameworks/*.json, merged with
// administrator overrides in control_rule_mappings and linked to existing desk
// control records in control_changes.

import {
  COMPLIANCE_FRAMEWORKS,
  type ComplianceFramework,
  PanoptesError,
  FINDING_SOURCES,
  type FindingSource,
  type Severity,
  controlRuleMappingFromRow,
  controlRuleMappingSchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { auditText } from './audit.js';
import { catalogBuiltinRuleMappings } from './compliance-v2.js';
import { type HandlerCtx, defineCapability, identifierSchema, storedTextSchema } from './define.js';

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
  'Control mappings summarize open findings and recorded posture checks only. A passing or unverified status is not an external audit attestation.';

const controlCoverageSchema = z.object({
  control_id: z.string(),
  control_title: untrustedTextSchema,
  desk_control_id: z.string().nullable(),
  desk_approved_evidence: z.int().min(0),
  rule_prefixes: z.array(z.string()),
  open_findings: z.int().min(0),
  accepted_risk_findings: z.int().min(0),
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

function matchesPrefix(ruleId: string, prefix: string): boolean {
  const lowerRule = ruleId.toLowerCase();
  const lowerPrefix = prefix.toLowerCase();
  if (lowerPrefix.endsWith(':') || lowerPrefix.endsWith('-'))
    return lowerRule.startsWith(lowerPrefix);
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

export const controlsFrameworkCoverage = defineCapability({
  name: 'controls.framework_coverage',
  title: 'Summarize compliance framework coverage',
  description:
    'Aggregates open and historical findings across SOC 2, ISO 27001, OWASP ASVS and CIS control mappings by combining deterministic built-in prefix mappings with database overrides and linked desk control evidence.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    framework: z.enum(COMPLIANCE_FRAMEWORKS).optional(),
  }),
  output: z.object({
    as_of: z.date(),
    note: z.string(),
    frameworks: z.array(frameworkSummarySchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const asOf = ctx.now();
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
      select source, rule_id, status, severity, count(*)::int as n
      from findings
      group by source, rule_id, status, severity`;

    // Approved, non-expired desk control evidence slots per desk control_id.
    const deskEvidenceRows = await db<{ control_id: string; approved: number }[]>`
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
      group by control_id`;
    const deskApproved = new Map(deskEvidenceRows.map((row) => [row.control_id, row.approved]));

    const frameworks = targetFrameworks.map((fw) => {
      const controlsMap = new Map<
        string,
        {
          control_id: string;
          control_title: string;
          desk_control_id: string | null;
          rules: EffectiveRule[];
        }
      >();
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
      let fwOpenTotal = 0;

      const controls = [...controlsMap.values()]
        .sort((a, b) => a.control_id.localeCompare(b.control_id))
        .map((control) => {
          let openCount = 0;
          let acceptedCount = 0;
          let matchedAnyHistory = false;
          const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
          for (let i = 0; i < findingGroups.length; i += 1) {
            const group = findingGroups[i];
            if (!group) continue;
            const hit = control.rules.some(
              (rule) =>
                (rule.finding_source === null || rule.finding_source === group.source) &&
                matchesPrefix(group.rule_id, rule.rule_prefix)
            );
            if (!hit) continue;
            if (group.status === 'retired') {
              continue;
            }
            matchedAnyHistory = true;
            if (group.status === 'accepted_risk') {
              acceptedCount += group.n;
            } else if (group.status !== 'fixed' && group.status !== 'false_positive') {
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
          const status =
            openCount > 0
              ? ('failing' as const)
              : matchedAnyHistory || approvedCount > 0
                ? ('passing' as const)
                : ('unverified' as const);
          return controlCoverageSchema.parse({
            control_id: control.control_id,
            control_title: untrusted(control.control_title),
            desk_control_id: control.desk_control_id,
            desk_approved_evidence: approvedCount,
            rule_prefixes: [...new Set(control.rules.map((r) => r.rule_prefix))].sort(),
            open_findings: openCount,
            accepted_risk_findings: acceptedCount,
            by_severity: bySeverity,
            status,
          });
        });

      return frameworkSummarySchema.parse({
        framework: fw,
        total_controls: controls.length,
        failing_controls: controls.filter((c) => c.status === 'failing').length,
        passing_controls: controls.filter((c) => c.status === 'passing').length,
        unverified_controls: controls.filter((c) => c.status === 'unverified').length,
        open_findings: fwOpenTotal,
        controls,
      });
    });

    return {
      as_of: asOf,
      note: COVERAGE_NOTE,
      frameworks,
    };
  },
});

export const controlsMappingSet = defineCapability({
  name: 'controls.mapping_set',
  title: 'Set a compliance rule mapping',
  description:
    'Adds, updates or disables a database override mapping a finding rule prefix to a SOC 2, ISO 27001, OWASP ASVS or CIS control identifier and optional desk control link.',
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

export const frameworkCoverageCapabilities = [
  controlsFrameworkCoverage,
  controlsMappingSet,
] as const;
