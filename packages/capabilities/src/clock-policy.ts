// Shared policy clock metadata explaining the distinction between the
// operator work queue deadline (workflow_policy, default 7 days / 168h for
// critical) and compliance framework remediation SLAs (compliance_sla_rules,
// default 72h for critical).

import {
  type ComplianceFramework,
  SEVERITIES,
  type Severity,
  complianceSlaRuleFromRow,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';

export const DEFAULT_WORKFLOW_DAYS = Object.freeze({
  critical: 7,
  high: 30,
  medium: 90,
  low: 180,
});

export const DEFAULT_FRAMEWORK_SLA_HOURS: Readonly<
  Record<Severity, { remediate: number; retest: number; escalate: number }>
> = Object.freeze({
  critical: { remediate: 72, retest: 24, escalate: 80 },
  high: { remediate: 336, retest: 72, escalate: 80 },
  medium: { remediate: 720, retest: 168, escalate: 80 },
  low: { remediate: 2160, retest: 336, escalate: 80 },
  info: { remediate: 4320, retest: 720, escalate: 80 },
});

export const clockPolicySchema = z.object({
  work_queue_deadline: z.object({
    source: z.literal('workflow_policy'),
    clock_start: z.literal('finding_first_seen_or_case_opened'),
    critical_days: z.int().min(1),
    critical_hours: z.int().min(24),
    high_days: z.int().min(1),
    medium_days: z.int().min(1),
    low_days: z.int().min(1),
    governs: z.string(),
  }),
  framework_remediation_sla: z.object({
    source: z.literal('compliance_sla_rules'),
    clock_start: z.literal('findings.first_seen_at'),
    scope: z.string(),
    critical_hours: z.int().min(1),
    high_hours: z.int().min(1),
    medium_hours: z.int().min(1),
    low_hours: z.int().min(1),
    info_hours: z.int().min(1),
    governs: z.string(),
  }),
  explanation: z.string(),
});

export type ClockPolicy = z.output<typeof clockPolicySchema>;

export function buildClockPolicy(
  workflowDays: { critical: number; high: number; medium: number; low: number },
  slaHours: Record<Severity, number>,
  frameworkScope: ComplianceFramework | null = null
): ClockPolicy {
  const criticalWorkHours = workflowDays.critical * 24;
  const scopeLabel = frameworkScope ?? 'global';
  const explanation =
    `Work queue deadlines (workflow_policy: ${workflowDays.critical} days / ${criticalWorkHours} hours for critical) ` +
    `govern /work due_at and overdue counts from finding first_seen_at or case opened_at. ` +
    `Framework remediation SLAs (compliance_sla_rules [${scopeLabel}]: ${slaHours.critical} hours for critical) ` +
    `govern mapped compliance SLA breach counts in /controls from findings.first_seen_at. ` +
    `Because these two clocks use separate targets, a critical finding can breach its ${slaHours.critical}-hour ` +
    `framework SLA while still within its ${workflowDays.critical}-day work queue deadline (or vice versa).`;

  return clockPolicySchema.parse({
    work_queue_deadline: {
      source: 'workflow_policy',
      clock_start: 'finding_first_seen_or_case_opened',
      critical_days: workflowDays.critical,
      critical_hours: criticalWorkHours,
      high_days: workflowDays.high,
      medium_days: workflowDays.medium,
      low_days: workflowDays.low,
      governs: 'Active ticket due_at and overdue status in /work.',
    },
    framework_remediation_sla: {
      source: 'compliance_sla_rules',
      clock_start: 'findings.first_seen_at',
      scope: scopeLabel,
      critical_hours: slaHours.critical,
      high_hours: slaHours.high,
      medium_hours: slaHours.medium,
      low_hours: slaHours.low,
      info_hours: slaHours.info,
      governs: 'Mapped compliance framework SLA breach and at-risk counts in /controls.',
    },
    explanation,
  });
}

export async function loadClockPolicy(
  db: TransactionSql,
  framework: ComplianceFramework | null = null
): Promise<ClockPolicy> {
  const [policyRows, slaRows] = await Promise.all([
    db<{ critical: number; high: number; medium: number; low: number }[]>`
      select critical, high, medium, low from workflow_policy limit 1`,
    db`
      select * from compliance_sla_rules
      where framework is null
        ${framework === null ? db`` : db`or framework = ${framework}`}
      order by framework nulls first, severity`,
  ]);

  const wf = policyRows[0] ?? DEFAULT_WORKFLOW_DAYS;
  const slaHours: Record<Severity, number> = {
    critical: DEFAULT_FRAMEWORK_SLA_HOURS.critical.remediate,
    high: DEFAULT_FRAMEWORK_SLA_HOURS.high.remediate,
    medium: DEFAULT_FRAMEWORK_SLA_HOURS.medium.remediate,
    low: DEFAULT_FRAMEWORK_SLA_HOURS.low.remediate,
    info: DEFAULT_FRAMEWORK_SLA_HOURS.info.remediate,
  };
  for (const raw of slaRows) {
    const rule = complianceSlaRuleFromRow(raw);
    if (rule.framework === null || rule.framework === framework) {
      slaHours[rule.severity] = rule.remediate_within_hours;
    }
  }
  for (const sev of SEVERITIES) {
    if (!Number.isInteger(slaHours[sev])) {
      slaHours[sev] = DEFAULT_FRAMEWORK_SLA_HOURS[sev].remediate;
    }
  }
  return buildClockPolicy(wf, slaHours, framework);
}
