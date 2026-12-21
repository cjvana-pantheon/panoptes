// Shared policy clock metadata explaining the distinction between the
// operator work queue deadline (workflow_policy, default 7 days / 168h for
// critical) and compliance framework remediation SLAs (compliance_sla_rules,
// default 72h remediate / 24h retest / 80% escalation for critical).

import {
  type ComplianceFramework,
  FINDING_STATUSES,
  type FindingStatus,
  SEVERITIES,
  type Severity,
  complianceSlaRuleFromRow,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';

const HOUR_MS = 3_600_000;
const PULL_ASSET_RE = /^pull:[^#]+#[0-9]+$/;

export const DEFAULT_WORKFLOW_DAYS = Object.freeze({
  critical: 7,
  high: 30,
  medium: 90,
  low: 180,
});

export const WORK_QUEUE_WEEK_WINDOW_DAYS = 7;

export const DEFAULT_FRAMEWORK_SLA_HOURS: Readonly<
  Record<Severity, { remediate: number; retest: number; escalate: number }>
> = Object.freeze({
  critical: { remediate: 72, retest: 24, escalate: 80 },
  high: { remediate: 336, retest: 72, escalate: 80 },
  medium: { remediate: 720, retest: 168, escalate: 80 },
  low: { remediate: 2160, retest: 336, escalate: 80 },
  info: { remediate: 4320, retest: 720, escalate: 80 },
});

export function atRiskAfterHours(remediateWithinHours: number, escalateAtPct: number): number {
  return Math.round(((remediateWithinHours * escalateAtPct) / 100) * 100) / 100;
}

export const GOVERNING_CLOCKS = ['framework_sla', 'workflow_due', 'equal', 'none'] as const;
export const governingClockSchema = z.enum(GOVERNING_CLOCKS);
export type GoverningClock = (typeof GOVERNING_CLOCKS)[number];

export const DUAL_CLOCK_LIFECYCLE_STATES = [
  'open',
  'triaged',
  'fixed_pending_verification',
  'dismissed',
  'reopened',
  'fixed',
] as const;
export type DualClockLifecycleState = (typeof DUAL_CLOCK_LIFECYCLE_STATES)[number];

export interface WorkflowPolicyDays {
  readonly critical: number;
  readonly high: number;
  readonly medium: number;
  readonly low: number;
}

export interface EffectiveClockSlaRule {
  readonly framework: ComplianceFramework | null;
  readonly severity: Severity;
  readonly remediate_within_hours: number;
  readonly retest_within_hours: number;
  readonly escalate_at_pct: number;
}

export const clockPolicySchema = z.object({
  work_queue_deadline: z.object({
    source: z.literal('workflow_policy'),
    clock_start: z.literal('finding_first_seen_or_case_opened'),
    critical_days: z.int().min(1),
    critical_hours: z.int().min(24),
    high_days: z.int().min(1),
    medium_days: z.int().min(1),
    low_days: z.int().min(1),
    week_window_days: z.int().min(1),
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
    critical_retest_hours: z.int().min(1),
    high_retest_hours: z.int().min(1),
    medium_retest_hours: z.int().min(1),
    low_retest_hours: z.int().min(1),
    info_retest_hours: z.int().min(1),
    escalate_at_pct: z.int().min(10).max(99),
    critical_at_risk_after_hours: z.number().min(0),
    high_at_risk_after_hours: z.number().min(0),
    medium_at_risk_after_hours: z.number().min(0),
    low_at_risk_after_hours: z.number().min(0),
    info_at_risk_after_hours: z.number().min(0),
    governs: z.string(),
  }),
  critical_at_risk_after_hours: z.number().min(0),
  escalate_at_pct: z.int().min(10).max(99),
  work_queue_week_window_days: z.int().min(1),
  policy_divergence_warning: z.boolean(),
  policy_divergence_summary: z.string().nullable(),
  at_risk_vs_due_soon_note: z.string(),
  explanation: z.string(),
});

export type ClockPolicy = z.output<typeof clockPolicySchema>;

export const dualClocksSchema = z.object({
  lifecycle_state: z.enum(DUAL_CLOCK_LIFECYCLE_STATES),
  is_pr_only: z.boolean(),
  pr_scope_note: z.string().nullable(),
  mapped_frameworks: z.array(z.string()),
  reopened_at: z.date().nullable(),
  reopen_rule_note: z.string().nullable(),
  workflow_clock: z.object({
    window_hours: z.int().min(24).nullable(),
    start_at: z.date(),
    due_at: z.date().nullable(),
    included: z.boolean(),
    exclusion_reason: z.string().nullable(),
    overdue: z.boolean(),
  }),
  framework_sla_clock: z.object({
    framework: z.string(),
    remediate_within_hours: z.int().min(1),
    retest_within_hours: z.int().min(1),
    escalate_at_pct: z.int().min(10).max(99),
    at_risk_after_hours: z.number().min(0),
    start_at: z.date(),
    due_at: z.date(),
    retest_due_at: z.date().nullable(),
    included: z.boolean(),
    exclusion_reason: z.string().nullable(),
    breached: z.boolean(),
    at_risk: z.boolean(),
  }),
  earliest_applicable_due_at: z.date().nullable(),
  governing_clock: z.enum(GOVERNING_CLOCKS),
  policy_divergence_warning: z.boolean(),
  policy_divergence_note: z.string().nullable(),
});

export type DualClocks = z.output<typeof dualClocksSchema>;

export const policyDivergenceSchema = z.object({
  severity: z.enum(SEVERITIES),
  workflow_days: z.int().min(1).nullable(),
  workflow_hours: z.int().min(1).nullable(),
  sla_remediate_hours: z.int().min(1),
  sla_retest_hours: z.int().min(1),
  sla_escalate_at_pct: z.int().min(1).max(100),
  sla_at_risk_hours: z.number().nonnegative(),
  diverges: z.boolean(),
  summary: z.string(),
});

export type PolicyDivergence = z.output<typeof policyDivergenceSchema>;

export const dualClockSummarySchema = z.object({
  workflow_clock: z.object({
    window_days: z.int().min(1).nullable(),
    window_hours: z.int().min(1).nullable(),
    start_at: z.date().nullable(),
    due_at: z.date().nullable(),
    included: z.boolean(),
    inclusion_rule: z.string(),
    exclusion_reason: z.string().nullable(),
    overdue: z.boolean(),
  }),
  framework_sla_clock: z.object({
    framework: z.string(),
    remediate_within_hours: z.int().min(1),
    retest_within_hours: z.int().min(1),
    escalate_at_pct: z.int().min(1).max(100),
    at_risk_after_hours: z.number().nonnegative(),
    start_at: z.date().nullable(),
    due_at: z.date().nullable(),
    retest_due_at: z.date().nullable(),
    included: z.boolean(),
    inclusion_rule: z.string(),
    exclusion_reason: z.string().nullable(),
    breached: z.boolean(),
    at_risk: z.boolean(),
  }),
  earliest_applicable_due_at: z.date().nullable(),
  governing_clock: governingClockSchema,
  policy_divergence_warning: z.boolean(),
  policy_divergence_explanation: z.string().nullable(),
  lifecycle_note: z.string().nullable(),
});

export type DualClockSummary = z.output<typeof dualClockSummarySchema>;

export interface DualClockFindingInput {
  readonly status: FindingStatus;
  readonly severity: Severity;
  readonly first_seen_at: Date;
  readonly last_seen_at?: Date | null;
  readonly resolved_at?: Date | null;
  readonly reopened_at?: Date | null;
  readonly verified_absent_at?: Date | null;
  readonly workflow_due_at?: Date | null;
  readonly asset_key: string;
  readonly asset_kind?: string | null;
  readonly mapped_frameworks?: readonly string[];
}

export interface DualClockWorkflowPolicy {
  readonly critical: number;
  readonly high: number;
  readonly medium: number;
  readonly low: number;
}

export interface DualClockSlaRule {
  readonly framework: ComplianceFramework | null;
  readonly remediate_within_hours: number;
  readonly retest_within_hours: number;
  readonly escalate_at_pct: number;
}

function isoDay(value: Date): string {
  return value.toISOString().slice(0, 10);
}

function roundHours(value: number): number {
  return Math.round(value * 100) / 100;
}

export function workflowWindowDaysForSeverity(
  workflowDays: WorkflowPolicyDays,
  severity: Severity
): number | null {
  switch (severity) {
    case 'critical':
      return workflowDays.critical;
    case 'high':
      return workflowDays.high;
    case 'medium':
      return workflowDays.medium;
    case 'low':
      return workflowDays.low;
    case 'info':
      return null;
  }
}

export function workflowWindowHoursForSeverity(
  workflowDays: DualClockWorkflowPolicy,
  severity: Severity
): number | null {
  const days = workflowWindowDaysForSeverity(workflowDays, severity);
  return days === null ? null : days * 24;
}

export function isPullRequestAsset(assetKey: string, assetKind?: string | null): boolean {
  return assetKind === 'pull_request' || PULL_ASSET_RE.test(assetKey);
}

/**
 * Pure dual-clock evaluator reconciling workflow_policy deadlines with compliance_sla_rules
 * across open, triaged, fixed-pending-verification (awaiting_promotion / unverified fixed),
 * dismissed (false_positive, accepted_risk, retired), reopened, and PR-only findings.
 */
export function evaluateDualClocks(
  finding: DualClockFindingInput,
  workflowDays: DualClockWorkflowPolicy,
  slaRule: DualClockSlaRule,
  now: Date
): DualClocks {
  const status = z.enum(FINDING_STATUSES).parse(finding.status);
  const severity = finding.severity;
  const startAt = finding.first_seen_at;
  const reopenedAt = finding.reopened_at ?? null;
  const verifiedAbsentAt = finding.verified_absent_at ?? null;
  const isPrOnly = isPullRequestAsset(finding.asset_key, finding.asset_kind);
  const prScopeNote = isPrOnly
    ? `Pull-request asset (${finding.asset_key}): active PR findings are included in workflow_tickets and in installation-wide or whole-repository service compliance scorecards from first_seen_at; dismissed, fixed, and retired PR findings are excluded from active breaches and overdue counts.`
    : null;

  const isDismissed =
    status === 'false_positive' || status === 'accepted_risk' || status === 'retired';
  const isActive = status === 'open' || status === 'triaged' || status === 'awaiting_promotion';

  let lifecycleState: DualClockLifecycleState;
  if (isDismissed) {
    lifecycleState = 'dismissed';
  } else if (status === 'awaiting_promotion') {
    lifecycleState = 'fixed_pending_verification';
  } else if (status === 'fixed') {
    lifecycleState = verifiedAbsentAt === null ? 'fixed_pending_verification' : 'fixed';
  } else if (reopenedAt !== null) {
    lifecycleState = 'reopened';
  } else if (status === 'triaged') {
    lifecycleState = 'triaged';
  } else {
    lifecycleState = 'open';
  }

  const reopenRuleNote =
    reopenedAt !== null
      ? `Reopened at ${reopenedAt.toISOString()}. Both workflow_policy deadlines and compliance_sla_rules continue measuring from original first_seen_at (${startAt.toISOString()}).`
      : null;

  // 1) Workflow queue clock (workflow_policy)
  const workflowWindowHours = workflowWindowHoursForSeverity(workflowDays, severity);
  const computedWorkflowDue =
    finding.workflow_due_at !== undefined
      ? finding.workflow_due_at
      : isActive && workflowWindowHours !== null
        ? new Date(startAt.getTime() + workflowWindowHours * HOUR_MS)
        : null;

  let workflowIncluded = false;
  let workflowExclusion: string | null = null;
  let workflowOverdue = false;

  if (isActive) {
    if (computedWorkflowDue !== null) {
      workflowIncluded = true;
      workflowOverdue = computedWorkflowDue.getTime() < now.getTime();
    } else {
      workflowIncluded = false;
      workflowExclusion =
        'Informational findings have no default work queue deadline unless a workflow rule sets one.';
    }
  } else if (status === 'false_positive') {
    workflowExclusion =
      'Dismissed as false_positive: excluded from active work queue deadlines and overdue counts.';
  } else if (status === 'accepted_risk') {
    workflowExclusion =
      'Dismissed as accepted_risk: excluded from active work queue deadlines while risk acceptance remains active.';
  } else if (status === 'retired') {
    workflowExclusion =
      'Dismissed as retired (decommissioned repository): excluded from active work queue deadlines and overdue counts.';
  } else {
    workflowExclusion = 'Closed as fixed: excluded from active work queue overdue counts.';
  }

  // 2) Compliance framework remediation SLA clock (compliance_sla_rules)
  const frameworkLabel = slaRule.framework ?? 'global';
  const slaWindowMs = slaRule.remediate_within_hours * HOUR_MS;
  const slaDueAt = new Date(startAt.getTime() + slaWindowMs);
  const atRiskHours = atRiskAfterHours(slaRule.remediate_within_hours, slaRule.escalate_at_pct);
  const elapsedMs = Math.max(0, now.getTime() - startAt.getTime());

  const pendingRetest =
    status === 'awaiting_promotion' || (status === 'fixed' && verifiedAbsentAt === null);
  const retestBase =
    verifiedAbsentAt ?? finding.resolved_at ?? finding.last_seen_at ?? finding.first_seen_at;
  const retestDueAt = pendingRetest
    ? new Date(retestBase.getTime() + slaRule.retest_within_hours * HOUR_MS)
    : null;

  let slaIncluded = false;
  let slaExclusion: string | null = null;
  let slaBreached = false;
  let slaAtRisk = false;

  if (isActive) {
    slaIncluded = true;
    slaBreached = now.getTime() > slaDueAt.getTime();
    slaAtRisk = !slaBreached && elapsedMs >= (slaWindowMs * slaRule.escalate_at_pct) / 100;
  } else if (status === 'false_positive') {
    slaExclusion =
      'Dismissed as false_positive: excluded from open compliance SLA breaches and at-risk counts.';
  } else if (status === 'accepted_risk') {
    slaExclusion =
      'Dismissed as accepted_risk: excluded from open compliance SLA breaches (tracked separately under accepted_risk_findings).';
  } else if (status === 'retired') {
    slaExclusion =
      'Dismissed as retired: excluded from all compliance open, breached, at-risk, and passing counts.';
  } else if (verifiedAbsentAt === null) {
    slaExclusion = `Closed as fixed pending automated retest verification (${slaRule.retest_within_hours}h retest window): excluded from active remediation breaches.`;
  } else {
    slaExclusion =
      'Closed and verified fixed: excluded from active compliance remediation SLA breaches.';
  }

  // 3) Earliest applicable deadline & governing clock
  let earliestApplicableDueAt: Date | null = null;
  let governingClock: GoverningClock = 'none';

  if (workflowIncluded && computedWorkflowDue !== null && slaIncluded) {
    const wfTs = computedWorkflowDue.getTime();
    const slaTs = slaDueAt.getTime();
    if (slaTs < wfTs) {
      governingClock = 'framework_sla';
      earliestApplicableDueAt = slaDueAt;
    } else if (wfTs < slaTs) {
      governingClock = 'workflow_due';
      earliestApplicableDueAt = computedWorkflowDue;
    } else {
      governingClock = 'equal';
      earliestApplicableDueAt = slaDueAt;
    }
  } else if (slaIncluded) {
    governingClock = 'framework_sla';
    earliestApplicableDueAt = slaDueAt;
  } else if (workflowIncluded && computedWorkflowDue !== null) {
    governingClock = 'workflow_due';
    earliestApplicableDueAt = computedWorkflowDue;
  }

  // 4) Policy divergence check for this severity
  let policyDivergenceWarning = false;
  let policyDivergenceNote: string | null = null;
  if (workflowWindowHours === null) {
    policyDivergenceWarning = true;
    policyDivergenceNote =
      `Policy divergence for ${severity}: workflow_policy has no default deadline while compliance_sla_rules [${frameworkLabel}] ` +
      `sets ${slaRule.remediate_within_hours}h remediation (${slaRule.retest_within_hours}h retest, ${slaRule.escalate_at_pct}% / ${atRiskHours}h escalation).`;
  } else if (workflowWindowHours !== slaRule.remediate_within_hours) {
    policyDivergenceWarning = true;
    const wfDays = Math.round((workflowWindowHours / 24) * 10) / 10;
    policyDivergenceNote =
      `Policy divergence for ${severity}: workflow_policy deadline is ${workflowWindowHours}h (${wfDays}d) while ` +
      `compliance_sla_rules [${frameworkLabel}] remediation SLA is ${slaRule.remediate_within_hours}h ` +
      `(retest ${slaRule.retest_within_hours}h, at risk after ${slaRule.escalate_at_pct}% / ${atRiskHours}h).`;
  }

  return dualClocksSchema.parse({
    lifecycle_state: lifecycleState,
    is_pr_only: isPrOnly,
    pr_scope_note: prScopeNote,
    mapped_frameworks: [...new Set(finding.mapped_frameworks ?? [])].sort(),
    reopened_at: reopenedAt,
    reopen_rule_note: reopenRuleNote,
    workflow_clock: {
      window_hours: workflowWindowHours,
      start_at: startAt,
      due_at: computedWorkflowDue,
      included: workflowIncluded,
      exclusion_reason: workflowExclusion,
      overdue: workflowOverdue,
    },
    framework_sla_clock: {
      framework: frameworkLabel,
      remediate_within_hours: slaRule.remediate_within_hours,
      retest_within_hours: slaRule.retest_within_hours,
      escalate_at_pct: slaRule.escalate_at_pct,
      at_risk_after_hours: atRiskHours,
      start_at: startAt,
      due_at: slaDueAt,
      retest_due_at: retestDueAt,
      included: slaIncluded,
      exclusion_reason: slaExclusion,
      breached: slaBreached,
      at_risk: slaAtRisk,
    },
    earliest_applicable_due_at: earliestApplicableDueAt,
    governing_clock: governingClock,
    policy_divergence_warning: policyDivergenceWarning,
    policy_divergence_note: policyDivergenceNote,
  });
}

export function buildPolicyDivergences(
  workflowDays: WorkflowPolicyDays,
  slaBySeverity: ReadonlyMap<Severity, EffectiveClockSlaRule>
): PolicyDivergence[] {
  return [...SEVERITIES].reverse().map((severity) => {
    const wfDays = workflowWindowDaysForSeverity(workflowDays, severity);
    const wfHours = wfDays === null ? null : wfDays * 24;
    const fallback = DEFAULT_FRAMEWORK_SLA_HOURS[severity];
    const rule = slaBySeverity.get(severity) ?? {
      framework: null,
      severity,
      remediate_within_hours: fallback.remediate,
      retest_within_hours: fallback.retest,
      escalate_at_pct: fallback.escalate,
    };
    const atRiskHours = roundHours((rule.remediate_within_hours * rule.escalate_at_pct) / 100);
    const diverges = wfHours !== null && wfHours !== rule.remediate_within_hours;
    const summary =
      wfHours === null
        ? `${severity}: no default work queue deadline; framework SLA is ${rule.remediate_within_hours}h remediate / ${rule.retest_within_hours}h retest / ${rule.escalate_at_pct}% (${atRiskHours}h) escalation.`
        : diverges
          ? `${severity}: work queue ${wfDays}d (${wfHours}h) differs from framework SLA ${rule.remediate_within_hours}h remediate (${rule.retest_within_hours}h retest, ${rule.escalate_at_pct}% / ${atRiskHours}h escalation).`
          : `${severity}: work queue ${wfDays}d (${wfHours}h) aligns with framework SLA ${rule.remediate_within_hours}h (${rule.retest_within_hours}h retest, ${rule.escalate_at_pct}% / ${atRiskHours}h escalation).`;
    return {
      severity,
      workflow_days: wfDays,
      workflow_hours: wfHours,
      sla_remediate_hours: rule.remediate_within_hours,
      sla_retest_hours: rule.retest_within_hours,
      sla_escalate_at_pct: rule.escalate_at_pct,
      sla_at_risk_hours: atRiskHours,
      diverges,
      summary,
    };
  });
}

export interface EvaluateDualClocksInput {
  readonly kind: 'finding' | 'case' | 'alert' | 'chain';
  readonly severity: Severity;
  readonly status: string;
  readonly opened_at: Date;
  readonly due_at: Date | null;
  readonly reopened_at?: Date | null;
  readonly verified_absent_at?: Date | null;
  readonly last_seen_at?: Date | null;
  readonly asset_key?: string | null;
}

const ACTIVE_FINDING_STATES = new Set(['open', 'triaged', 'awaiting_promotion']);
const DISMISSED_OR_CLOSED_STATES = new Set(['fixed', 'false_positive', 'accepted_risk', 'retired']);

/**
 * Pure rundown dual-clock evaluator reconciling workflow_policy deadlines with compliance_sla_rules
 * across findings, cases, alerts, and chains (covering active, triaged, awaiting_promotion,
 * reopened, dismissed/retired, and pull-request-only records).
 */
export function evaluateRundownDualClocks(
  entry: EvaluateDualClocksInput,
  workflowDays: WorkflowPolicyDays,
  slaBySeverity: ReadonlyMap<Severity, EffectiveClockSlaRule>,
  now: Date
): DualClockSummary {
  const wfDays = workflowWindowDaysForSeverity(workflowDays, entry.severity);
  const wfHours = wfDays === null ? null : wfDays * 24;
  const fallback = DEFAULT_FRAMEWORK_SLA_HOURS[entry.severity];
  const slaRule = slaBySeverity.get(entry.severity) ?? {
    framework: null,
    severity: entry.severity,
    remediate_within_hours: fallback.remediate,
    retest_within_hours: fallback.retest,
    escalate_at_pct: fallback.escalate,
  };
  const scopeLabel = slaRule.framework ?? 'global';
  const atRiskHours = roundHours((slaRule.remediate_within_hours * slaRule.escalate_at_pct) / 100);
  const isPullAsset = typeof entry.asset_key === 'string' && PULL_ASSET_RE.test(entry.asset_key);
  const pullSuffix = isPullAsset
    ? ` Pull-request asset (${entry.asset_key}) stays in scope while active.`
    : '';

  // 1. Evaluate workflow_policy work queue clock.
  let wfIncluded: boolean;
  let wfStart: Date | null;
  let wfDue: Date | null;
  let wfOverdue: boolean;
  let wfInclusionRule: string;
  let wfExclusionReason: string | null = null;

  if (entry.kind === 'finding') {
    if (DISMISSED_OR_CLOSED_STATES.has(entry.status) || !ACTIVE_FINDING_STATES.has(entry.status)) {
      wfIncluded = false;
      wfStart = entry.opened_at;
      wfDue = null;
      wfOverdue = false;
      wfInclusionRule =
        'Active findings (open, triaged, awaiting_promotion) carry work queue deadlines.';
      wfExclusionReason = `Excluded from active work queue because status is ${entry.status}.`;
    } else {
      wfStart = entry.opened_at;
      wfDue = entry.due_at;
      wfIncluded = wfDue !== null;
      wfOverdue = wfDue !== null && wfDue.getTime() < now.getTime();
      if (!wfIncluded) {
        wfInclusionRule = 'Active findings receive workflow_policy deadlines by severity.';
        wfExclusionReason =
          entry.severity === 'info'
            ? 'Informational findings have no default work queue deadline.'
            : 'No work queue deadline is assigned to this finding.';
      } else if (entry.reopened_at) {
        wfInclusionRule = `Active reopened finding (reopened ${isoDay(entry.reopened_at)}); work queue clock continues measuring from original first_seen_at (${isoDay(entry.opened_at)}).${pullSuffix}`;
      } else if (entry.status === 'awaiting_promotion') {
        wfInclusionRule = `Fixed pending verification (awaiting_promotion); work queue deadline stays active from first_seen_at (${isoDay(entry.opened_at)}) until verified absent on all watched branches.${pullSuffix}`;
      } else if (entry.status === 'triaged') {
        wfInclusionRule = `Triaged active finding; work queue clock runs ${wfDays}d (${wfHours}h) from first_seen_at (${isoDay(entry.opened_at)}).${pullSuffix}`;
      } else {
        wfInclusionRule = `Active finding; work queue clock runs ${wfDays}d (${wfHours}h) from first_seen_at (${isoDay(entry.opened_at)}).${pullSuffix}`;
      }
    }
  } else if (entry.kind === 'case') {
    wfStart = entry.opened_at;
    wfDue = entry.due_at;
    wfIncluded = entry.status === 'open' && wfDue !== null;
    wfOverdue = wfIncluded && wfDue !== null && wfDue.getTime() < now.getTime();
    wfInclusionRule = `Open incident case; work queue clock runs from opened_at (${isoDay(entry.opened_at)}).`;
    wfExclusionReason = wfIncluded
      ? null
      : entry.status !== 'open'
        ? `Excluded from active work queue because case status is ${entry.status}.`
        : 'No work queue deadline is assigned to this case.';
  } else {
    wfIncluded = false;
    wfStart = null;
    wfDue = null;
    wfOverdue = false;
    wfInclusionRule = 'Work queue deadlines apply to findings and open cases.';
    wfExclusionReason =
      entry.kind === 'alert'
        ? 'Alerts do not carry a work queue deadline until escalated to a case.'
        : 'Attack-path chains inherit deadlines from linked findings rather than standalone workflow_policy deadlines.';
  }

  // 2. Evaluate compliance_sla_rules framework remediation SLA clock.
  let slaIncluded: boolean;
  let slaStart: Date | null;
  let slaDue: Date | null;
  let slaRetestDue: Date | null = null;
  let slaBreached: boolean;
  let slaAtRisk: boolean;
  let slaInclusionRule: string;
  let slaExclusionReason: string | null = null;

  if (entry.kind === 'finding') {
    if (DISMISSED_OR_CLOSED_STATES.has(entry.status) || !ACTIVE_FINDING_STATES.has(entry.status)) {
      slaIncluded = false;
      slaStart = entry.opened_at;
      slaDue = null;
      slaRetestDue = null;
      slaBreached = false;
      slaAtRisk = false;
      slaInclusionRule =
        'Active findings (open, triaged, awaiting_promotion) are evaluated against compliance_sla_rules.';
      slaExclusionReason = `Excluded from active framework remediation SLA breaches because status is ${entry.status}.`;
    } else {
      slaIncluded = true;
      slaStart = entry.opened_at;
      const windowMs = slaRule.remediate_within_hours * HOUR_MS;
      slaDue = new Date(entry.opened_at.getTime() + windowMs);
      const elapsedMs = Math.max(0, now.getTime() - entry.opened_at.getTime());
      slaBreached = now.getTime() > slaDue.getTime();
      slaAtRisk = !slaBreached && elapsedMs >= (windowMs * slaRule.escalate_at_pct) / 100;

      if (entry.status === 'awaiting_promotion' || entry.verified_absent_at != null) {
        const retestOrigin = entry.verified_absent_at ?? entry.last_seen_at ?? entry.opened_at;
        slaRetestDue = new Date(retestOrigin.getTime() + slaRule.retest_within_hours * HOUR_MS);
        slaInclusionRule = `Fixed pending verification (${entry.status}): ${slaRule.retest_within_hours}h retest window (due ${isoDay(slaRetestDue)}) alongside ${slaRule.remediate_within_hours}h remediation SLA from first_seen_at (${isoDay(entry.opened_at)}), escalating at ${slaRule.escalate_at_pct}% (${atRiskHours}h).${pullSuffix}`;
      } else if (entry.reopened_at) {
        slaInclusionRule = `Reopened finding (reopened ${isoDay(entry.reopened_at)}): ${slaRule.remediate_within_hours}h remediation SLA continues from original first_seen_at (${isoDay(entry.opened_at)}), retest ${slaRule.retest_within_hours}h, escalating at ${slaRule.escalate_at_pct}% (${atRiskHours}h).${pullSuffix}`;
      } else if (entry.status === 'triaged') {
        slaInclusionRule = `Triaged active finding: ${slaRule.remediate_within_hours}h remediation SLA from first_seen_at (${isoDay(entry.opened_at)}), retest ${slaRule.retest_within_hours}h, escalating at ${slaRule.escalate_at_pct}% (${atRiskHours}h).${pullSuffix}`;
      } else {
        slaInclusionRule = `Active finding: ${slaRule.remediate_within_hours}h remediation SLA from first_seen_at (${isoDay(entry.opened_at)}), retest ${slaRule.retest_within_hours}h, escalating at ${slaRule.escalate_at_pct}% (${atRiskHours}h).${pullSuffix}`;
      }
    }
  } else {
    slaIncluded = false;
    slaStart = null;
    slaDue = null;
    slaRetestDue = null;
    slaBreached = false;
    slaAtRisk = false;
    slaInclusionRule =
      'Framework remediation SLAs evaluate active findings mapped to framework controls.';
    slaExclusionReason = `Excluded from framework remediation SLA clock because record kind is ${entry.kind}.`;
  }

  // 3. Reconcile earliest applicable deadline & governing clock.
  const activeWfDue = wfIncluded ? wfDue : null;
  const activeSlaDue =
    slaIncluded && slaDue !== null
      ? slaRetestDue !== null && slaRetestDue.getTime() < slaDue.getTime()
        ? slaRetestDue
        : slaDue
      : slaIncluded
        ? slaRetestDue
        : null;

  let earliest: Date | null = null;
  let governing: GoverningClock = 'none';
  if (activeWfDue !== null && activeSlaDue !== null) {
    if (activeSlaDue.getTime() < activeWfDue.getTime()) {
      earliest = activeSlaDue;
      governing = 'framework_sla';
    } else if (activeWfDue.getTime() < activeSlaDue.getTime()) {
      earliest = activeWfDue;
      governing = 'workflow_due';
    } else {
      earliest = activeWfDue;
      governing = 'equal';
    }
  } else if (activeSlaDue !== null) {
    earliest = activeSlaDue;
    governing = 'framework_sla';
  } else if (activeWfDue !== null) {
    earliest = activeWfDue;
    governing = 'workflow_due';
  }

  // 4. Policy divergence warning when both policies govern a finding with different windows.
  const diverges =
    entry.kind === 'finding' && wfHours !== null && wfHours !== slaRule.remediate_within_hours;
  const divergenceExplanation = diverges
    ? `Policy divergence for ${entry.severity}: work queue deadline is ${wfDays}d (${wfHours}h) while framework SLA (${scopeLabel}) is ${slaRule.remediate_within_hours}h remediate / ${slaRule.retest_within_hours}h retest / ${slaRule.escalate_at_pct}% (${atRiskHours}h) escalation. Earliest deadline governs.`
    : null;

  // 5. Concise lifecycle note for special states (reopened, awaiting_promotion, dismissed, PR-only).
  const notes: string[] = [];
  if (entry.kind === 'finding') {
    if (entry.status === 'triaged') {
      notes.push('Triaged: both work queue and framework SLA clocks continue from first_seen_at.');
    } else if (entry.status === 'awaiting_promotion') {
      notes.push(
        `Fixed pending verification (awaiting_promotion): ${slaRule.retest_within_hours}h retest window active until verified absent on all watched branches.`
      );
    } else if (DISMISSED_OR_CLOSED_STATES.has(entry.status)) {
      notes.push(
        `Status ${entry.status}: excluded from active overdue and framework SLA breach clocks.`
      );
    }
    if (entry.reopened_at) {
      notes.push(
        `Reopened ${isoDay(entry.reopened_at)}: both clocks measure from original first_seen_at (${isoDay(entry.opened_at)}).`
      );
    }
    if (isPullAsset && entry.asset_key) {
      notes.push(
        `PR-only record (${entry.asset_key}): tracked by both clocks while active unless repo scope excludes pull requests.`
      );
    }
  }

  return {
    workflow_clock: {
      window_days: wfDays,
      window_hours: wfHours,
      start_at: wfStart,
      due_at: wfDue,
      included: wfIncluded,
      inclusion_rule: wfInclusionRule,
      exclusion_reason: wfExclusionReason,
      overdue: wfOverdue,
    },
    framework_sla_clock: {
      framework: scopeLabel,
      remediate_within_hours: slaRule.remediate_within_hours,
      retest_within_hours: slaRule.retest_within_hours,
      escalate_at_pct: slaRule.escalate_at_pct,
      at_risk_after_hours: atRiskHours,
      start_at: slaStart,
      due_at: slaDue,
      retest_due_at: slaRetestDue,
      included: slaIncluded,
      inclusion_rule: slaInclusionRule,
      exclusion_reason: slaExclusionReason,
      breached: slaBreached,
      at_risk: slaAtRisk,
    },
    earliest_applicable_due_at: earliest,
    governing_clock: governing,
    policy_divergence_warning: diverges,
    policy_divergence_explanation: divergenceExplanation,
    lifecycle_note: notes.length > 0 ? notes.join(' ') : null,
  };
}

export function buildClockPolicy(
  workflowDays: DualClockWorkflowPolicy,
  slaHours: Record<Severity, number>,
  frameworkScope: ComplianceFramework | null = null,
  slaEscalatePct: Partial<Record<Severity, number>> = {},
  slaRetestHours: Partial<Record<Severity, number>> = {}
): ClockPolicy {
  const criticalWorkHours = workflowDays.critical * 24;
  const scopeLabel = frameworkScope ?? 'global';
  const escalatePct: Record<Severity, number> = {
    critical: slaEscalatePct.critical ?? DEFAULT_FRAMEWORK_SLA_HOURS.critical.escalate,
    high: slaEscalatePct.high ?? DEFAULT_FRAMEWORK_SLA_HOURS.high.escalate,
    medium: slaEscalatePct.medium ?? DEFAULT_FRAMEWORK_SLA_HOURS.medium.escalate,
    low: slaEscalatePct.low ?? DEFAULT_FRAMEWORK_SLA_HOURS.low.escalate,
    info: slaEscalatePct.info ?? DEFAULT_FRAMEWORK_SLA_HOURS.info.escalate,
  };
  const retestHours: Record<Severity, number> = {
    critical: slaRetestHours.critical ?? DEFAULT_FRAMEWORK_SLA_HOURS.critical.retest,
    high: slaRetestHours.high ?? DEFAULT_FRAMEWORK_SLA_HOURS.high.retest,
    medium: slaRetestHours.medium ?? DEFAULT_FRAMEWORK_SLA_HOURS.medium.retest,
    low: slaRetestHours.low ?? DEFAULT_FRAMEWORK_SLA_HOURS.low.retest,
    info: slaRetestHours.info ?? DEFAULT_FRAMEWORK_SLA_HOURS.info.retest,
  };
  const criticalAtRiskAfter = atRiskAfterHours(slaHours.critical, escalatePct.critical);
  const highAtRiskAfter = atRiskAfterHours(slaHours.high, escalatePct.high);
  const mediumAtRiskAfter = atRiskAfterHours(slaHours.medium, escalatePct.medium);
  const lowAtRiskAfter = atRiskAfterHours(slaHours.low, escalatePct.low);
  const infoAtRiskAfter = atRiskAfterHours(slaHours.info, escalatePct.info);

  const divergentParts: string[] = [];
  for (const sev of ['critical', 'high', 'medium', 'low'] as const) {
    const wfHours = workflowDays[sev] * 24;
    const fwHours = slaHours[sev];
    if (wfHours !== fwHours) {
      divergentParts.push(`${sev} ${wfHours}h (${workflowDays[sev]}d) vs ${fwHours}h`);
    }
  }
  const policyDivergenceWarning = divergentParts.length > 0;
  const policyDivergenceSummary = policyDivergenceWarning
    ? `Work queue deadlines (workflow_policy) diverge from compliance remediation SLAs (compliance_sla_rules [${scopeLabel}]): ${divergentParts.join(', ')}. The tighter clock governs earliest applicable deadline.`
    : null;

  const atRiskVsDueSoonNote =
    `Framework SLA "at risk" triggers only after ${escalatePct.critical}% of the remediation window elapses ` +
    `(${criticalAtRiskAfter}h to ${slaHours.critical}h after first_seen_at for critical; breached after ${slaHours.critical}h; retest ${retestHours.critical}h), ` +
    `so fresh critical findings under ${criticalAtRiskAfter}h old report 0 at risk. ` +
    `Work queue "due in ${WORK_QUEUE_WEEK_WINDOW_DAYS} days" (due=week) counts every active ticket whose workflow_policy deadline ` +
    `(${workflowDays.critical} days / ${criticalWorkHours}h for critical) falls within the next ${WORK_QUEUE_WEEK_WINDOW_DAYS} days, ` +
    `so brand-new critical tickets with a ${workflowDays.critical}-day deadline all appear under due in ${WORK_QUEUE_WEEK_WINDOW_DAYS} days even while 0 have crossed the ${escalatePct.critical}% (${criticalAtRiskAfter}h) framework SLA at-risk threshold.`;

  const explanation =
    `Work queue deadlines (workflow_policy: ${workflowDays.critical} days / ${criticalWorkHours} hours for critical; due=week window: next ${WORK_QUEUE_WEEK_WINDOW_DAYS} days) ` +
    `govern /work due_at and overdue counts from finding first_seen_at or case opened_at. ` +
    `Framework remediation SLAs (compliance_sla_rules [${scopeLabel}]: ${slaHours.critical} hours for critical, ${retestHours.critical}h retest, at risk after ${escalatePct.critical}% / ${criticalAtRiskAfter} hours) ` +
    `govern mapped compliance SLA breach and at-risk counts in /controls from findings.first_seen_at. ` +
    `Because these two clocks use separate targets, a critical finding can breach its ${slaHours.critical}-hour ` +
    `framework SLA while still within its ${workflowDays.critical}-day work queue deadline, and fresh critical tickets under ${criticalAtRiskAfter} hours old can appear due in ${WORK_QUEUE_WEEK_WINDOW_DAYS} days with 0 framework SLA at risk.`;

  return clockPolicySchema.parse({
    work_queue_deadline: {
      source: 'workflow_policy',
      clock_start: 'finding_first_seen_or_case_opened',
      critical_days: workflowDays.critical,
      critical_hours: criticalWorkHours,
      high_days: workflowDays.high,
      medium_days: workflowDays.medium,
      low_days: workflowDays.low,
      week_window_days: WORK_QUEUE_WEEK_WINDOW_DAYS,
      governs: 'Active ticket due_at, due=week (next 7 days), and overdue status in /work.',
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
      critical_retest_hours: retestHours.critical,
      high_retest_hours: retestHours.high,
      medium_retest_hours: retestHours.medium,
      low_retest_hours: retestHours.low,
      info_retest_hours: retestHours.info,
      escalate_at_pct: escalatePct.critical,
      critical_at_risk_after_hours: criticalAtRiskAfter,
      high_at_risk_after_hours: highAtRiskAfter,
      medium_at_risk_after_hours: mediumAtRiskAfter,
      low_at_risk_after_hours: lowAtRiskAfter,
      info_at_risk_after_hours: infoAtRiskAfter,
      governs:
        'Mapped compliance framework SLA breach and at-risk counts in /controls (at risk between escalate_at_pct and 100% elapsed; retest window governs verification after fix/promotion).',
    },
    critical_at_risk_after_hours: criticalAtRiskAfter,
    escalate_at_pct: escalatePct.critical,
    work_queue_week_window_days: WORK_QUEUE_WEEK_WINDOW_DAYS,
    policy_divergence_warning: policyDivergenceWarning,
    policy_divergence_summary: policyDivergenceSummary,
    at_risk_vs_due_soon_note: atRiskVsDueSoonNote,
    explanation,
  });
}

export interface ClockReconciliationSummary {
  readonly policy_divergence_warning: boolean;
  readonly policy_divergence_summary: string | null;
  readonly work_queue_clock_start: string;
  readonly framework_sla_clock_start: string;
  readonly work_queue_week_window_days: number;
  readonly critical_at_risk_after_hours: number;
  readonly critical_retest_hours: number;
  readonly escalate_at_pct: number;
  readonly at_risk_vs_due_soon_note: string;
  readonly by_severity: readonly {
    readonly severity: Severity;
    readonly workflow_hours: number | null;
    readonly framework_sla_hours: number;
    readonly retest_within_hours: number;
    readonly escalate_at_pct: number;
    readonly at_risk_after_hours: number;
    readonly governing_clock: GoverningClock;
    readonly policy_divergence_warning: boolean;
  }[];
  readonly lifecycle_inclusion_rules: Readonly<Record<string, string>>;
}

export function buildClockReconciliationSummary(
  clockPolicy: ClockPolicy,
  slaRules: readonly {
    readonly severity: Severity;
    readonly remediate_within_hours: number;
    readonly retest_within_hours: number;
    readonly escalate_at_pct: number;
  }[]
): ClockReconciliationSummary {
  const wfDays: DualClockWorkflowPolicy = {
    critical: clockPolicy.work_queue_deadline.critical_days,
    high: clockPolicy.work_queue_deadline.high_days,
    medium: clockPolicy.work_queue_deadline.medium_days,
    low: clockPolicy.work_queue_deadline.low_days,
  };
  const ruleBySeverity = new Map(slaRules.map((r) => [r.severity, r]));
  const bySeverity = (['critical', 'high', 'medium', 'low', 'info'] as const).map((severity) => {
    const fallback = DEFAULT_FRAMEWORK_SLA_HOURS[severity];
    const rule = ruleBySeverity.get(severity);
    const fwHours = rule?.remediate_within_hours ?? fallback.remediate;
    const retestHours = rule?.retest_within_hours ?? fallback.retest;
    const escalatePct = rule?.escalate_at_pct ?? fallback.escalate;
    const wfHours = workflowWindowHoursForSeverity(wfDays, severity);
    const governing: GoverningClock =
      wfHours === null
        ? 'framework_sla'
        : fwHours < wfHours
          ? 'framework_sla'
          : wfHours < fwHours
            ? 'workflow_due'
            : 'equal';
    return {
      severity,
      workflow_hours: wfHours,
      framework_sla_hours: fwHours,
      retest_within_hours: retestHours,
      escalate_at_pct: escalatePct,
      at_risk_after_hours: atRiskAfterHours(fwHours, escalatePct),
      governing_clock: governing,
      policy_divergence_warning: wfHours === null || wfHours !== fwHours,
    };
  });

  return {
    policy_divergence_warning: clockPolicy.policy_divergence_warning,
    policy_divergence_summary: clockPolicy.policy_divergence_summary,
    work_queue_clock_start: clockPolicy.work_queue_deadline.clock_start,
    framework_sla_clock_start: clockPolicy.framework_remediation_sla.clock_start,
    work_queue_week_window_days: clockPolicy.work_queue_week_window_days,
    critical_at_risk_after_hours: clockPolicy.critical_at_risk_after_hours,
    critical_retest_hours: clockPolicy.framework_remediation_sla.critical_retest_hours,
    escalate_at_pct: clockPolicy.escalate_at_pct,
    at_risk_vs_due_soon_note: clockPolicy.at_risk_vs_due_soon_note,
    by_severity: bySeverity,
    lifecycle_inclusion_rules: {
      open_and_triaged:
        'Included in both workflow_policy work queue deadlines and compliance_sla_rules remediation SLAs from findings.first_seen_at.',
      fixed_pending_verification:
        'awaiting_promotion findings remain active in remediation clocks and add a retest_within_hours (24h critical) verification window; fixed findings without verified_absent_at are excluded from open breaches while tracking the retest window.',
      dismissed:
        'false_positive, accepted_risk, and retired findings are excluded from both active work queue overdue counts and open compliance SLA breach/at-risk counts (accepted_risk is reported separately under accepted_risk_findings; retired is excluded from passing counts).',
      reopened:
        'Reopened findings retain their original findings.first_seen_at start timestamp alongside reopened_at; neither workflow_policy nor compliance_sla_rules resets on reopen.',
      pull_request_only:
        'Pull-request assets (pull:<repo>#<number>) are included in workflow_tickets and installation-wide or whole-repo service compliance scorecards while active, and excluded once dismissed, fixed, or retired.',
    },
  };
}

export async function loadEffectiveClockRules(
  db: TransactionSql,
  framework: ComplianceFramework | null = null
): Promise<{
  workflowDays: WorkflowPolicyDays;
  slaBySeverity: Map<Severity, EffectiveClockSlaRule>;
  clockPolicy: ClockPolicy;
  policyDivergences: PolicyDivergence[];
}> {
  const [policyRows, slaRows] = await Promise.all([
    db<{ critical: number; high: number; medium: number; low: number }[]>`
      select critical, high, medium, low from workflow_policy limit 1`,
    db`
      select * from compliance_sla_rules
      where framework is null
        ${framework === null ? db`` : db`or framework = ${framework}`}
      order by framework nulls first, severity`,
  ]);

  const workflowDays: WorkflowPolicyDays = policyRows[0] ?? DEFAULT_WORKFLOW_DAYS;
  const slaBySeverity = new Map<Severity, EffectiveClockSlaRule>();
  for (const sev of SEVERITIES) {
    const fallback = DEFAULT_FRAMEWORK_SLA_HOURS[sev];
    slaBySeverity.set(sev, {
      framework: null,
      severity: sev,
      remediate_within_hours: fallback.remediate,
      retest_within_hours: fallback.retest,
      escalate_at_pct: fallback.escalate,
    });
  }
  for (const raw of slaRows) {
    const rule = complianceSlaRuleFromRow(raw);
    if (rule.framework === null || rule.framework === framework) {
      slaBySeverity.set(rule.severity, {
        framework: rule.framework,
        severity: rule.severity,
        remediate_within_hours: Number.isInteger(rule.remediate_within_hours)
          ? rule.remediate_within_hours
          : DEFAULT_FRAMEWORK_SLA_HOURS[rule.severity].remediate,
        retest_within_hours: Number.isInteger(rule.retest_within_hours)
          ? rule.retest_within_hours
          : DEFAULT_FRAMEWORK_SLA_HOURS[rule.severity].retest,
        escalate_at_pct: Number.isInteger(rule.escalate_at_pct)
          ? rule.escalate_at_pct
          : DEFAULT_FRAMEWORK_SLA_HOURS[rule.severity].escalate,
      });
    }
  }
  const slaHours: Record<Severity, number> = {
    critical: slaBySeverity.get('critical')!.remediate_within_hours,
    high: slaBySeverity.get('high')!.remediate_within_hours,
    medium: slaBySeverity.get('medium')!.remediate_within_hours,
    low: slaBySeverity.get('low')!.remediate_within_hours,
    info: slaBySeverity.get('info')!.remediate_within_hours,
  };
  const slaEscalatePct: Record<Severity, number> = {
    critical: slaBySeverity.get('critical')!.escalate_at_pct,
    high: slaBySeverity.get('high')!.escalate_at_pct,
    medium: slaBySeverity.get('medium')!.escalate_at_pct,
    low: slaBySeverity.get('low')!.escalate_at_pct,
    info: slaBySeverity.get('info')!.escalate_at_pct,
  };
  const slaRetestHours: Record<Severity, number> = {
    critical: slaBySeverity.get('critical')!.retest_within_hours,
    high: slaBySeverity.get('high')!.retest_within_hours,
    medium: slaBySeverity.get('medium')!.retest_within_hours,
    low: slaBySeverity.get('low')!.retest_within_hours,
    info: slaBySeverity.get('info')!.retest_within_hours,
  };
  return {
    workflowDays,
    slaBySeverity,
    clockPolicy: buildClockPolicy(
      workflowDays,
      slaHours,
      framework,
      slaEscalatePct,
      slaRetestHours
    ),
    policyDivergences: buildPolicyDivergences(workflowDays, slaBySeverity),
  };
}

export async function loadClockPolicy(
  db: TransactionSql,
  framework: ComplianceFramework | null = null
): Promise<ClockPolicy> {
  return (await loadEffectiveClockRules(db, framework)).clockPolicy;
}

/**
 * Loads active workflow_policy and tightest applicable compliance_sla_rules for a single finding
 * and evaluates its dual-clock breakdown.
 */
export async function loadFindingDualClocks(
  db: TransactionSql,
  finding: DualClockFindingInput,
  now: Date
): Promise<DualClocks> {
  const [policyRows, slaRows] = await Promise.all([
    db<{ critical: number; high: number; medium: number; low: number }[]>`
      select critical, high, medium, low from workflow_policy limit 1`,
    db`
      select * from compliance_sla_rules
      where severity = ${finding.severity}
      order by framework nulls first`,
  ]);
  const wf = policyRows[0] ?? DEFAULT_WORKFLOW_DAYS;
  const fallback = DEFAULT_FRAMEWORK_SLA_HOURS[finding.severity];
  const mappedSet = new Set(finding.mapped_frameworks ?? []);

  let selected: DualClockSlaRule = {
    framework: null,
    remediate_within_hours: fallback.remediate,
    retest_within_hours: fallback.retest,
    escalate_at_pct: fallback.escalate,
  };
  let hasGlobal = false;
  for (const raw of slaRows) {
    const rule = complianceSlaRuleFromRow(raw);
    if (rule.framework === null) {
      selected = {
        framework: null,
        remediate_within_hours: rule.remediate_within_hours,
        retest_within_hours: rule.retest_within_hours,
        escalate_at_pct: rule.escalate_at_pct,
      };
      hasGlobal = true;
    } else if (mappedSet.has(rule.framework)) {
      if (!hasGlobal || rule.remediate_within_hours < selected.remediate_within_hours) {
        selected = {
          framework: rule.framework,
          remediate_within_hours: rule.remediate_within_hours,
          retest_within_hours: rule.retest_within_hours,
          escalate_at_pct: rule.escalate_at_pct,
        };
      }
    }
  }
  return evaluateDualClocks(finding, wf, selected, now);
}
