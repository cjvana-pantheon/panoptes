// Smart WAF Mitigation Card for Finding Detail (/findings/:id).
// Non-negotiable framing: every WAF or edge rule shown or recorded here is a
// TEMPORARY MITIGATION, never a remediation. It does not fix root cause, does not
// close the finding, and does not pause remediation SLA clocks.

import {
  ArrowRight,
  ChartBar,
  ClipboardText,
  Copy,
  Flask,
  Plus,
  Prohibit,
  ShieldWarning,
} from '@phosphor-icons/react';
import {
  FALSE_POSITIVE_RISKS,
  HOST_MITIGATION_LABELS,
  MITIGATION_CLASSIFICATION,
  MITIGATION_KINDS,
  MITIGATION_RULE_MODES,
  NATIVE_WAF_PROVIDERS,
  REMEDIATION_FOLLOWUP_PRIORITIES,
  REMEDIATION_FOLLOWUP_STATUSES,
  REMEDIATION_KINDS,
  WAF_PROVIDERS,
  buildRemediationTicketMarkdown,
  isActiveMitigationMode,
  isHostMitigationKind,
  type FalsePositiveRisk,
  type MitigationKind,
  type MitigationRuleMode,
  type NativeWafProvider,
  type RemediationFollowupPriority,
  type RemediationKind,
  type WafProvider,
} from '@panoptes/core/remediation-followups';
import { simulateWafRule } from '@panoptes/core/waf-mitigations';
import type { WafPromotionReadiness } from '@panoptes/core/siem';
import {
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';
import { z } from 'zod';
import {
  FINDING_STATUSES,
  SEVERITIES,
  type FindingStatus,
  type Severity,
  label,
} from '../enums.js';
import { shortId } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, Field, INPUT, Mark, Text, useApp } from '../ui.js';
import { StatusPill, type Tone, copyTextSafely } from './parity-ui.js';
import { isCapabilityNotWired } from './parity-v2-api.js';
import {
  controlLabel,
  followupPriorityLabel,
  followupStatusLabel,
  followupStatusTone,
  formatUtcTimestamp,
  providerDisplayLabel,
  recommendedFollowupClientSchema,
  remediationKindLabel,
  type FollowupViewClient,
  type RecommendedFollowupClient,
} from './remediation-followup-card.js';
import { ErrorLine, bar, card, column, hint, outside, useAction } from './workflow-ui.js';

export const WAF_MITIGATION_BANNER_COPY =
  'Temporary mitigation only -- not a remediation. WAF rules reduce edge exposure while you fix the root cause; they never close this finding or pause its SLA clock.';

export const wafExtractedContextClientSchema = z.object({
  route_path: outside.nullable(),
  http_method: z.string().nullable(),
  parameter_name: outside.nullable(),
  header_name: outside.nullable(),
  hostname: outside.nullable(),
  cve_id: z.string().nullable(),
});
export type WafExtractedContextClient = z.output<typeof wafExtractedContextClientSchema>;

export const wafProviderRuleClientSchema = z.object({
  provider: z.enum(NATIVE_WAF_PROVIDERS),
  rule_name: outside,
  target_scope: outside,
  audit_expression: outside,
  enforce_expression: outside,
  iac_snippet: outside.nullable(),
  false_positive_risk: z.enum(FALSE_POSITIVE_RISKS),
  false_positive_notes: z.array(z.string()),
  coverage_gaps: z.array(z.string()),
  rollout_steps: z.array(z.string()),
  rollback_guidance: z.string(),
});
export type WafProviderRuleClient = z.output<typeof wafProviderRuleClientSchema>;

export const wafSuggestClientSchema = z.object({
  finding_id: z.guid(),
  finding_title: outside,
  severity: z.enum(SEVERITIES),
  status: z.enum(FINDING_STATUSES),
  classification: z.literal(MITIGATION_CLASSIFICATION),
  is_remediation: z.literal(false),
  remediation_required: z.literal(true),
  mitigation_disclaimer: z.string(),
  waf_applicable: z.boolean(),
  attack_class: z.string().nullable(),
  applicability_reason: z.string(),
  extracted_context: wafExtractedContextClientSchema,
  recommended_ttl_days: z.int(),
  max_ttl_days: z.int(),
  rules: z.array(wafProviderRuleClientSchema),
  recommended_followup: recommendedFollowupClientSchema,
});
export type WafSuggestClient = z.output<typeof wafSuggestClientSchema>;

export const mitigationViewClientSchema = z.object({
  id: z.guid(),
  finding_id: z.guid(),
  finding_title: outside,
  finding_status: z.enum(FINDING_STATUSES),
  finding_severity: z.enum(SEVERITIES),
  case_id: z.guid().nullable(),
  mitigation_kind: z.enum(MITIGATION_KINDS),
  provider: z.enum(WAF_PROVIDERS),
  rule_name: outside,
  rule_expression: outside,
  rule_mode: z.enum(MITIGATION_RULE_MODES),
  target_scope: outside,
  false_positive_risk: z.enum(FALSE_POSITIVE_RISKS),
  coverage_gaps: z.array(outside),
  rollout_notes: outside.nullable(),
  deployed_reference: outside.nullable(),
  deployed_at: z.string().nullable(),
  expires_at: z.string(),
  retired_at: z.string().nullable(),
  retirement_reason: outside.nullable(),
  checked_at: z.string().nullable(),
  checked_by_account_id: z.guid().nullable(),
  check_evidence: outside.nullable(),
  expiring_soon: z.boolean(),
  expired: z.boolean(),
  waf_cleanup_needed: z.boolean(),
  paired_followup_id: z.guid().nullable(),
  paired_followup_status: z.enum(REMEDIATION_FOLLOWUP_STATUSES).nullable(),
  created_at: z.string(),
  updated_at: z.string(),
});
export type MitigationViewClient = z.output<typeof mitigationViewClientSchema>;

export const mitigationsListClientSchema = z.object({
  items: z.array(mitigationViewClientSchema),
  active_count: z.int(),
  expiring_soon_count: z.int(),
  cleanup_needed_count: z.int(),
});
export type MitigationsListClient = z.output<typeof mitigationsListClientSchema>;

export const mitigationCreateResponseSchema = z.object({
  mitigation: mitigationViewClientSchema,
  followup_id: z.guid(),
  followup_created: z.boolean(),
  classification: z.literal(MITIGATION_CLASSIFICATION),
  is_remediation: z.literal(false),
});
export type MitigationCreateResponse = z.output<typeof mitigationCreateResponseSchema>;

export const mitigationRecordCheckResponseSchema = z.object({
  mitigation: mitigationViewClientSchema,
});

export const mitigationUpdateModeResponseSchema = z.object({
  mitigation: mitigationViewClientSchema,
  warning: z.string().nullable(),
});
export type MitigationUpdateModeResponse = z.output<typeof mitigationUpdateModeResponseSchema>;

const WAF_PROMOTION_READINESS_VALUES = [
  'ready_for_enforcing',
  'needs_tuning',
  'insufficient_traffic',
  'ready_for_retirement_after_fix',
] as const satisfies readonly WafPromotionReadiness[];

export const mitigationTelemetryClientSchema = z.object({
  mitigation_id: z.guid(),
  finding_id: z.guid(),
  window_hours: z.int(),
  classification: z.literal(MITIGATION_CLASSIFICATION),
  is_remediation: z.literal(false),
  remediation_required: z.literal(true),
  rule_name: outside,
  rule_mode: z.enum(MITIGATION_RULE_MODES),
  observation_hours: z.number(),
  total_scope_requests: z.int(),
  rule_matched_hits: z.int(),
  attack_hits: z.int(),
  blocked_hits: z.int(),
  audit_hits: z.int(),
  estimated_false_positives: z.int(),
  estimated_false_positive_rate: z.number(),
  distinct_attack_ips: z.int(),
  top_attack_ips: z.array(
    z.object({
      ip: outside,
      hits: z.int(),
    })
  ),
  promotion_readiness: z.enum(WAF_PROMOTION_READINESS_VALUES),
  reasons: z.array(z.string()),
  next_steps: z.array(z.string()),
  disclaimer: z.string(),
});
export type MitigationTelemetryClient = z.output<typeof mitigationTelemetryClientSchema>;

export const wafSimulateBenignResultClientSchema = z.object({
  label: z.string(),
  method: z.string(),
  path: outside,
  triggered_false_positive: z.boolean(),
  reason: z.string(),
});
export type WafSimulateBenignResultClient = z.output<typeof wafSimulateBenignResultClientSchema>;

export const wafSimulateBypassRiskClientSchema = z.object({
  vector: z.string(),
  severity: z.enum(SEVERITIES),
  description: z.string(),
  hardening_tip: z.string(),
});
export type WafSimulateBypassRiskClient = z.output<typeof wafSimulateBypassRiskClientSchema>;

export const wafSimulateProviderBudgetClientSchema = z.object({
  provider: z.enum(NATIVE_WAF_PROVIDERS),
  metric_label: z.string(),
  estimated_usage: z.number().min(0),
  provider_limit: z.number().positive(),
  usage_pct: z.number().min(0),
  within_limit: z.boolean(),
  near_limit_warning: z.union([z.boolean(), z.string()]).nullable().optional().default(false),
});
export type WafSimulateProviderBudgetClient = z.output<
  typeof wafSimulateProviderBudgetClientSchema
>;

export const wafSimulateClientSchema = z.object({
  finding_id: z.guid(),
  waf_applicable: z.boolean(),
  provider: z.enum(NATIVE_WAF_PROVIDERS),
  attack_class: z.string().nullable(),
  attack_coverage_pct: z.number().min(0).max(100),
  benign_false_positives: z.int().min(0),
  benign_test_results: z.array(wafSimulateBenignResultClientSchema),
  bypass_risks: z.array(wafSimulateBypassRiskClientSchema),
  hardening_recommendations: z.array(z.string()),
  provider_budget: wafSimulateProviderBudgetClientSchema.nullable(),
  classification: z.literal(MITIGATION_CLASSIFICATION),
  is_remediation: z.literal(false),
  remediation_required: z.literal(true),
  mitigation_disclaimer: z.string(),
});
export type WafSimulateClient = z.output<typeof wafSimulateClientSchema>;

/** Builds secret-scrubbed pure-ASCII Jira / GitHub / Linear Markdown from a WAF suggestion blueprint. */
export function formatSuggestionTicketMarkdown(
  suggestion: WafSuggestClient,
  activeRule: WafProviderRuleClient | null,
  previewMode: PreviewRuleMode
): string {
  const blueprint = suggestion.recommended_followup;
  return buildRemediationTicketMarkdown({
    finding_id: suggestion.finding_id,
    severity: suggestion.severity,
    title: blueprint.title,
    remediation_kind: blueprint.remediation_kind,
    priority: blueprint.priority,
    recommended_due_days: blueprint.recommended_due_days,
    root_cause_summary: blueprint.root_cause_summary,
    fix_plan: blueprint.fix_plan,
    verification_criteria: blueprint.verification_criteria,
    mitigation:
      suggestion.waf_applicable && activeRule
        ? {
            provider: activeRule.provider,
            rule_name: activeRule.rule_name,
            rule_mode: previewMode === 'enforce' ? 'enforcing' : 'audit_only',
            target_scope: activeRule.target_scope,
            ttl_days: suggestion.recommended_ttl_days,
          }
        : null,
  });
}

/** Deterministic browser-side dry-run preview used only when server findings.waf_simulate is not wired. */
export function buildClientSideWafSimulation(
  suggestion: WafSuggestClient,
  provider: NativeWafProvider
): WafSimulateClient {
  const ctx = suggestion.extracted_context;
  const attackHint = suggestion.attack_class ?? 'generic';
  const coreResult = simulateWafRule(
    {
      id: suggestion.finding_id,
      rule_id: `panoptes:${attackHint}`,
      title: suggestion.finding_title,
      severity: suggestion.severity,
      location: {
        ...(ctx.route_path ? { route: ctx.route_path.text } : {}),
        ...(ctx.http_method ? { method: ctx.http_method } : {}),
        ...(ctx.parameter_name ? { parameter: ctx.parameter_name.text } : {}),
        ...(ctx.header_name ? { header: ctx.header_name.text } : {}),
        ...(ctx.hostname ? { hostname: ctx.hostname.text } : {}),
      },
      evidence: {
        ...(ctx.cve_id ? { cve: ctx.cve_id } : {}),
      },
    },
    provider
  );
  return {
    finding_id: suggestion.finding_id,
    waf_applicable: coreResult.waf_applicable,
    provider: coreResult.provider,
    attack_class: coreResult.attack_class,
    attack_coverage_pct: coreResult.attack_coverage_pct,
    benign_false_positives: coreResult.benign_false_positives,
    benign_test_results: coreResult.benign_test_results.map((item) => ({
      label: item.label,
      method: item.method,
      path: {
        untrusted: true as const,
        text: item.query ? `${item.path}?${item.query}` : item.path,
      },
      triggered_false_positive: item.matched_by_rule,
      reason: item.note,
    })),
    bypass_risks: coreResult.bypass_risks.map((risk) => ({
      vector: risk.technique,
      severity: risk.severity,
      description: risk.summary,
      hardening_tip: risk.hardening_recommendation,
    })),
    hardening_recommendations: [
      ...new Set(coreResult.bypass_risks.map((risk) => risk.hardening_recommendation)),
    ],
    provider_budget: coreResult.provider_budget
      ? {
          provider: coreResult.provider_budget.provider,
          metric_label: `${coreResult.provider_budget.metric_name} (${coreResult.provider_budget.unit})`,
          estimated_usage: coreResult.provider_budget.estimated_usage,
          provider_limit: coreResult.provider_budget.limit,
          usage_pct: coreResult.provider_budget.utilization_pct,
          within_limit: coreResult.provider_budget.within_limit,
          near_limit_warning: coreResult.provider_budget.near_limit_warning ?? false,
        }
      : null,
    classification: MITIGATION_CLASSIFICATION,
    is_remediation: false,
    remediation_required: true,
    mitigation_disclaimer: coreResult.mitigation_disclaimer,
  };
}

export function simulationCoverageTone(pct: number): Tone {
  if (!Number.isFinite(pct) || pct < 40) return 'stop';
  if (pct < 75) return 'warn';
  return 'signal';
}

export function simulationBudgetTone(budget: WafSimulateProviderBudgetClient): Tone {
  if (!budget.within_limit) return 'stop';
  if (budget.near_limit_warning) return 'warn';
  return 'go';
}

/** True when the signed-in role can create or transition temporary mitigations. */
export function canManageMitigations(role: string): boolean {
  return role === 'admin' || role === 'member';
}

const MODE_LABELS: Readonly<Record<MitigationRuleMode, string>> = {
  suggested: 'Suggested',
  audit_only: 'Audit only',
  enforcing: 'Enforcing',
  retired: 'Retired',
  rejected: 'Rejected',
};

export function mitigationModeLabel(mode: MitigationRuleMode): string {
  return MODE_LABELS[mode];
}

export function mitigationModeTone(mode: MitigationRuleMode): Tone {
  switch (mode) {
    case 'audit_only':
      return 'warn';
    case 'enforcing':
      return 'signal';
    case 'suggested':
    case 'retired':
    case 'rejected':
      return 'neutral';
  }
}

const MITIGATION_KIND_LABELS: Readonly<Record<MitigationKind, string>> = {
  waf_rule: 'WAF rule',
  rate_limit: 'Rate limit',
  edge_block: 'Edge block',
  feature_flag: 'Feature flag',
  network_acl: 'Network ACL',
  ...HOST_MITIGATION_LABELS,
};

export function mitigationKindLabel(kind: MitigationKind): string {
  return MITIGATION_KIND_LABELS[kind];
}

const FP_RISK_LABELS: Readonly<Record<FalsePositiveRisk, string>> = {
  low: 'False positive risk: Low',
  medium: 'False positive risk: Medium',
  high: 'False positive risk: High',
};

export function falsePositiveRiskLabel(risk: FalsePositiveRisk): string {
  return FP_RISK_LABELS[risk];
}

export function falsePositiveRiskTone(risk: FalsePositiveRisk): Tone {
  switch (risk) {
    case 'low':
      return 'go';
    case 'medium':
      return 'warn';
    case 'high':
      return 'stop';
  }
}

const PROMOTION_READINESS_LABELS: Readonly<Record<WafPromotionReadiness, string>> = {
  ready_for_enforcing: 'Ready for enforcing',
  needs_tuning: 'Needs tuning',
  insufficient_traffic: 'Insufficient traffic',
  ready_for_retirement_after_fix: 'Ready for retirement',
};

export function promotionReadinessLabel(readiness: WafPromotionReadiness): string {
  return PROMOTION_READINESS_LABELS[readiness];
}

export function promotionReadinessTone(readiness: WafPromotionReadiness): Tone {
  switch (readiness) {
    case 'ready_for_enforcing':
      return 'go';
    case 'needs_tuning':
    case 'ready_for_retirement_after_fix':
      return 'warn';
    case 'insufficient_traffic':
      return 'neutral';
  }
}

export function formatFalsePositiveRatePct(rate: number): string {
  if (!Number.isFinite(rate) || rate <= 0) return '0%';
  const pct = Math.min(100, rate * 100);
  return `${pct.toFixed(pct < 10 ? 1 : 0)}%`;
}

export function isMitigationCleanupRequired(
  mitigation: Pick<
    MitigationViewClient,
    'rule_mode' | 'waf_cleanup_needed' | 'finding_status' | 'paired_followup_status'
  >,
  currentFindingStatus?: FindingStatus
): boolean {
  if (!isActiveMitigationMode(mitigation.rule_mode)) return false;
  if (mitigation.waf_cleanup_needed) return true;
  if (mitigation.finding_status === 'fixed' || currentFindingStatus === 'fixed') return true;
  if (mitigation.paired_followup_status === 'verified_fixed') return true;
  return false;
}

export type PreviewRuleMode = 'audit' | 'enforce';

export interface MitigationCreateDraft {
  readonly provider: WafProvider;
  readonly mitigation_kind: MitigationKind;
  readonly rule_mode: 'suggested' | 'audit_only' | 'enforcing';
  readonly ttl_days: string;
  readonly rule_name: string;
  readonly target_scope: string;
  readonly rule_expression: string;
  readonly false_positive_risk: FalsePositiveRisk;
  readonly deployed_reference: string;
  readonly rollout_notes: string;
  readonly coverage_gaps: readonly string[];
  readonly existing_followup_id: string;
  readonly followup_title: string;
  readonly followup_remediation_kind: RemediationKind;
  readonly followup_priority: RemediationFollowupPriority;
  readonly followup_due_days: string;
  readonly followup_tracking_ref: string;
}

export function buildMitigationCreateDraft(
  suggestion: WafSuggestClient,
  selectedRule: WafProviderRuleClient | null,
  previewMode: PreviewRuleMode,
  defaultExistingFollowupId = ''
): MitigationCreateDraft {
  const mode: 'audit_only' | 'enforcing' = previewMode === 'enforce' ? 'enforcing' : 'audit_only';
  const expression = selectedRule
    ? mode === 'enforcing'
      ? selectedRule.enforce_expression.text
      : selectedRule.audit_expression.text
    : '';
  return {
    provider: selectedRule?.provider ?? (suggestion.waf_applicable ? 'cloudflare' : 'other'),
    mitigation_kind: suggestion.waf_applicable ? 'waf_rule' : 'host_firewall',
    rule_mode: mode,
    ttl_days: String(
      Math.min(suggestion.max_ttl_days, Math.max(1, suggestion.recommended_ttl_days))
    ),
    rule_name: selectedRule?.rule_name.text ?? '',
    target_scope: selectedRule?.target_scope.text ?? '',
    rule_expression: expression,
    false_positive_risk: selectedRule?.false_positive_risk ?? 'medium',
    deployed_reference: '',
    rollout_notes: selectedRule ? selectedRule.rollout_steps.join('\n') : '',
    coverage_gaps: selectedRule?.coverage_gaps ?? [],
    existing_followup_id: defaultExistingFollowupId,
    followup_title: suggestion.recommended_followup.title.text,
    followup_remediation_kind: suggestion.recommended_followup.remediation_kind,
    followup_priority: suggestion.recommended_followup.priority,
    followup_due_days: String(
      Math.min(90, Math.max(1, suggestion.recommended_followup.recommended_due_days))
    ),
    followup_tracking_ref: '',
  };
}

/** A host or cluster control has no WAF provider, and a provider template does not describe it. */
export function withMitigationKind(
  draft: MitigationCreateDraft,
  kind: MitigationKind,
  suggestion: Pick<WafSuggestClient, 'rules'>
): MitigationCreateDraft {
  const next = { ...draft, mitigation_kind: kind };
  if (!isHostMitigationKind(kind)) return next;
  const fromTemplate = suggestion.rules.some((rule) =>
    [rule.audit_expression.text, rule.enforce_expression.text].includes(draft.rule_expression)
  );
  return {
    ...next,
    provider: 'other',
    ...(fromTemplate
      ? {
          rule_name: '',
          target_scope: '',
          rule_expression: '',
          rollout_notes: '',
          coverage_gaps: [],
          false_positive_risk: 'medium',
        }
      : {}),
  };
}

export type MitigationCreateValidation =
  | {
      readonly ok: true;
      readonly payload: {
        readonly provider: WafProvider;
        readonly mitigation_kind: MitigationKind;
        readonly rule_mode: 'suggested' | 'audit_only' | 'enforcing';
        readonly ttl_days: number;
        readonly rule_name: string;
        readonly target_scope: string;
        readonly rule_expression: string;
        readonly false_positive_risk: FalsePositiveRisk;
        readonly coverage_gaps: string[];
        readonly rollout_notes?: string;
        readonly deployed_reference?: string;
        readonly existing_followup_id?: string;
        readonly followup?: {
          readonly title?: string;
          readonly remediation_kind?: RemediationKind;
          readonly priority?: RemediationFollowupPriority;
          readonly due_days?: number;
          readonly tracking_ref?: string;
        };
      };
    }
  | {
      readonly ok: false;
      readonly field:
        'ttl_days' | 'rule_name' | 'target_scope' | 'rule_expression' | 'followup_due_days';
      readonly message: string;
    };

export function validateMitigationCreateInput(
  draft: MitigationCreateDraft,
  maxTtlDays: number
): MitigationCreateValidation {
  const ttlDays = Number(draft.ttl_days.trim());
  if (!draft.ttl_days.trim() || !Number.isInteger(ttlDays) || ttlDays < 1 || ttlDays > maxTtlDays) {
    return {
      ok: false,
      field: 'ttl_days',
      message: `Enter a whole number of days between 1 and ${String(maxTtlDays)}.`,
    };
  }
  const ruleName = draft.rule_name.trim();
  if (ruleName.length === 0 || ruleName.length > 200) {
    return {
      ok: false,
      field: 'rule_name',
      message: 'Enter a rule name between 1 and 200 characters.',
    };
  }
  const targetScope = draft.target_scope.trim();
  if (targetScope.length === 0 || targetScope.length > 500) {
    return {
      ok: false,
      field: 'target_scope',
      message: 'Enter a target scope between 1 and 500 characters.',
    };
  }
  const ruleExpression = draft.rule_expression.trim();
  if (ruleExpression.length === 0 || ruleExpression.length > 8000) {
    return {
      ok: false,
      field: 'rule_expression',
      message: 'Enter a rule expression between 1 and 8,000 characters.',
    };
  }
  const existingFollowupId = draft.existing_followup_id.trim();
  const rolloutNotes = draft.rollout_notes.trim();
  const deployedRef = draft.deployed_reference.trim();

  if (existingFollowupId) {
    return {
      ok: true,
      payload: {
        provider: draft.provider,
        mitigation_kind: draft.mitigation_kind,
        rule_mode: draft.rule_mode,
        ttl_days: ttlDays,
        rule_name: ruleName,
        target_scope: targetScope,
        rule_expression: ruleExpression,
        false_positive_risk: draft.false_positive_risk,
        coverage_gaps: draft.coverage_gaps
          .map((g) => g.trim())
          .filter(Boolean)
          .slice(0, 20),
        ...(rolloutNotes ? { rollout_notes: rolloutNotes.slice(0, 4000) } : {}),
        ...(deployedRef ? { deployed_reference: deployedRef.slice(0, 300) } : {}),
        existing_followup_id: existingFollowupId,
      },
    };
  }

  const followupDueDays = Number(draft.followup_due_days.trim());
  if (
    !draft.followup_due_days.trim() ||
    !Number.isInteger(followupDueDays) ||
    followupDueDays < 1 ||
    followupDueDays > 90
  ) {
    return {
      ok: false,
      field: 'followup_due_days',
      message: 'Enter a follow-up due window between 1 and 90 days.',
    };
  }

  const followupTitle = draft.followup_title.trim();
  const followupTracking = draft.followup_tracking_ref.trim();

  return {
    ok: true,
    payload: {
      provider: draft.provider,
      mitigation_kind: draft.mitigation_kind,
      rule_mode: draft.rule_mode,
      ttl_days: ttlDays,
      rule_name: ruleName,
      target_scope: targetScope,
      rule_expression: ruleExpression,
      false_positive_risk: draft.false_positive_risk,
      coverage_gaps: draft.coverage_gaps
        .map((g) => g.trim())
        .filter(Boolean)
        .slice(0, 20),
      ...(rolloutNotes ? { rollout_notes: rolloutNotes.slice(0, 4000) } : {}),
      ...(deployedRef ? { deployed_reference: deployedRef.slice(0, 300) } : {}),
      followup: {
        ...(followupTitle ? { title: followupTitle.slice(0, 300) } : {}),
        remediation_kind: draft.followup_remediation_kind,
        priority: draft.followup_priority,
        due_days: followupDueDays,
        ...(followupTracking ? { tracking_ref: followupTracking.slice(0, 500) } : {}),
      },
    },
  };
}

export function validateRetireReason(reasonRaw: string): string | null {
  const trimmed = reasonRaw.trim();
  if (trimmed.length === 0) {
    return 'Enter a retirement reason confirming the temporary edge rule has been removed.';
  }
  if (trimmed.length > 2000) {
    return 'Retirement reason must be 2,000 characters or fewer.';
  }
  return null;
}

function handleOptionTrackKeyDown(event: KeyboardEvent<HTMLButtonElement>): void {
  const button = event.currentTarget;
  const parent = button.parentElement;
  const next = {
    ArrowRight: button.nextElementSibling ?? parent?.firstElementChild,
    ArrowLeft: button.previousElementSibling ?? parent?.lastElementChild,
    Home: parent?.firstElementChild,
    End: parent?.lastElementChild,
  }[event.key];
  if (next instanceof HTMLButtonElement) {
    event.preventDefault();
    next.focus();
  }
}

/** Pure presentational panel showing live WAF telemetry for a recorded mitigation. */
export function WafMitigationTelemetryPanel({
  telemetry,
  onSelectWindow,
  loadingWindow = false,
}: {
  readonly telemetry: MitigationTelemetryClient;
  readonly onSelectWindow?: ((windowHours: number) => void) | undefined;
  readonly loadingWindow?: boolean | undefined;
}): ReactNode {
  return (
    <div
      role="region"
      aria-label="Live WAF mitigation telemetry"
      className="ph-no-capture space-y-2.5 rounded-[var(--radius-control)] border border-line bg-page p-3 text-xs"
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <ChartBar size={15} aria-hidden="true" />
          <strong className="text-ink">WAF telemetry ({telemetry.window_hours}h window)</strong>
          <StatusPill tone={promotionReadinessTone(telemetry.promotion_readiness)}>
            {promotionReadinessLabel(telemetry.promotion_readiness)}
          </StatusPill>
        </div>
        <div className={bar}>
          <span className="font-mono text-muted">Observed {telemetry.observation_hours} h</span>
          {onSelectWindow ? (
            <div role="group" aria-label="Telemetry window" className="option-track">
              {([24, 72, 168] as const).map((hours) => (
                <button
                  key={hours}
                  type="button"
                  disabled={loadingWindow}
                  aria-pressed={telemetry.window_hours === hours}
                  onKeyDown={handleOptionTrackKeyDown}
                  onClick={() => onSelectWindow(hours)}
                >
                  {hours === 168 ? '7d' : `${String(hours)}h`}
                </button>
              ))}
            </div>
          ) : null}
        </div>
      </div>

      {telemetry.total_scope_requests === 0 ? (
        <p className="text-muted">
          No matching <code>waf_http</code> SIEM events were observed in the last{' '}
          {telemetry.window_hours} hours. Verify WAF log ingestion before promoting to enforce.
        </p>
      ) : null}

      <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 md:grid-cols-6">
        <div className="rounded border border-line bg-sunken p-2">
          <dt className="text-muted">Scope reqs</dt>
          <dd className="font-mono text-sm text-ink">{telemetry.total_scope_requests}</dd>
        </div>
        <div className="rounded border border-line bg-sunken p-2">
          <dt className="text-muted">Rule hits</dt>
          <dd className="font-mono text-sm text-ink">{telemetry.rule_matched_hits}</dd>
        </div>
        <div className="rounded border border-line bg-sunken p-2">
          <dt className="text-muted">Attack hits</dt>
          <dd className="font-mono text-sm text-ink">{telemetry.attack_hits}</dd>
        </div>
        <div className="rounded border border-line bg-sunken p-2">
          <dt className="text-muted">Benign collisions</dt>
          <dd
            className={
              telemetry.estimated_false_positives > 0
                ? 'font-mono text-sm text-warn'
                : 'font-mono text-sm text-ink'
            }
          >
            {telemetry.estimated_false_positives} (
            {formatFalsePositiveRatePct(telemetry.estimated_false_positive_rate)})
          </dd>
        </div>
        <div className="rounded border border-line bg-sunken p-2">
          <dt className="text-muted">Audit / Blocked</dt>
          <dd className="font-mono text-sm text-ink">
            {telemetry.audit_hits} / {telemetry.blocked_hits}
          </dd>
        </div>
        <div className="rounded border border-line bg-sunken p-2">
          <dt className="text-muted">Attack IPs</dt>
          <dd className="font-mono text-sm text-ink">{telemetry.distinct_attack_ips}</dd>
        </div>
      </dl>

      {telemetry.top_attack_ips.length > 0 ? (
        <div className="space-y-1">
          <p className="font-medium text-muted">Top observed source IPs</p>
          <ul className={bar}>
            {telemetry.top_attack_ips.map((entry, idx) => (
              <li
                key={`${entry.ip.text}-${String(idx)}`}
                className="rounded border border-line bg-sunken px-2 py-0.5 font-mono text-ink"
              >
                <Text value={entry.ip} /> ({entry.hits})
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {telemetry.reasons.length > 0 ? (
        <div className="space-y-1">
          <p className="font-medium text-muted">Evaluation findings</p>
          <ul className="list-disc space-y-0.5 pl-4 text-ink">
            {telemetry.reasons.map((reason, idx) => (
              <li key={idx}>{reason}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {telemetry.next_steps.length > 0 ? (
        <div className="space-y-1">
          <p className="font-medium text-muted">Recommended next steps</p>
          <ul className="list-disc space-y-0.5 pl-4 text-ink">
            {telemetry.next_steps.map((step, idx) => (
              <li key={idx}>{step}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <p className="text-muted">{telemetry.disclaimer}</p>
    </div>
  );
}

export interface WafMitigationSimulationPanelProps {
  readonly simulation: WafSimulateClient;
  readonly clientFallback?: boolean | undefined;
}

/** Pure presentational dry-run payload, benign corpus, bypass risk, and provider budget panel. */
export function WafMitigationSimulationPanel({
  simulation,
  clientFallback = false,
}: WafMitigationSimulationPanelProps): ReactNode {
  const coveragePct = Math.max(
    0,
    Math.min(
      100,
      Math.round(
        Number.isFinite(simulation.attack_coverage_pct) ? simulation.attack_coverage_pct : 0
      )
    )
  );
  const coverageTone = simulationCoverageTone(coveragePct);
  const coverageColor =
    coverageTone === 'stop'
      ? 'var(--status-stop)'
      : coverageTone === 'warn'
        ? 'var(--status-warn)'
        : 'var(--signal)';

  const budget = simulation.provider_budget;
  const budgetTone = budget ? simulationBudgetTone(budget) : 'neutral';
  const budgetPct = budget
    ? Math.max(
        0,
        Math.min(100, Math.round(Number.isFinite(budget.usage_pct) ? budget.usage_pct : 0))
      )
    : 0;
  const budgetColor =
    budgetTone === 'stop'
      ? 'var(--status-stop)'
      : budgetTone === 'warn'
        ? 'var(--status-warn)'
        : 'var(--status-go)';
  const nearLimitMessage =
    budget && typeof budget.near_limit_warning === 'string' && budget.near_limit_warning.trim()
      ? budget.near_limit_warning
      : budget && budget.near_limit_warning === true
        ? 'Rule approaches provider capacity threshold. Consider consolidating related findings.'
        : null;

  const benignCount = simulation.benign_test_results.length;
  const benignSummaryTone: Tone =
    benignCount === 0 ? 'neutral' : simulation.benign_false_positives === 0 ? 'go' : 'warn';

  return (
    <div
      role="region"
      aria-label="WAF dry-run simulation results"
      className="ph-no-capture space-y-3 rounded-[var(--radius-control)] border border-line bg-sunken p-3 text-xs"
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <Flask size={15} aria-hidden="true" />
          <strong className="text-ink">
            Dry-run simulation ({providerDisplayLabel(simulation.provider)})
          </strong>
          <StatusPill tone="warn">Temporary mitigation only</StatusPill>
          {clientFallback ? <StatusPill tone="neutral">Client-side preview</StatusPill> : null}
        </div>
        {simulation.attack_class ? (
          <StatusPill tone="neutral">{label(simulation.attack_class)}</StatusPill>
        ) : null}
      </div>

      <div
        role="note"
        aria-label="Simulation temporary mitigation disclaimer"
        className="rounded-[var(--radius-sm)] border border-warn/50 bg-page px-2.5 py-2 text-ink"
      >
        <strong className="text-ink">Temporary mitigation only -- not a remediation.</strong>{' '}
        <span className="text-muted">{simulation.mitigation_disclaimer}</span>
      </div>

      {!simulation.waf_applicable ? (
        <p className="text-muted">
          Dry-run WAF simulation is not applicable for this finding. Track the permanent fix in
          Root-cause remediation follow-ups below.
        </p>
      ) : (
        <>
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <span className="font-medium text-ink">Inert attack vector coverage</span>
                <span className="font-mono font-semibold tabular-nums text-ink">
                  {coveragePct}%
                </span>
              </div>
              <div
                role="progressbar"
                aria-label="Inert attack vector coverage"
                aria-valuenow={coveragePct}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuetext={`${String(coveragePct)} percent of inert attack vectors detected`}
                className="h-2 w-full overflow-hidden rounded-full"
                style={{ background: 'var(--ink-3)' }}
              >
                <div
                  className="h-full rounded-full"
                  style={{ width: `${String(coveragePct)}%`, background: coverageColor }}
                />
              </div>
              <p className="text-muted">
                Measures inert signature coverage only; encoding bypasses and east-west callers
                remain exposed until root cause is fixed.
              </p>
            </div>

            {budget ? (
              <div className="space-y-1.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-ink">{budget.metric_label}</span>
                  <div className={bar}>
                    <span className="font-mono tabular-nums text-ink">
                      {budget.estimated_usage} / {budget.provider_limit} ({budgetPct}%)
                    </span>
                    <StatusPill tone={budgetTone} dot={!budget.within_limit}>
                      {!budget.within_limit
                        ? 'Exceeds limit'
                        : budget.near_limit_warning
                          ? 'Near limit'
                          : 'Within limit'}
                    </StatusPill>
                  </div>
                </div>
                <div
                  role="progressbar"
                  aria-label={`${budget.metric_label} capacity usage`}
                  aria-valuenow={budgetPct}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuetext={`${String(budget.estimated_usage)} of ${String(budget.provider_limit)} (${String(budgetPct)} percent)`}
                  className="h-2 w-full overflow-hidden rounded-full"
                  style={{ background: 'var(--ink-3)' }}
                >
                  <div
                    className="h-full rounded-full"
                    style={{ width: `${String(budgetPct)}%`, background: budgetColor }}
                  />
                </div>
                {nearLimitMessage ? (
                  <p role="status" className="text-warn">
                    {nearLimitMessage}
                  </p>
                ) : null}
              </div>
            ) : null}
          </div>

          <div className="space-y-1.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5">
            <div className={bar + ' justify-between'}>
              <h4 className="font-semibold text-ink">
                Benign traffic false-positive corpus ({benignCount})
              </h4>
              <StatusPill tone={benignSummaryTone} dot={simulation.benign_false_positives > 0}>
                {benignCount === 0
                  ? 'Not run'
                  : `${String(simulation.benign_false_positives)} false ${simulation.benign_false_positives === 1 ? 'positive' : 'positives'}`}
              </StatusPill>
            </div>
            {benignCount === 0 ? (
              <p className="text-muted">No benign corpus samples were evaluated.</p>
            ) : (
              <div
                tabIndex={0}
                role="region"
                aria-label="Benign traffic false-positive corpus table"
                className="overflow-x-auto"
              >
                <table className="w-full border-collapse text-left text-xs">
                  <caption className="sr-only">
                    Benign traffic false-positive corpus results
                  </caption>
                  <thead>
                    <tr className="border-b border-line text-muted">
                      <th scope="col" className="py-1.5 pr-3 font-medium">
                        Sample
                      </th>
                      <th scope="col" className="py-1.5 pr-3 font-medium">
                        Request
                      </th>
                      <th scope="col" className="py-1.5 pr-3 font-medium">
                        Outcome
                      </th>
                      <th scope="col" className="py-1.5 font-medium">
                        Evaluation
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {simulation.benign_test_results.map((sample, idx) => (
                      <tr key={`${sample.label}-${String(idx)}`}>
                        <td className="py-1.5 pr-3 font-medium text-ink">{sample.label}</td>
                        <td className="py-1.5 pr-3 font-mono text-ink [overflow-wrap:anywhere]">
                          {sample.method} <Text value={sample.path} />
                        </td>
                        <td className="py-1.5 pr-3">
                          <StatusPill
                            tone={sample.triggered_false_positive ? 'warn' : 'go'}
                            dot={sample.triggered_false_positive}
                          >
                            {sample.triggered_false_positive ? 'Warn (FP)' : 'Pass'}
                          </StatusPill>
                        </td>
                        <td className="py-1.5 text-muted [overflow-wrap:anywhere]">
                          {sample.reason}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="space-y-1.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5">
            <h4 className="font-semibold text-ink">
              Encoding bypass risks and hardening tips ({simulation.bypass_risks.length})
            </h4>
            {simulation.bypass_risks.length === 0 ? (
              <p className="text-muted">
                No tested encoding bypasses evaded the static rule. Application-layer root-cause
                remediation remains mandatory.
              </p>
            ) : (
              <ul aria-label="Encoding bypass risks" className="space-y-2">
                {simulation.bypass_risks.map((risk, idx) => (
                  <li
                    key={`${risk.vector}-${String(idx)}`}
                    className="space-y-1 rounded-[var(--radius-sm)] border border-line bg-sunken p-2"
                  >
                    <div className={bar}>
                      <Mark value={risk.severity} />
                      <strong className="text-ink">{label(risk.vector)}</strong>
                    </div>
                    <p className="text-ink [overflow-wrap:anywhere]">{risk.description}</p>
                    <p className="text-muted [overflow-wrap:anywhere]">
                      <strong className="text-ink">Hardening tip:</strong> {risk.hardening_tip}
                    </p>
                  </li>
                ))}
              </ul>
            )}

            {simulation.hardening_recommendations.length > 0 ? (
              <div className="border-t border-line pt-2">
                <p className="font-medium text-muted">Hardening recommendations</p>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-ink">
                  {simulation.hardening_recommendations.map((tip, idx) => (
                    <li key={idx}>{tip}</li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        </>
      )}
    </div>
  );
}

/** Returns a shallow copy of record with key omitted (used to clear stale per-mitigation telemetry). */
export function omitRecordKey<T>(record: Record<string, T>, key: string): Record<string, T> {
  if (!(key in record)) return record;
  const next: Record<string, T> = { ...record };
  delete next[key];
  return next;
}

export interface WafMitigationSuggestionPanelProps {
  readonly suggestion: WafSuggestClient;
  readonly selectedProvider: NativeWafProvider;
  readonly previewMode: PreviewRuleMode;
  readonly canWrite: boolean;
  readonly recordBusy?: boolean | undefined;
  readonly copyNotice: { readonly text: string; readonly failed: boolean } | null;
  readonly simulation?: WafSimulateClient | null | undefined;
  readonly simulationClientFallback?: boolean | undefined;
  readonly simulationLoading?: boolean | undefined;
  readonly simulationError?: string | null | undefined;
  readonly onSelectProvider: (provider: NativeWafProvider) => void;
  readonly onSelectPreviewMode: (mode: PreviewRuleMode) => void;
  readonly onCopyText: (labelText: string, value: string) => void;
  readonly onRunSimulation?: (() => void) | undefined;
  readonly onOpenRecordForm: () => void;
  readonly onJumpToFollowup?: (() => void) | undefined;
}

/** Pure presentational panel for Smart WAF Suggestions (applicable or honest non-applicable). */
export function WafMitigationSuggestionPanel({
  suggestion,
  selectedProvider,
  previewMode,
  canWrite,
  recordBusy = false,
  copyNotice,
  simulation = null,
  simulationClientFallback = false,
  simulationLoading = false,
  simulationError = null,
  onSelectProvider,
  onSelectPreviewMode,
  onCopyText,
  onRunSimulation,
  onOpenRecordForm,
  onJumpToFollowup,
}: WafMitigationSuggestionPanelProps): ReactNode {
  const providerLabelId = useId();

  if (!suggestion.waf_applicable) {
    return (
      <div
        role="region"
        aria-label="WAF mitigation applicability"
        className="space-y-3 rounded-[var(--radius-control)] border border-line bg-page p-3.5 text-sm"
      >
        <div className={bar}>
          <StatusPill tone="neutral">WAF mitigation not applicable</StatusPill>
          <span className="font-medium text-ink">WAF mitigation not applicable</span>
        </div>
        <p className="text-xs leading-5 text-ink">{suggestion.applicability_reason}</p>
        <p className="text-xs text-muted">
          Track the permanent fix directly in Root-cause remediation follow-ups below (recommended{' '}
          {remediationKindLabel(suggestion.recommended_followup.remediation_kind).toLowerCase()},{' '}
          due in {suggestion.recommended_followup.recommended_due_days} days).
        </p>
        <div className={bar}>
          {canWrite && onJumpToFollowup ? (
            <Button variant="primary" onClick={onJumpToFollowup}>
              Create root-cause remediation follow-up
              <ArrowRight size={15} aria-hidden="true" />
            </Button>
          ) : (
            <a
              href="#remediation-followups"
              className="press inline-flex items-center gap-1.5 rounded-[var(--radius-control)] border border-line-strong bg-surface px-3 text-sm font-medium text-ink hover:bg-sunken"
            >
              View remediation follow-ups
              <ArrowRight size={15} aria-hidden="true" />
            </a>
          )}
          {canWrite ? (
            <Button variant="secondary" disabled={recordBusy} onClick={onOpenRecordForm}>
              Record a temporary control
            </Button>
          ) : null}
          <Button
            variant="secondary"
            onClick={() =>
              onCopyText(
                'remediation ticket (Jira / GitHub / Linear)',
                formatSuggestionTicketMarkdown(suggestion, null, previewMode)
              )
            }
          >
            <ClipboardText size={15} aria-hidden="true" />
            Copy remediation ticket (Jira / GitHub / Linear)
          </Button>
        </div>
        {copyNotice ? (
          <p
            role={copyNotice.failed ? 'alert' : 'status'}
            className={copyNotice.failed ? 'text-xs text-danger' : 'text-xs text-success'}
          >
            {copyNotice.text}
          </p>
        ) : null}
      </div>
    );
  }

  const activeRule =
    suggestion.rules.find((entry) => entry.provider === selectedProvider) ??
    suggestion.rules[0] ??
    null;

  if (!activeRule) {
    return (
      <div className="rounded-[var(--radius-control)] border border-line bg-page p-3 text-xs text-muted">
        No provider rule templates were returned for this finding. Create a root-cause remediation
        follow-up below.
      </div>
    );
  }

  const activeExpression =
    previewMode === 'enforce' ? activeRule.enforce_expression : activeRule.audit_expression;
  const ctx = suggestion.extracted_context;
  const hasContext = Boolean(
    ctx.route_path ||
    ctx.http_method ||
    ctx.parameter_name ||
    ctx.header_name ||
    ctx.hostname ||
    ctx.cve_id
  );

  return (
    <div className="space-y-3 rounded-[var(--radius-control)] border border-line bg-page p-3.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className={bar}>
          <StatusPill
            tone={falsePositiveRiskTone(activeRule.false_positive_risk)}
            dot={activeRule.false_positive_risk === 'high'}
          >
            {falsePositiveRiskLabel(activeRule.false_positive_risk)}
          </StatusPill>
          {suggestion.attack_class ? (
            <StatusPill tone="neutral">{label(suggestion.attack_class)}</StatusPill>
          ) : null}
          <span className="font-mono text-muted">
            Recommended TTL {suggestion.recommended_ttl_days}d (max {suggestion.max_ttl_days}d for{' '}
            {suggestion.severity})
          </span>
        </div>
        <div className={bar}>
          {onRunSimulation ? (
            <Button
              variant="secondary"
              busy={simulationLoading}
              busyLabel="Simulating..."
              onClick={onRunSimulation}
            >
              <Flask size={15} aria-hidden="true" />
              Run dry-run simulation
            </Button>
          ) : null}
          {canWrite ? (
            <Button variant="primary" disabled={recordBusy} onClick={onOpenRecordForm}>
              <Plus size={15} aria-hidden="true" />
              Record temporary mitigation
            </Button>
          ) : null}
        </div>
      </div>

      <p className="text-muted">{suggestion.applicability_reason}</p>

      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <p id={providerLabelId} className="font-medium text-ink">
            WAF provider
          </p>
          <div className="sm:hidden">
            <select
              aria-labelledby={providerLabelId}
              className={INPUT}
              value={activeRule.provider}
              onChange={(e) => onSelectProvider(e.target.value as NativeWafProvider)}
            >
              {suggestion.rules.map((rule) => (
                <option key={rule.provider} value={rule.provider}>
                  {providerDisplayLabel(rule.provider)}
                </option>
              ))}
            </select>
          </div>
          <div
            role="group"
            aria-label="WAF provider"
            className="option-track hidden max-w-full sm:inline-flex"
          >
            {suggestion.rules.map((rule) => (
              <button
                key={rule.provider}
                type="button"
                aria-pressed={activeRule.provider === rule.provider}
                onKeyDown={handleOptionTrackKeyDown}
                onClick={() => onSelectProvider(rule.provider)}
              >
                {providerDisplayLabel(rule.provider)}
              </button>
            ))}
          </div>
        </div>

        <div className="min-w-0 space-y-1">
          <p className="font-medium text-ink">Rollout mode preview</p>
          <div role="group" aria-label="Rule rollout mode" className="option-track max-w-full">
            <button
              type="button"
              aria-pressed={previewMode === 'audit'}
              onKeyDown={handleOptionTrackKeyDown}
              onClick={() => onSelectPreviewMode('audit')}
            >
              Audit / Log first (recommended 24-72h)
            </button>
            <button
              type="button"
              aria-pressed={previewMode === 'enforce'}
              onKeyDown={handleOptionTrackKeyDown}
              onClick={() => onSelectPreviewMode('enforce')}
            >
              Enforce / Block
            </button>
          </div>
        </div>
      </div>

      {previewMode === 'enforce' ? (
        <div
          role="status"
          className="rounded-[var(--radius-control)] border border-warn/50 bg-sunken px-3 py-2 text-xs text-ink"
        >
          Deploy in Audit / Log mode for 24 to 72 hours first to verify zero benign collisions
          before enabling Enforce / Block.
        </div>
      ) : null}

      {hasContext ? (
        <dl className="grid gap-1.5 rounded-[var(--radius-control)] border border-line bg-sunken p-2.5 sm:grid-cols-[120px_minmax(0,1fr)]">
          {ctx.route_path ? (
            <>
              <dt className="text-muted">Route path</dt>
              <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                <Text value={ctx.route_path} />
              </dd>
            </>
          ) : null}
          {ctx.http_method ? (
            <>
              <dt className="text-muted">HTTP method</dt>
              <dd className="font-mono text-ink">{ctx.http_method}</dd>
            </>
          ) : null}
          {ctx.parameter_name ? (
            <>
              <dt className="text-muted">Parameter</dt>
              <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                <Text value={ctx.parameter_name} />
              </dd>
            </>
          ) : null}
          {ctx.header_name ? (
            <>
              <dt className="text-muted">Header</dt>
              <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                <Text value={ctx.header_name} />
              </dd>
            </>
          ) : null}
          {ctx.hostname ? (
            <>
              <dt className="text-muted">Hostname</dt>
              <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                <Text value={ctx.hostname} />
              </dd>
            </>
          ) : null}
          {ctx.cve_id ? (
            <>
              <dt className="text-muted">CVE / Advisory</dt>
              <dd className="font-mono text-ink">{ctx.cve_id}</dd>
            </>
          ) : null}
        </dl>
      ) : null}

      <div className="space-y-2">
        <div className={bar + ' justify-between'}>
          <div className="min-w-0 space-y-0.5">
            <p className="font-medium text-ink [overflow-wrap:anywhere]">
              Rule: <Text value={activeRule.rule_name} />
            </p>
            <p className="text-muted [overflow-wrap:anywhere]">
              Scope:{' '}
              <code>
                <Text value={activeRule.target_scope} />
              </code>
            </p>
          </div>
          <Button
            variant="secondary"
            onClick={() =>
              onCopyText(
                `${providerDisplayLabel(activeRule.provider)} ${previewMode === 'enforce' ? 'enforce' : 'audit'} rule`,
                activeExpression.text
              )
            }
          >
            <Copy size={15} aria-hidden="true" />
            Copy rule
          </Button>
        </div>

        <pre tabIndex={0} className="parity-pre ph-no-capture">
          <Text value={activeExpression} />
        </pre>

        {copyNotice ? (
          <p
            role={copyNotice.failed ? 'alert' : 'status'}
            className={copyNotice.failed ? 'text-danger' : 'text-success'}
          >
            {copyNotice.text}
          </p>
        ) : null}
      </div>

      {activeRule.iac_snippet ? (
        <details className="rounded-[var(--radius-control)] border border-line bg-sunken px-3 py-2">
          <summary className="cursor-pointer font-medium text-ink">
            Terraform IaC snippet ({providerDisplayLabel(activeRule.provider)})
          </summary>
          <div className="mt-2 space-y-2">
            <div className="flex justify-end">
              <Button
                variant="secondary"
                onClick={() =>
                  onCopyText(
                    `${providerDisplayLabel(activeRule.provider)} Terraform snippet`,
                    activeRule.iac_snippet?.text ?? ''
                  )
                }
              >
                <Copy size={15} aria-hidden="true" />
                Copy Terraform
              </Button>
            </div>
            <pre tabIndex={0} className="parity-pre ph-no-capture">
              <Text value={activeRule.iac_snippet} />
            </pre>
          </div>
        </details>
      ) : null}

      <div className="grid gap-3 md:grid-cols-2">
        <div className="space-y-1.5 rounded-[var(--radius-control)] border border-line bg-sunken p-2.5">
          <h3 className="font-semibold text-ink">
            Known coverage gaps (why WAF is not a remediation)
          </h3>
          <ul className="list-disc space-y-1 pl-4 text-ink">
            {activeRule.coverage_gaps.map((gap, idx) => (
              <li key={idx}>{gap}</li>
            ))}
          </ul>
          {activeRule.false_positive_notes.length > 0 ? (
            <div className="border-t border-line pt-2">
              <h4 className="font-medium text-muted">False-positive notes</h4>
              <ul className="mt-1 list-disc space-y-1 pl-4 text-muted">
                {activeRule.false_positive_notes.map((note, idx) => (
                  <li key={idx}>{note}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>

        <div className="space-y-1.5 rounded-[var(--radius-control)] border border-line bg-sunken p-2.5">
          <h3 className="font-semibold text-ink">Safe rollout steps</h3>
          <ol className="list-decimal space-y-1 pl-4 text-ink">
            {activeRule.rollout_steps.map((step, idx) => (
              <li key={idx}>{step}</li>
            ))}
          </ol>
          <div className="border-t border-line pt-2">
            <h4 className="font-medium text-muted">Rollback guidance</h4>
            <p className="mt-1 text-ink">{activeRule.rollback_guidance}</p>
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-control)] border border-line bg-sunken px-3 py-2">
        <div className="min-w-0 space-y-0.5">
          <p className="font-semibold text-ink [overflow-wrap:anywhere]">
            Paired root-cause blueprint: <Text value={suggestion.recommended_followup.title} />
          </p>
          <p className="text-muted">
            {remediationKindLabel(suggestion.recommended_followup.remediation_kind)} --{' '}
            {followupPriorityLabel(suggestion.recommended_followup.priority)} -- due in{' '}
            {suggestion.recommended_followup.recommended_due_days} days. Temporary WAF rules never
            close this ticket.
          </p>
        </div>
        <Button
          variant="secondary"
          onClick={() =>
            onCopyText(
              'remediation ticket (Jira / GitHub / Linear)',
              formatSuggestionTicketMarkdown(suggestion, activeRule, previewMode)
            )
          }
        >
          <ClipboardText size={15} aria-hidden="true" />
          Copy remediation ticket (Jira / GitHub / Linear)
        </Button>
      </div>

      {simulationError ? (
        <ErrorLine
          error={simulationError}
          {...(onRunSimulation ? { retry: onRunSimulation } : {})}
        />
      ) : null}

      {simulation ? (
        <WafMitigationSimulationPanel
          simulation={simulation}
          clientFallback={simulationClientFallback}
        />
      ) : null}
    </div>
  );
}

export interface RecordedMitigationsListProps {
  readonly items: readonly MitigationViewClient[];
  readonly findingStatus?: FindingStatus | undefined;
  readonly canWrite: boolean;
  readonly modeActionBusy: boolean;
  readonly activeMitigationId: string | null;
  readonly telemetryById: Readonly<Record<string, MitigationTelemetryClient>>;
  readonly telemetryLoadingId: string | null;
  readonly telemetryErrorById: Readonly<Record<string, string>>;
  readonly onCopyRule: (labelText: string, value: string) => void;
  readonly onCheckTelemetry: (mitigationId: string, windowHours?: number) => void;
  readonly onUpdateMode: (mitigationId: string, nextMode: MitigationRuleMode) => void;
  readonly onRequestCheck: (mitigation: MitigationViewClient) => void;
  readonly onRequestRetire: (mitigation: MitigationViewClient) => void;
}

/** Pure presentational list of recorded temporary mitigations for a finding. */
export function RecordedMitigationsList({
  items,
  findingStatus,
  canWrite,
  modeActionBusy,
  activeMitigationId,
  telemetryById,
  telemetryLoadingId,
  telemetryErrorById,
  onCopyRule,
  onCheckTelemetry,
  onUpdateMode,
  onRequestCheck,
  onRequestRetire,
}: RecordedMitigationsListProps): ReactNode {
  if (items.length === 0) {
    return (
      <p className="text-xs text-muted">No temporary mitigations recorded for this finding yet.</p>
    );
  }

  return (
    <div className="space-y-2 border-t border-line pt-3">
      <h3 className="font-semibold text-ink">Recorded temporary mitigations ({items.length})</h3>
      <ul aria-label="Recorded temporary mitigations" className="space-y-2.5">
        {items.map((item) => {
          const active = isActiveMitigationMode(item.rule_mode);
          const onHost = isHostMitigationKind(item.mitigation_kind);
          const cleanupNeeded = isMitigationCleanupRequired(item, findingStatus);
          const telemetry = telemetryById[item.id];
          const telemetryLoading = telemetryLoadingId === item.id;
          const telemetryError = telemetryErrorById[item.id] ?? null;
          const busyThis = modeActionBusy && activeMitigationId === item.id;

          return (
            <li
              key={item.id}
              className="space-y-2.5 rounded-[var(--radius-control)] border border-line bg-sunken p-3 text-xs"
            >
              {cleanupNeeded ? (
                <div
                  role="status"
                  className="flex flex-wrap items-start gap-2 rounded-[var(--radius-control)] border border-stop/50 bg-page px-3 py-2 text-xs"
                >
                  <StatusPill tone="stop" dot>
                    {onHost ? 'Cleanup required' : 'WAF cleanup required'}
                  </StatusPill>
                  <p className="min-w-0 flex-1 text-ink">
                    This finding or its paired remediation follow-up is fixed while this temporary{' '}
                    {onHost
                      ? 'control is still active. Remove it from the host or cluster and retire it below.'
                      : 'WAF rule is still active. Remove the rule from your WAF provider and retire it below.'}
                  </p>
                </div>
              ) : null}

              <div className={bar + ' justify-between'}>
                <div className={bar}>
                  <StatusPill
                    tone={mitigationModeTone(item.rule_mode)}
                    dot={item.rule_mode === 'enforcing'}
                  >
                    {mitigationModeLabel(item.rule_mode)}
                  </StatusPill>
                  {onHost ? null : (
                    <StatusPill tone="neutral">{providerDisplayLabel(item.provider)}</StatusPill>
                  )}
                  <StatusPill tone="neutral">
                    {mitigationKindLabel(item.mitigation_kind)}
                  </StatusPill>
                  <StatusPill tone={falsePositiveRiskTone(item.false_positive_risk)}>
                    {falsePositiveRiskLabel(item.false_positive_risk)}
                  </StatusPill>
                  {active && item.expired ? (
                    <StatusPill tone="stop" dot>
                      Expired
                    </StatusPill>
                  ) : active && item.expiring_soon ? (
                    <StatusPill tone="warn" dot>
                      Expiring soon
                    </StatusPill>
                  ) : null}
                </div>
                <code className="text-muted" title={item.id}>
                  ID {shortId(item.id)}
                </code>
              </div>

              <div className="space-y-1">
                <p className="text-sm font-medium text-ink [overflow-wrap:anywhere]">
                  <Text value={item.rule_name} />
                </p>
                <p className="text-muted [overflow-wrap:anywhere]">
                  Scope:{' '}
                  <code className="text-ink">
                    <Text value={item.target_scope} />
                  </code>
                </p>
              </div>

              <dl className="grid gap-y-1 sm:grid-cols-[140px_minmax(0,1fr)] sm:gap-x-3">
                <dt className="text-muted">Expires (UTC)</dt>
                <dd
                  className={
                    active && item.expired ? 'font-mono text-danger' : 'font-mono text-ink'
                  }
                >
                  <time dateTime={item.expires_at}>{formatUtcTimestamp(item.expires_at)}</time>
                </dd>
                {item.deployed_at ? (
                  <>
                    <dt className="text-muted">Deployed (UTC)</dt>
                    <dd className="font-mono text-ink">
                      <time dateTime={item.deployed_at}>
                        {formatUtcTimestamp(item.deployed_at)}
                      </time>
                    </dd>
                  </>
                ) : null}
                {item.deployed_reference ? (
                  <>
                    <dt className="text-muted">Deployed reference</dt>
                    <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                      <Text value={item.deployed_reference} />
                    </dd>
                  </>
                ) : null}
                {item.checked_at ? (
                  <>
                    <dt className="text-muted">Last check (UTC)</dt>
                    <dd className="text-ink [overflow-wrap:anywhere]">
                      <time className="font-mono" dateTime={item.checked_at}>
                        {formatUtcTimestamp(item.checked_at)}
                      </time>
                      {item.checked_by_account_id
                        ? ` by account ${shortId(item.checked_by_account_id)}`
                        : null}
                      {item.check_evidence ? (
                        <p className="whitespace-pre-wrap">
                          <Text value={item.check_evidence} />
                        </p>
                      ) : null}
                    </dd>
                  </>
                ) : active ? (
                  <>
                    <dt className="text-muted">Last check (UTC)</dt>
                    <dd className="text-muted">Not checked in this mode yet</dd>
                  </>
                ) : null}
                {item.paired_followup_id ? (
                  <>
                    <dt className="text-muted">Paired follow-up</dt>
                    <dd className={bar}>
                      <a
                        href={`#followup-${item.paired_followup_id}`}
                        className="font-mono text-ink underline underline-offset-2"
                      >
                        ID {shortId(item.paired_followup_id)}
                      </a>
                      {item.paired_followup_status ? (
                        <StatusPill tone={followupStatusTone(item.paired_followup_status)}>
                          {followupStatusLabel(item.paired_followup_status)}
                        </StatusPill>
                      ) : null}
                    </dd>
                  </>
                ) : null}
                {item.retired_at ? (
                  <>
                    <dt className="text-muted">Retired (UTC)</dt>
                    <dd className="font-mono text-ink">
                      <time dateTime={item.retired_at}>{formatUtcTimestamp(item.retired_at)}</time>
                    </dd>
                  </>
                ) : null}
                {item.retirement_reason ? (
                  <>
                    <dt className="text-muted">Retirement reason</dt>
                    <dd className="text-ink [overflow-wrap:anywhere]">
                      <Text value={item.retirement_reason} />
                    </dd>
                  </>
                ) : null}
              </dl>

              <details className="rounded-[var(--radius-control)] border border-line bg-page px-2.5 py-2">
                <summary className="cursor-pointer font-medium text-ink">
                  Recorded rule expression and gaps
                </summary>
                <div className="mt-2 space-y-2">
                  <div className="flex justify-end">
                    <Button
                      variant="secondary"
                      onClick={() => onCopyRule('recorded rule', item.rule_expression.text)}
                    >
                      <Copy size={14} aria-hidden="true" />
                      Copy rule
                    </Button>
                  </div>
                  <pre tabIndex={0} className="parity-pre ph-no-capture">
                    <Text value={item.rule_expression} />
                  </pre>
                  {item.coverage_gaps.length > 0 ? (
                    <div className="space-y-1">
                      <p className="font-medium text-muted">Coverage gaps</p>
                      <ul className="list-disc space-y-0.5 pl-4 text-ink">
                        {item.coverage_gaps.map((gap, idx) => (
                          <li key={idx} className="[overflow-wrap:anywhere]">
                            <Text value={gap} />
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                  {item.rollout_notes ? (
                    <div className="space-y-0.5">
                      <p className="font-medium text-muted">Rollout notes</p>
                      <p className="whitespace-pre-wrap text-ink [overflow-wrap:anywhere]">
                        <Text value={item.rollout_notes} />
                      </p>
                    </div>
                  ) : null}
                </div>
              </details>

              <div className={bar + ' border-t border-line pt-2'}>
                {onHost ? null : (
                  <Button
                    variant="secondary"
                    busy={telemetryLoading}
                    busyLabel="Checking telemetry..."
                    disabled={modeActionBusy}
                    onClick={() => onCheckTelemetry(item.id)}
                  >
                    <ChartBar size={15} aria-hidden="true" />
                    WAF telemetry
                  </Button>
                )}
                {canWrite && active && !item.expired ? (
                  <Button
                    variant="secondary"
                    disabled={modeActionBusy}
                    onClick={() => onRequestCheck(item)}
                  >
                    <ClipboardText size={15} aria-hidden="true" />
                    Record a check
                  </Button>
                ) : null}

                {canWrite && item.rule_mode === 'suggested' ? (
                  <>
                    <Button
                      variant="secondary"
                      disabled={modeActionBusy}
                      busy={busyThis}
                      busyLabel="Updating..."
                      onClick={() => onUpdateMode(item.id, 'audit_only')}
                    >
                      Start audit mode
                    </Button>
                    <Button
                      variant="quiet"
                      disabled={modeActionBusy}
                      onClick={() => onUpdateMode(item.id, 'rejected')}
                    >
                      Reject
                    </Button>
                  </>
                ) : null}

                {canWrite && item.rule_mode === 'audit_only' ? (
                  <>
                    <Button
                      variant="secondary"
                      disabled={modeActionBusy}
                      busy={busyThis}
                      busyLabel="Updating..."
                      onClick={() => onUpdateMode(item.id, 'enforcing')}
                    >
                      Move to enforcing
                    </Button>
                    <Button
                      variant="danger"
                      disabled={modeActionBusy}
                      onClick={() => onRequestRetire(item)}
                    >
                      <Prohibit size={15} aria-hidden="true" />
                      {onHost ? 'Retire control' : 'Retire rule'}
                    </Button>
                  </>
                ) : null}

                {canWrite && item.rule_mode === 'enforcing' ? (
                  <>
                    <Button
                      variant="secondary"
                      disabled={modeActionBusy}
                      busy={busyThis}
                      busyLabel="Updating..."
                      onClick={() => onUpdateMode(item.id, 'audit_only')}
                    >
                      Return to audit
                    </Button>
                    <Button
                      variant="danger"
                      disabled={modeActionBusy}
                      onClick={() => onRequestRetire(item)}
                    >
                      <Prohibit size={15} aria-hidden="true" />
                      {onHost ? 'Retire control' : 'Retire rule'}
                    </Button>
                  </>
                ) : null}
              </div>

              {telemetryError ? (
                <ErrorLine error={telemetryError} retry={() => onCheckTelemetry(item.id)} />
              ) : null}

              {telemetry ? (
                <WafMitigationTelemetryPanel
                  telemetry={telemetry}
                  loadingWindow={telemetryLoading}
                  onSelectWindow={(hours) => onCheckTelemetry(item.id, hours)}
                />
              ) : null}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

interface RetireMitigationDialogProps {
  readonly target: MitigationViewClient | null;
  readonly busy: boolean;
  readonly errorNode: ReactNode;
  readonly onClose: () => void;
  readonly onConfirm: (
    target: MitigationViewClient,
    retirementReason: string,
    deployedReference: string | undefined
  ) => void;
}

function RetireMitigationDialog({
  target,
  busy,
  errorNode,
  onClose,
  onConfirm,
}: RetireMitigationDialogProps): ReactNode {
  const reasonId = useId();
  const reasonErrId = useId();
  const refId = useId();
  const cancelRef = useRef<HTMLButtonElement>(null);
  const reasonRef = useRef<HTMLTextAreaElement>(null);

  const [reason, setReason] = useState('');
  const [deployedRef, setDeployedRef] = useState('');
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => {
    if (target !== null) {
      setReason('');
      setDeployedRef(target.deployed_reference?.text ?? '');
      setProblem(null);
      cancelRef.current?.focus();
    }
  }, [target]);

  const onHost = target !== null && isHostMitigationKind(target.mitigation_kind);

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (!target || busy) return;
    const validationError = validateRetireReason(reason);
    if (validationError) {
      setProblem(validationError);
      reasonRef.current?.focus();
      return;
    }
    setProblem(null);
    const trimmedRef = deployedRef.trim();
    onConfirm(target, reason.trim(), trimmedRef ? trimmedRef : undefined);
  }

  return (
    <Dialog
      open={target !== null}
      title={onHost ? 'Retire temporary control' : 'Retire temporary WAF mitigation'}
      onClose={() => {
        if (!busy) onClose();
      }}
    >
      {target ? (
        <form className={column + ' ph-no-capture text-sm'} onSubmit={handleSubmit}>
          <p className="font-medium text-ink [overflow-wrap:anywhere]">
            <Text value={target.rule_name} /> (
            {controlLabel(target.provider, target.mitigation_kind)})
          </p>
          <p className={hint}>
            {onHost
              ? 'Confirm that this temporary control has been removed from the host or cluster. '
              : 'Confirm that this temporary edge rule has been removed from your WAF provider. '}
            Retiring marks this mitigation permanently inactive and clears pending cleanup alerts
            when no other active mitigations remain. You cannot undo this action.
          </p>
          <fieldset className={column} disabled={busy}>
            <Field
              label="Retirement reason"
              htmlFor={reasonId}
              hint="Required (1 to 2,000 characters). Recorded in the finding audit history."
            >
              <textarea
                ref={reasonRef}
                id={reasonId}
                name="retirement_reason"
                rows={3}
                maxLength={2000}
                required
                className={INPUT + ' ph-no-capture py-2'}
                value={reason}
                onChange={(e) => {
                  setReason(e.target.value);
                  setProblem(null);
                }}
                aria-invalid={problem ? 'true' : undefined}
                aria-describedby={problem ? reasonErrId : undefined}
                placeholder={
                  onHost
                    ? 'Root-cause fix deployed and verified; temporary control removed.'
                    : 'Root-cause fix deployed and verified; temporary edge rule removed from WAF ruleset.'
                }
              />
            </Field>
            {problem ? (
              <p id={reasonErrId} role="alert" className="text-sm text-danger">
                {problem}
              </p>
            ) : null}
            <Field
              label="Updated deployment reference (optional)"
              htmlFor={refId}
              hint="Optional change ticket or ruleset revision confirming removal."
            >
              <input
                id={refId}
                className={INPUT + ' ph-no-capture'}
                maxLength={300}
                value={deployedRef}
                onChange={(e) => setDeployedRef(e.target.value)}
                placeholder="CHG-1094 / ruleset rev 14"
              />
            </Field>
          </fieldset>
          {errorNode}
          <div className={bar + ' justify-end'}>
            <Button ref={cancelRef} variant="secondary" autoFocus disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="danger" busy={busy} busyLabel="Retiring...">
              {onHost ? 'Retire control' : 'Retire rule'}
            </Button>
          </div>
        </form>
      ) : null}
    </Dialog>
  );
}

interface CheckMitigationDialogProps {
  readonly target: MitigationViewClient | null;
  readonly busy: boolean;
  readonly errorNode: ReactNode;
  readonly onClose: () => void;
  readonly onConfirm: (target: MitigationViewClient, evidence: string) => void;
}

function CheckMitigationDialog({
  target,
  busy,
  errorNode,
  onClose,
  onConfirm,
}: CheckMitigationDialogProps): ReactNode {
  const evidenceId = useId();
  const [evidence, setEvidence] = useState('');
  useEffect(() => {
    if (target !== null) setEvidence('');
  }, [target]);

  return (
    <Dialog
      open={target !== null}
      title="Record a check"
      onClose={() => {
        if (!busy) onClose();
      }}
    >
      {target ? (
        <form
          className={column + ' ph-no-capture text-sm'}
          onSubmit={(event) => {
            event.preventDefault();
            if (!busy && evidence.trim()) onConfirm(target, evidence.trim());
          }}
        >
          <p className="font-medium text-ink [overflow-wrap:anywhere]">
            <Text value={target.rule_name} /> (
            {controlLabel(target.provider, target.mitigation_kind)})
          </p>
          <p className={hint}>
            Test the control first. A check shows that it worked at this time. It does not close the
            finding, and a mode change removes it.
          </p>
          <fieldset className={column} disabled={busy}>
            <Field
              label="What the test showed"
              htmlFor={evidenceId}
              hint="Required (1 to 2,000 characters). Do not paste passwords or keys."
            >
              <textarea
                id={evidenceId}
                name="evidence"
                rows={3}
                maxLength={2000}
                required
                autoFocus
                className={INPUT + ' ph-no-capture py-2'}
                value={evidence}
                onChange={(e) => setEvidence(e.target.value)}
                placeholder="A request from build-01 was refused at 14:05 UTC."
              />
            </Field>
          </fieldset>
          {errorNode}
          <div className={bar + ' justify-end'}>
            <Button variant="secondary" disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={busy} busyLabel="Recording...">
              Record check
            </Button>
          </div>
        </form>
      ) : null}
    </Dialog>
  );
}

export interface FindingWafMitigationCardProps {
  readonly findingId: string;
  readonly findingStatus?: FindingStatus | undefined;
  readonly findingSeverity?: Severity | undefined;
  readonly refreshKey?: number | undefined;
  readonly existingOpenFollowups?: readonly FollowupViewClient[] | undefined;
  readonly onBlueprintLoaded?: ((blueprint: RecommendedFollowupClient) => void) | undefined;
  readonly onJumpToFollowup?: (() => void) | undefined;
  readonly onMutated?: (() => void) | undefined;
}

/** Smart WAF Mitigation Card mounted on /findings/:id right after RemediationBriefCard. */
export function FindingWafMitigationCard({
  findingId,
  findingStatus,
  refreshKey = 0,
  existingOpenFollowups = [],
  onBlueprintLoaded,
  onJumpToFollowup,
  onMutated,
}: FindingWafMitigationCardProps): ReactNode {
  const { api, account } = useApp();
  const headingId = useId();
  const formProviderId = useId();
  const formKindId = useId();
  const formModeId = useId();
  const formTtlId = useId();
  const formNameId = useId();
  const formScopeId = useId();
  const formExprId = useId();
  const formRiskId = useId();
  const formRefId = useId();
  const formNotesId = useId();
  const formExistingFollowupId = useId();
  const formFollowupTitleId = useId();
  const formFollowupKindId = useId();
  const formFollowupPriorityId = useId();
  const formFollowupDueId = useId();
  const formFollowupRefId = useId();
  const formErrId = useId();

  const canWrite = canManageMitigations(account.role);

  const suggestLoad = useLoad(
    () => api.call('findings.waf_suggest', { finding_id: findingId }, wafSuggestClientSchema),
    `waf-suggest-${findingId}`
  );
  const listLoad = useLoad(
    () =>
      api.call(
        'mitigations.list',
        { finding_id: findingId, limit: 50 },
        mitigationsListClientSchema
      ),
    `mitigations-list-${findingId}-${String(refreshKey)}`
  );

  const [selectedProvider, setSelectedProvider] = useState<NativeWafProvider>('cloudflare');
  const [previewMode, setPreviewMode] = useState<PreviewRuleMode>('audit');
  const [copyNotice, setCopyNotice] = useState<{
    readonly text: string;
    readonly failed: boolean;
  } | null>(null);

  const [showRecordForm, setShowRecordForm] = useState(false);
  const [recordDraft, setRecordDraft] = useState<MitigationCreateDraft | null>(null);
  const [recordFieldError, setRecordFieldError] = useState<{
    readonly field: string;
    readonly message: string;
  } | null>(null);

  const [activeMitigationId, setActiveMitigationId] = useState<string | null>(null);
  const [retireTarget, setRetireTarget] = useState<MitigationViewClient | null>(null);
  const [checkTarget, setCheckTarget] = useState<MitigationViewClient | null>(null);
  const [modeWarning, setModeWarning] = useState<string | null>(null);

  const [telemetryById, setTelemetryById] = useState<Record<string, MitigationTelemetryClient>>({});
  const [telemetryLoadingId, setTelemetryLoadingId] = useState<string | null>(null);
  const [telemetryErrorById, setTelemetryErrorById] = useState<Record<string, string>>({});
  const telemetryGenRef = useRef<Record<string, number>>({});

  const [simulationByProvider, setSimulationByProvider] = useState<
    Partial<Record<NativeWafProvider, { result: WafSimulateClient; clientFallback: boolean }>>
  >({});
  const [simulationLoading, setSimulationLoading] = useState(false);
  const [simulationError, setSimulationError] = useState<string | null>(null);

  const createAction = useAction();
  const modeAction = useAction();

  async function handleRunSimulation(): Promise<void> {
    const suggestion = suggestLoad.data;
    if (!suggestion || simulationLoading) return;
    const provider = selectedProvider;
    setSimulationLoading(true);
    setSimulationError(null);
    try {
      const result = await api.call(
        'findings.waf_simulate',
        { finding_id: findingId, provider },
        wafSimulateClientSchema
      );
      setSimulationByProvider((prev) => ({
        ...prev,
        [provider]: { result, clientFallback: false },
      }));
    } catch (error) {
      const code =
        error && typeof error === 'object' && 'code' in error && typeof error.code === 'string'
          ? error.code
          : 'internal';
      if (isCapabilityNotWired(code)) {
        const preview = buildClientSideWafSimulation(suggestion, provider);
        setSimulationByProvider((prev) => ({
          ...prev,
          [provider]: { result: preview, clientFallback: true },
        }));
      } else {
        setSimulationError(code);
      }
    } finally {
      setSimulationLoading(false);
    }
  }

  useEffect(() => {
    if (suggestLoad.data?.recommended_followup) {
      onBlueprintLoaded?.(suggestLoad.data.recommended_followup);
    }
  }, [suggestLoad.data, onBlueprintLoaded]);

  async function handleCopyText(labelText: string, value: string): Promise<void> {
    const outcome = await copyTextSafely(value);
    if (outcome === 'unavailable') {
      setCopyNotice({
        text: `Could not copy ${labelText}. Select the text and copy manually.`,
        failed: true,
      });
    } else {
      setCopyNotice({
        text: `Copied ${labelText} to clipboard.`,
        failed: false,
      });
    }
  }

  function invalidateMitigationTelemetry(mitigationId: string): void {
    telemetryGenRef.current[mitigationId] = (telemetryGenRef.current[mitigationId] ?? 0) + 1;
    setTelemetryById((prev) => omitRecordKey(prev, mitigationId));
    setTelemetryErrorById((prev) => omitRecordKey(prev, mitigationId));
  }

  function handleOpenRecordForm(): void {
    if (createAction.busy || showRecordForm) return;
    const suggestion = suggestLoad.data;
    if (!suggestion) return;
    const rule =
      suggestion.rules.find((entry) => entry.provider === selectedProvider) ??
      suggestion.rules[0] ??
      null;
    setRecordDraft(buildMitigationCreateDraft(suggestion, rule, 'audit'));
    setRecordFieldError(null);
    createAction.reset();
    setShowRecordForm(true);
  }

  function handleRecordDraftChange(patch: Partial<MitigationCreateDraft>): void {
    const suggestion = suggestLoad.data;
    setRecordDraft((prev) => {
      if (!prev) return prev;
      if (suggestion && patch.mitigation_kind !== undefined)
        return withMitigationKind(prev, patch.mitigation_kind, suggestion);
      const next: MitigationCreateDraft = { ...prev, ...patch };
      if (suggestion && (patch.provider !== undefined || patch.rule_mode !== undefined)) {
        const prevRule = suggestion.rules.find((r) => r.provider === prev.provider);
        const matchesPrevTemplate =
          prevRule !== undefined &&
          (prev.rule_expression === prevRule.audit_expression.text ||
            prev.rule_expression === prevRule.enforce_expression.text);
        const nextRule = suggestion.rules.find((r) => r.provider === next.provider);
        if (matchesPrevTemplate && nextRule) {
          const expr =
            next.rule_mode === 'enforcing'
              ? nextRule.enforce_expression.text
              : nextRule.audit_expression.text;
          return {
            ...next,
            rule_name:
              prev.rule_name === prevRule.rule_name.text ? nextRule.rule_name.text : next.rule_name,
            target_scope:
              prev.target_scope === prevRule.target_scope.text
                ? nextRule.target_scope.text
                : next.target_scope,
            rule_expression: expr,
            false_positive_risk:
              patch.provider !== undefined
                ? nextRule.false_positive_risk
                : next.false_positive_risk,
            coverage_gaps:
              patch.provider !== undefined ? nextRule.coverage_gaps : next.coverage_gaps,
          };
        }
      }
      return next;
    });
    setRecordFieldError(null);
    createAction.reset();
  }

  function handleSubmitRecord(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    const suggestion = suggestLoad.data;
    if (!canWrite || !suggestion || !recordDraft || createAction.busy) return;
    const checked = validateMitigationCreateInput(recordDraft, suggestion.max_ttl_days);
    if (!checked.ok) {
      setRecordFieldError({ field: checked.field, message: checked.message });
      event.currentTarget.querySelector<HTMLElement>(`[name="${checked.field}"]`)?.focus();
      return;
    }
    setRecordFieldError(null);
    createAction.run(async () => {
      const result = await api.call(
        'mitigations.create',
        {
          finding_id: findingId,
          ...checked.payload,
        },
        mitigationCreateResponseSchema
      );
      setShowRecordForm(false);
      setRecordDraft(null);
      listLoad.reload();
      onMutated?.();
      return result.followup_created
        ? `Temporary mitigation recorded and paired with new remediation follow-up ${shortId(result.followup_id)}.`
        : `Temporary mitigation recorded and linked to remediation follow-up ${shortId(result.followup_id)}.`;
    });
  }

  function handleUpdateMode(mitigationId: string, nextMode: MitigationRuleMode): void {
    if (!canWrite || modeAction.busy) return;
    setActiveMitigationId(mitigationId);
    setModeWarning(null);
    modeAction.run(async () => {
      const result = await api.call(
        'mitigations.update_mode',
        { id: mitigationId, rule_mode: nextMode },
        mitigationUpdateModeResponseSchema
      );
      setActiveMitigationId(null);
      if (result.warning) setModeWarning(result.warning);
      invalidateMitigationTelemetry(mitigationId);
      listLoad.reload();
      onMutated?.();
      return `Mitigation mode updated to ${mitigationModeLabel(nextMode)}.`;
    });
  }

  function handleConfirmRetire(
    target: MitigationViewClient,
    retirementReason: string,
    deployedReference: string | undefined
  ): void {
    if (!canWrite || modeAction.busy) return;
    setActiveMitigationId(target.id);
    setModeWarning(null);
    modeAction.run(async () => {
      const result = await api.call(
        'mitigations.update_mode',
        {
          id: target.id,
          rule_mode: 'retired',
          retirement_reason: retirementReason,
          ...(deployedReference ? { deployed_reference: deployedReference } : {}),
        },
        mitigationUpdateModeResponseSchema
      );
      setRetireTarget(null);
      setActiveMitigationId(null);
      if (result.warning) setModeWarning(result.warning);
      invalidateMitigationTelemetry(target.id);
      listLoad.reload();
      onMutated?.();
      return 'Temporary mitigation retired.';
    });
  }

  function handleConfirmCheck(target: MitigationViewClient, evidence: string): void {
    if (!canWrite || modeAction.busy) return;
    setModeWarning(null);
    modeAction.run(async () => {
      await api.call(
        'mitigations.record_check',
        { id: target.id, evidence },
        mitigationRecordCheckResponseSchema
      );
      setCheckTarget(null);
      listLoad.reload();
      onMutated?.();
      return 'Check recorded.';
    });
  }

  async function handleCheckTelemetry(mitigationId: string, windowHours = 24): Promise<void> {
    if (telemetryLoadingId === mitigationId) return;
    const reqGen = (telemetryGenRef.current[mitigationId] ?? 0) + 1;
    telemetryGenRef.current[mitigationId] = reqGen;
    setTelemetryLoadingId(mitigationId);
    setTelemetryErrorById((prev) => omitRecordKey(prev, mitigationId));
    try {
      const report = await api.call(
        'mitigations.telemetry',
        { id: mitigationId, window_hours: windowHours },
        mitigationTelemetryClientSchema
      );
      if (telemetryGenRef.current[mitigationId] !== reqGen) return;
      setTelemetryById((prev) => ({ ...prev, [mitigationId]: report }));
    } catch (error) {
      if (telemetryGenRef.current[mitigationId] !== reqGen) return;
      const code =
        error && typeof error === 'object' && 'code' in error && typeof error.code === 'string'
          ? error.code
          : 'internal';
      setTelemetryErrorById((prev) => ({ ...prev, [mitigationId]: code }));
    } finally {
      setTelemetryLoadingId((prev) => (prev === mitigationId ? null : prev));
    }
  }

  const listData = listLoad.data;
  const recordedItems = listData?.items ?? [];
  const anyCleanupNeeded = recordedItems.some((item) =>
    isMitigationCleanupRequired(item, findingStatus)
  );

  return (
    <section
      aria-labelledby={headingId}
      className={card + ' finding-waf-mitigation ph-no-capture col-start-1 text-sm'}
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <ShieldWarning size={18} aria-hidden="true" />
          <h2 id={headingId} className="font-semibold">
            Temporary WAF mitigation
          </h2>
          <StatusPill tone="warn">Temporary control</StatusPill>
          {listData && listData.active_count > 0 ? (
            <StatusPill tone="signal">{listData.active_count} active</StatusPill>
          ) : null}
          {anyCleanupNeeded ? (
            <StatusPill tone="stop" dot>
              WAF cleanup required
            </StatusPill>
          ) : null}
        </div>
      </div>

      <div
        role="note"
        aria-label="Temporary mitigation disclaimer"
        className="flex flex-wrap items-start gap-2 rounded-[var(--radius-control)] border border-warn/50 bg-page px-3 py-2.5 text-xs"
      >
        <StatusPill tone="warn" dot>
          Temporary mitigation
        </StatusPill>
        <p className="min-w-0 flex-1 leading-5 text-ink">{WAF_MITIGATION_BANNER_COPY}</p>
      </div>

      {!canWrite ? (
        <p className="text-xs text-muted">
          Read-only access. Members and administrators can record temporary mitigations and update
          WAF rule modes.
        </p>
      ) : null}

      {suggestLoad.loading && !suggestLoad.data ? (
        <p role="status" className={hint}>
          Evaluating WAF mitigation applicability and generating provider templates...
        </p>
      ) : null}

      <ErrorLine error={suggestLoad.error} retry={suggestLoad.reload} />

      {suggestLoad.data ? (
        <WafMitigationSuggestionPanel
          suggestion={suggestLoad.data}
          selectedProvider={selectedProvider}
          previewMode={previewMode}
          canWrite={canWrite}
          recordBusy={createAction.busy}
          copyNotice={copyNotice}
          simulation={simulationByProvider[selectedProvider]?.result ?? null}
          simulationClientFallback={simulationByProvider[selectedProvider]?.clientFallback ?? false}
          simulationLoading={simulationLoading}
          simulationError={simulationError}
          onSelectProvider={(provider) => {
            setSelectedProvider(provider);
            setCopyNotice(null);
            setSimulationError(null);
          }}
          onSelectPreviewMode={(mode) => {
            setPreviewMode(mode);
            setCopyNotice(null);
          }}
          onCopyText={(labelText, value) => void handleCopyText(labelText, value)}
          onRunSimulation={() => void handleRunSimulation()}
          onOpenRecordForm={handleOpenRecordForm}
          onJumpToFollowup={onJumpToFollowup}
        />
      ) : null}

      {canWrite && showRecordForm && recordDraft && suggestLoad.data ? (
        <form
          aria-label="Record temporary mitigation and paired remediation follow-up"
          className={
            column +
            ' ph-no-capture rounded-[var(--radius-control)] border border-line bg-page p-3.5'
          }
          onSubmit={handleSubmitRecord}
        >
          <div className={bar + ' justify-between'}>
            <h3 className="font-semibold text-ink">
              Record temporary mitigation and paired follow-up
            </h3>
            <StatusPill tone="warn">Audit only default</StatusPill>
          </div>

          <p className="rounded-[var(--radius-control)] border border-line bg-sunken px-3 py-2 text-xs text-ink">
            Saving this temporary mitigation atomically creates or links a tracked Root-Cause
            Remediation Follow-Up on this finding. It never closes this finding or pauses SLA
            clocks.
          </p>

          <fieldset className={column} disabled={createAction.busy}>
            <div className="grid gap-3 sm:grid-cols-2 md:grid-cols-4">
              {isHostMitigationKind(recordDraft.mitigation_kind) ? null : (
                <Field label="WAF provider" htmlFor={formProviderId}>
                  <select
                    id={formProviderId}
                    name="provider"
                    className={INPUT}
                    value={recordDraft.provider}
                    onChange={(e) =>
                      handleRecordDraftChange({ provider: e.target.value as WafProvider })
                    }
                  >
                    {WAF_PROVIDERS.map((provider) => (
                      <option key={provider} value={provider}>
                        {providerDisplayLabel(provider)}
                      </option>
                    ))}
                  </select>
                </Field>
              )}
              <Field label="Mitigation kind" htmlFor={formKindId}>
                <select
                  id={formKindId}
                  name="mitigation_kind"
                  className={INPUT}
                  value={recordDraft.mitigation_kind}
                  onChange={(e) =>
                    handleRecordDraftChange({
                      mitigation_kind: e.target.value as MitigationKind,
                    })
                  }
                >
                  {MITIGATION_KINDS.map((kind) => (
                    <option key={kind} value={kind}>
                      {mitigationKindLabel(kind)}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Initial mode" htmlFor={formModeId}>
                <select
                  id={formModeId}
                  name="rule_mode"
                  className={INPUT}
                  value={recordDraft.rule_mode}
                  onChange={(e) =>
                    handleRecordDraftChange({
                      rule_mode: e.target.value as 'suggested' | 'audit_only' | 'enforcing',
                    })
                  }
                >
                  <option value="audit_only">Audit only (recommended)</option>
                  <option value="suggested">Suggested (not deployed)</option>
                  <option value="enforcing">Enforcing (blocking)</option>
                </select>
              </Field>
              <Field
                label="TTL (days)"
                htmlFor={formTtlId}
                hint={`1 to ${String(suggestLoad.data.max_ttl_days)} days for ${suggestLoad.data.severity}.`}
              >
                <input
                  id={formTtlId}
                  name="ttl_days"
                  type="number"
                  min={1}
                  max={suggestLoad.data.max_ttl_days}
                  required
                  className={INPUT}
                  value={recordDraft.ttl_days}
                  onChange={(e) => handleRecordDraftChange({ ttl_days: e.target.value })}
                  aria-invalid={recordFieldError?.field === 'ttl_days' ? 'true' : undefined}
                  aria-describedby={recordFieldError?.field === 'ttl_days' ? formErrId : undefined}
                />
              </Field>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Rule name" htmlFor={formNameId}>
                <input
                  id={formNameId}
                  name="rule_name"
                  required
                  maxLength={200}
                  className={INPUT}
                  value={recordDraft.rule_name}
                  onChange={(e) => handleRecordDraftChange({ rule_name: e.target.value })}
                  aria-invalid={recordFieldError?.field === 'rule_name' ? 'true' : undefined}
                  aria-describedby={recordFieldError?.field === 'rule_name' ? formErrId : undefined}
                />
              </Field>
              <Field label="Target scope" htmlFor={formScopeId}>
                <input
                  id={formScopeId}
                  name="target_scope"
                  required
                  maxLength={500}
                  className={INPUT}
                  value={recordDraft.target_scope}
                  onChange={(e) => handleRecordDraftChange({ target_scope: e.target.value })}
                  aria-invalid={recordFieldError?.field === 'target_scope' ? 'true' : undefined}
                  aria-describedby={
                    recordFieldError?.field === 'target_scope' ? formErrId : undefined
                  }
                />
              </Field>
            </div>

            <Field label="Rule expression" htmlFor={formExprId}>
              <textarea
                id={formExprId}
                name="rule_expression"
                rows={4}
                required
                maxLength={8000}
                spellCheck={false}
                className={INPUT + ' py-2 font-mono text-xs'}
                value={recordDraft.rule_expression}
                onChange={(e) => handleRecordDraftChange({ rule_expression: e.target.value })}
                aria-invalid={recordFieldError?.field === 'rule_expression' ? 'true' : undefined}
                aria-describedby={
                  recordFieldError?.field === 'rule_expression' ? formErrId : undefined
                }
              />
            </Field>

            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="False positive risk" htmlFor={formRiskId}>
                <select
                  id={formRiskId}
                  name="false_positive_risk"
                  className={INPUT}
                  value={recordDraft.false_positive_risk}
                  onChange={(e) =>
                    handleRecordDraftChange({
                      false_positive_risk: e.target.value as FalsePositiveRisk,
                    })
                  }
                >
                  {FALSE_POSITIVE_RISKS.map((risk) => (
                    <option key={risk} value={risk}>
                      {label(risk)}
                    </option>
                  ))}
                </select>
              </Field>
              <Field
                label="Deployed reference (optional)"
                htmlFor={formRefId}
                hint="Ruleset ID, WebACL ARN, manifest path or change ticket."
              >
                <input
                  id={formRefId}
                  name="deployed_reference"
                  maxLength={300}
                  className={INPUT}
                  value={recordDraft.deployed_reference}
                  onChange={(e) => handleRecordDraftChange({ deployed_reference: e.target.value })}
                  placeholder="cf-ruleset-01 / CHG-402"
                />
              </Field>
            </div>

            <Field label="Rollout notes (optional)" htmlFor={formNotesId}>
              <textarea
                id={formNotesId}
                name="rollout_notes"
                rows={2}
                maxLength={4000}
                className={INPUT + ' py-2'}
                value={recordDraft.rollout_notes}
                onChange={(e) => handleRecordDraftChange({ rollout_notes: e.target.value })}
              />
            </Field>

            <div className="space-y-3 border-t border-line pt-3">
              <h4 className="font-semibold text-ink">
                Paired root-cause remediation follow-up (required)
              </h4>
              {existingOpenFollowups.length > 0 ? (
                <Field
                  label="Follow-up pairing"
                  htmlFor={formExistingFollowupId}
                  hint="Link an existing open follow-up on this finding or create a new one atomically."
                >
                  <select
                    id={formExistingFollowupId}
                    name="existing_followup_id"
                    className={INPUT}
                    value={recordDraft.existing_followup_id}
                    onChange={(e) =>
                      handleRecordDraftChange({ existing_followup_id: e.target.value })
                    }
                  >
                    <option value="">Create new paired follow-up (pre-filled)</option>
                    {existingOpenFollowups.map((followup) => (
                      <option key={followup.id} value={followup.id}>
                        Link existing: {followup.title.text} ({shortId(followup.id)})
                      </option>
                    ))}
                  </select>
                </Field>
              ) : null}
              {!recordDraft.existing_followup_id ? (
                <>
                  <Field label="Follow-up title" htmlFor={formFollowupTitleId}>
                    <input
                      id={formFollowupTitleId}
                      name="followup_title"
                      maxLength={300}
                      className={INPUT}
                      value={recordDraft.followup_title}
                      onChange={(e) => handleRecordDraftChange({ followup_title: e.target.value })}
                    />
                  </Field>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <Field label="Remediation kind" htmlFor={formFollowupKindId}>
                      <select
                        id={formFollowupKindId}
                        name="followup_remediation_kind"
                        className={INPUT}
                        value={recordDraft.followup_remediation_kind}
                        onChange={(e) =>
                          handleRecordDraftChange({
                            followup_remediation_kind: e.target.value as RemediationKind,
                          })
                        }
                      >
                        {REMEDIATION_KINDS.map((kind) => (
                          <option key={kind} value={kind}>
                            {remediationKindLabel(kind)}
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field label="Priority" htmlFor={formFollowupPriorityId}>
                      <select
                        id={formFollowupPriorityId}
                        name="followup_priority"
                        className={INPUT}
                        value={recordDraft.followup_priority}
                        onChange={(e) =>
                          handleRecordDraftChange({
                            followup_priority: e.target.value as RemediationFollowupPriority,
                          })
                        }
                      >
                        {REMEDIATION_FOLLOWUP_PRIORITIES.map((priority) => (
                          <option key={priority} value={priority}>
                            {followupPriorityLabel(priority)}
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field
                      label="Follow-up due (days)"
                      htmlFor={formFollowupDueId}
                      hint="1 to 90 days."
                    >
                      <input
                        id={formFollowupDueId}
                        name="followup_due_days"
                        type="number"
                        min={1}
                        max={90}
                        required
                        className={INPUT}
                        value={recordDraft.followup_due_days}
                        onChange={(e) =>
                          handleRecordDraftChange({ followup_due_days: e.target.value })
                        }
                        aria-invalid={
                          recordFieldError?.field === 'followup_due_days' ? 'true' : undefined
                        }
                        aria-describedby={
                          recordFieldError?.field === 'followup_due_days' ? formErrId : undefined
                        }
                      />
                    </Field>
                  </div>
                  <Field
                    label="Tracking reference (optional)"
                    htmlFor={formFollowupRefId}
                    hint="Optional issue tracker ID or pull request link."
                  >
                    <input
                      id={formFollowupRefId}
                      name="followup_tracking_ref"
                      maxLength={500}
                      className={INPUT}
                      value={recordDraft.followup_tracking_ref}
                      onChange={(e) =>
                        handleRecordDraftChange({ followup_tracking_ref: e.target.value })
                      }
                      placeholder="ENG-412"
                    />
                  </Field>
                </>
              ) : null}
            </div>
          </fieldset>

          {recordFieldError ? (
            <p id={formErrId} role="alert" className="text-sm text-danger">
              {recordFieldError.message}
            </p>
          ) : null}

          {createAction.feedback}

          <div className={bar}>
            <Button
              type="submit"
              variant="primary"
              busy={createAction.busy}
              busyLabel="Recording..."
            >
              Record mitigation and pair follow-up
            </Button>
            <Button
              variant="secondary"
              disabled={createAction.busy}
              onClick={() => {
                setShowRecordForm(false);
                setRecordFieldError(null);
              }}
            >
              Cancel
            </Button>
          </div>
        </form>
      ) : null}

      {!showRecordForm ? createAction.feedback : null}
      {!retireTarget && !checkTarget ? modeAction.feedback : null}

      {modeWarning ? (
        <div
          role="status"
          className="rounded-[var(--radius-control)] border border-warn/50 bg-page px-3 py-2 text-xs text-ink"
        >
          {modeWarning}
        </div>
      ) : null}

      {listLoad.loading && !listLoad.data ? (
        <p role="status" className={hint}>
          Loading recorded mitigations...
        </p>
      ) : null}

      <ErrorLine error={listLoad.error} retry={listLoad.reload} />

      {listLoad.data ? (
        <RecordedMitigationsList
          items={recordedItems}
          findingStatus={findingStatus}
          canWrite={canWrite}
          modeActionBusy={modeAction.busy}
          activeMitigationId={activeMitigationId}
          telemetryById={telemetryById}
          telemetryLoadingId={telemetryLoadingId}
          telemetryErrorById={telemetryErrorById}
          onCopyRule={(labelText, value) => void handleCopyText(labelText, value)}
          onCheckTelemetry={(id, hours) => void handleCheckTelemetry(id, hours)}
          onUpdateMode={handleUpdateMode}
          onRequestCheck={(mitigation) => {
            modeAction.reset();
            setCheckTarget(mitigation);
          }}
          onRequestRetire={(mitigation) => {
            modeAction.reset();
            setRetireTarget(mitigation);
          }}
        />
      ) : null}

      <CheckMitigationDialog
        target={checkTarget}
        busy={modeAction.busy}
        errorNode={checkTarget ? modeAction.feedback : null}
        onClose={() => setCheckTarget(null)}
        onConfirm={handleConfirmCheck}
      />

      <RetireMitigationDialog
        target={retireTarget}
        busy={modeAction.busy}
        errorNode={retireTarget ? modeAction.feedback : null}
        onClose={() => setRetireTarget(null)}
        onConfirm={handleConfirmRetire}
      />
    </section>
  );
}
