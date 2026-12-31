// Root-cause remediation follow-up tracker for Finding Detail (/findings/:id) and
// My Work (/work?view=followups). Tracks the permanent fix separately from temporary
// WAF mitigations and surfaces WAF cleanup reminders once root-cause fixes are verified.

import {
  ArrowClockwise,
  CheckCircle,
  ClipboardText,
  Copy,
  ListChecks,
  Plus,
  ShieldWarning,
  Stack,
  UserCircle,
} from '@phosphor-icons/react';
import {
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
  isHostMitigationKind,
  isOpenFollowupStatus,
  type MitigationKind,
  type MitigationRuleMode,
  type NativeWafProvider,
  type RemediationFollowupPriority,
  type RemediationFollowupStatus,
  type RemediationKind,
  type WafProvider,
} from '@panoptes/core/remediation-followups';
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from 'react';
import { z } from 'zod';
import { FINDING_STATUSES, SEVERITIES, type Severity, label } from '../enums.js';
import { prettyJson, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, Field, INPUT, Link, Mark, Text, useApp } from '../ui.js';
import { FindingStatusBadge } from './finding-status.js';
import { KpiStrip, StatusPill, type Tone, copyTextSafely } from './parity-ui.js';
import { isCapabilityNotWired, safeOutside } from './parity-v2-api.js';
import {
  ErrorLine,
  actionLink,
  bar,
  card,
  check,
  column,
  hint,
  outside,
  useAction,
} from './workflow-ui.js';

export const recommendedFollowupClientSchema = z.object({
  title: outside,
  remediation_kind: z.enum(REMEDIATION_KINDS),
  root_cause_summary: outside,
  fix_plan: outside,
  verification_criteria: outside,
  priority: z.enum(REMEDIATION_FOLLOWUP_PRIORITIES),
  recommended_due_days: z.int(),
  waf_cleanup_required: z.boolean(),
});
export type RecommendedFollowupClient = z.output<typeof recommendedFollowupClientSchema>;

export const followupViewClientSchema = z.object({
  id: z.guid(),
  finding_id: z.guid(),
  finding_title: outside,
  finding_status: z.enum(FINDING_STATUSES),
  finding_severity: z.enum(SEVERITIES),
  mitigation_id: z.guid().nullable(),
  mitigation_provider: z.enum(WAF_PROVIDERS).nullable(),
  mitigation_kind: z.enum(MITIGATION_KINDS).nullable(),
  mitigation_rule_mode: z.enum(MITIGATION_RULE_MODES).nullable(),
  mitigation_expires_at: z.string().nullable(),
  title: outside,
  root_cause_summary: outside,
  fix_plan: outside,
  verification_criteria: outside,
  remediation_kind: z.enum(REMEDIATION_KINDS),
  status: z.enum(REMEDIATION_FOLLOWUP_STATUSES),
  priority: z.enum(REMEDIATION_FOLLOWUP_PRIORITIES),
  owner_account_id: z.guid().nullable(),
  owner_name: outside.nullable(),
  due_at: z.string(),
  overdue: z.boolean(),
  tracking_ref: outside.nullable(),
  verification_evidence: outside.nullable(),
  waf_cleanup_required: z.boolean(),
  waf_cleanup_needed: z.boolean(),
  waf_retired_at: z.string().nullable(),
  completed_at: z.string().nullable(),
  verified_at: z.string().nullable(),
  created_at: z.string(),
  updated_at: z.string(),
});
export type FollowupViewClient = z.output<typeof followupViewClientSchema>;

export const followupsListClientSchema = z.object({
  items: z.array(followupViewClientSchema),
  open_count: z.int(),
  overdue_count: z.int(),
  waf_cleanup_needed_count: z.int(),
});
export type FollowupsListClient = z.output<typeof followupsListClientSchema>;

export const followupCreateResponseSchema = z.object({
  followup: followupViewClientSchema,
});
export type FollowupCreateResponse = z.output<typeof followupCreateResponseSchema>;

export const followupUpdateResponseSchema = z.object({
  followup: followupViewClientSchema,
  waf_cleanup_reminder: z.string().nullable(),
});
export type FollowupUpdateResponse = z.output<typeof followupUpdateResponseSchema>;

export const consolidatedWafGroupClientSchema = z.object({
  group_key: z.string(),
  attack_class: z.string(),
  route_prefix: outside,
  hostname: outside.nullable(),
  finding_count: z.int().min(1),
  finding_ids: z.array(z.string()),
  severity: z.enum(SEVERITIES),
  recommended_ttl_days: z.int().min(1).max(90),
  rule_name: outside,
  target_scope: outside,
  audit_expression: outside,
  enforce_expression: outside,
});
export type ConsolidatedWafGroupClient = z.output<typeof consolidatedWafGroupClientSchema>;

export const consolidatedSprintPlanItemClientSchema = z.object({
  priority: z.enum(REMEDIATION_FOLLOWUP_PRIORITIES),
  finding_count: z.int().min(1),
  attack_class: z.string(),
  route_prefix: safeOutside,
  shared_root_cause_action: safeOutside,
  consolidated_group_key: z.string().min(1).nullable().optional(),
});
export type ConsolidatedSprintPlanItemClient = z.output<
  typeof consolidatedSprintPlanItemClientSchema
>;

export const mitigationsConsolidatePreviewClientSchema = z.object({
  total_findings_analyzed: z.int().min(0),
  waf_applicable_count: z.int().min(0),
  non_applicable_count: z.int().min(0),
  rules_saved_count: z.int().min(0),
  estimated_wcu_saved: z.int().min(0),
  consolidated_groups: z.array(consolidatedWafGroupClientSchema),
  remediation_sprint_plan: z.array(consolidatedSprintPlanItemClientSchema),
  classification: z.literal(MITIGATION_CLASSIFICATION),
  is_remediation: z.literal(false),
  mitigation_disclaimer: z.string(),
});
export type MitigationsConsolidatePreviewClient = z.output<
  typeof mitigationsConsolidatePreviewClientSchema
>;

const UTC_MONTHS = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
] as const;

/** Formats an ISO timestamp deterministically in pure ASCII UTC (`19 Dec 2026, 18:04 UTC`). */
export function formatUtcTimestamp(iso: string | null | undefined): string {
  if (!iso) return 'Not set';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const day = String(date.getUTCDate()).padStart(2, '0');
  const month = UTC_MONTHS[date.getUTCMonth()] ?? 'Jan';
  const year = String(date.getUTCFullYear());
  const hour = String(date.getUTCHours()).padStart(2, '0');
  const minute = String(date.getUTCMinutes()).padStart(2, '0');
  return `${day} ${month} ${year}, ${hour}:${minute} UTC`;
}

/** True when the signed-in role has triage/write access to manage remediation follow-ups. */
export function canManageFollowups(role: string): boolean {
  return role === 'admin' || role === 'member';
}

const PROVIDER_LABELS: Readonly<Record<WafProvider, string>> = {
  cloudflare: 'Cloudflare',
  aws_waf: 'AWS WAFv2',
  modsecurity: 'ModSecurity',
  nginx: 'NGINX',
  cloud_armor: 'Cloud Armor',
  fastly: 'Fastly VCL',
  envoy: 'Envoy / Istio',
  other: 'Other WAF',
};

export function providerDisplayLabel(provider: WafProvider): string {
  return PROVIDER_LABELS[provider];
}

/** A host or cluster control has no provider, so its kind says what it is. */
export function controlLabel(provider: WafProvider, kind: MitigationKind | null): string {
  return kind !== null && isHostMitigationKind(kind)
    ? HOST_MITIGATION_LABELS[kind]
    : providerDisplayLabel(provider);
}

/** Builds secret-scrubbed pure-ASCII Jira / GitHub / Linear Markdown for a recorded follow-up. */
export function formatFollowupTicketMarkdown(item: FollowupViewClient): string {
  return buildRemediationTicketMarkdown({
    finding_id: item.finding_id,
    severity: item.finding_severity,
    title: item.title,
    remediation_kind: item.remediation_kind,
    priority: item.priority,
    due_at: item.due_at,
    tracking_ref: item.tracking_ref,
    root_cause_summary: item.root_cause_summary,
    fix_plan: item.fix_plan,
    verification_criteria: item.verification_criteria,
    mitigation:
      item.mitigation_id && item.mitigation_provider
        ? {
            provider: item.mitigation_provider,
            mitigation_kind: item.mitigation_kind,
            rule_name: `panoptes-mitigation-${shortId(item.mitigation_id)}`,
            rule_mode: item.mitigation_rule_mode,
            expires_at: item.mitigation_expires_at,
          }
        : null,
  });
}

/** Selects the consolidated WAF group backing a sprint workstream, preferring consolidated_group_key. */
export function findConsolidatedGroupForSprintItem(
  item: ConsolidatedSprintPlanItemClient,
  groups: readonly ConsolidatedWafGroupClient[]
): ConsolidatedWafGroupClient | undefined {
  if (item.consolidated_group_key === null) {
    return undefined;
  }
  if (item.consolidated_group_key !== undefined) {
    return groups.find((group) => group.group_key === item.consolidated_group_key);
  }
  return groups.find(
    (group) =>
      group.attack_class === item.attack_class && group.route_prefix.text === item.route_prefix.text
  );
}

/** Builds secret-scrubbed Markdown for a consolidated multi-finding remediation sprint workstream. */
export function formatSprintWorkstreamTicketMarkdown(
  item: ConsolidatedSprintPlanItemClient,
  provider: NativeWafProvider,
  matchingGroup: ConsolidatedWafGroupClient | undefined
): string {
  const severity: Severity =
    matchingGroup?.severity ??
    (item.priority === 'p0_immediate'
      ? 'critical'
      : item.priority === 'p1_urgent'
        ? 'high'
        : item.priority === 'p2_scheduled'
          ? 'medium'
          : 'low');
  return buildRemediationTicketMarkdown({
    severity,
    priority: item.priority,
    title: `Sprint remediation (${String(item.finding_count)} findings): ${label(item.attack_class)} on ${item.route_prefix.text}`,
    remediation_kind: 'code_fix',
    root_cause_summary: `Shared ${label(item.attack_class)} exposure across ${String(item.finding_count)} open findings on ${item.route_prefix.text}. Temporary consolidated WAF rules reduce edge exposure only and never remediate underlying defects.`,
    fix_plan: item.shared_root_cause_action,
    verification_criteria: `Verify all ${String(item.finding_count)} covered findings report clean in Panoptes with automated regression tests before retiring the consolidated temporary WAF rule.`,
    ...(matchingGroup ? { covered_finding_ids: matchingGroup.finding_ids } : {}),
    mitigation: matchingGroup
      ? {
          provider,
          rule_name: matchingGroup.rule_name,
          rule_mode: 'audit_only',
          target_scope: matchingGroup.target_scope,
          ttl_days: matchingGroup.recommended_ttl_days,
        }
      : null,
  });
}

const FOLLOWUP_STATUS_LABELS: Readonly<Record<RemediationFollowupStatus, string>> = {
  open: 'Open',
  in_progress: 'In progress',
  pr_opened: 'PR opened',
  awaiting_verification: 'Awaiting verification',
  verified_fixed: 'Verified fixed',
  blocked: 'Blocked',
  cancelled: 'Cancelled',
};

export function followupStatusLabel(status: RemediationFollowupStatus): string {
  return FOLLOWUP_STATUS_LABELS[status];
}

export function followupStatusTone(status: RemediationFollowupStatus): Tone {
  switch (status) {
    case 'verified_fixed':
      return 'go';
    case 'awaiting_verification':
      return 'warn';
    case 'blocked':
      return 'stop';
    case 'in_progress':
    case 'pr_opened':
      return 'signal';
    case 'open':
    case 'cancelled':
      return 'neutral';
  }
}

const FOLLOWUP_PRIORITY_LABELS: Readonly<Record<RemediationFollowupPriority, string>> = {
  p0_immediate: 'P0 Immediate',
  p1_urgent: 'P1 Urgent',
  p2_scheduled: 'P2 Scheduled',
  p3_backlog: 'P3 Backlog',
};

export function followupPriorityLabel(priority: RemediationFollowupPriority): string {
  return FOLLOWUP_PRIORITY_LABELS[priority];
}

export function followupPriorityTone(priority: RemediationFollowupPriority): Tone {
  switch (priority) {
    case 'p0_immediate':
      return 'stop';
    case 'p1_urgent':
      return 'warn';
    case 'p2_scheduled':
    case 'p3_backlog':
      return 'neutral';
  }
}

const REMEDIATION_KIND_LABELS: Readonly<Record<RemediationKind, string>> = {
  code_fix: 'Code fix',
  dependency_upgrade: 'Dependency upgrade',
  config_hardening: 'Config hardening',
  architecture_change: 'Architecture change',
  secret_rotation: 'Secret rotation',
};

export function remediationKindLabel(kind: RemediationKind): string {
  return REMEDIATION_KIND_LABELS[kind];
}

const MITIGATION_MODE_SHORT_LABELS: Readonly<Record<MitigationRuleMode, string>> = {
  suggested: 'Suggested',
  audit_only: 'Audit only',
  enforcing: 'Enforcing',
  retired: 'Retired',
  rejected: 'Rejected',
};

export interface FollowupProgressionStep {
  readonly target: RemediationFollowupStatus;
  readonly label: string;
  readonly requiresVerificationDialog: boolean;
}

/** Returns ordered operator-facing progression actions for a remediation follow-up status. */
export function nextFollowupProgressions(
  status: RemediationFollowupStatus
): readonly FollowupProgressionStep[] {
  switch (status) {
    case 'open':
      return [
        { target: 'in_progress', label: 'Start work', requiresVerificationDialog: false },
        { target: 'pr_opened', label: 'PR opened', requiresVerificationDialog: false },
        {
          target: 'awaiting_verification',
          label: 'Awaiting verification',
          requiresVerificationDialog: false,
        },
        { target: 'verified_fixed', label: 'Verify fixed', requiresVerificationDialog: true },
      ];
    case 'in_progress':
      return [
        { target: 'pr_opened', label: 'PR opened', requiresVerificationDialog: false },
        {
          target: 'awaiting_verification',
          label: 'Awaiting verification',
          requiresVerificationDialog: false,
        },
        { target: 'verified_fixed', label: 'Verify fixed', requiresVerificationDialog: true },
      ];
    case 'pr_opened':
      return [
        {
          target: 'awaiting_verification',
          label: 'Awaiting verification',
          requiresVerificationDialog: false,
        },
        { target: 'verified_fixed', label: 'Verify fixed', requiresVerificationDialog: true },
      ];
    case 'awaiting_verification':
      return [
        { target: 'verified_fixed', label: 'Verify fixed', requiresVerificationDialog: true },
      ];
    case 'blocked':
      return [
        { target: 'in_progress', label: 'Start work', requiresVerificationDialog: false },
        { target: 'pr_opened', label: 'PR opened', requiresVerificationDialog: false },
      ];
    case 'verified_fixed':
      return [{ target: 'open', label: 'Reopen follow-up', requiresVerificationDialog: false }];
    case 'cancelled':
      return [{ target: 'open', label: 'Reopen follow-up', requiresVerificationDialog: false }];
  }
}

export interface FollowupCreateDraft {
  readonly title: string;
  readonly remediation_kind: RemediationKind;
  readonly priority: RemediationFollowupPriority;
  readonly due_days: string;
  readonly tracking_ref: string;
  readonly root_cause_summary: string;
  readonly fix_plan: string;
  readonly verification_criteria: string;
}

export function buildFollowupCreateDraft(
  blueprint: RecommendedFollowupClient | null | undefined
): FollowupCreateDraft {
  if (!blueprint) {
    return {
      title: '',
      remediation_kind: 'code_fix',
      priority: 'p1_urgent',
      due_days: '14',
      tracking_ref: '',
      root_cause_summary: '',
      fix_plan: '',
      verification_criteria: '',
    };
  }
  return {
    title: blueprint.title.text,
    remediation_kind: blueprint.remediation_kind,
    priority: blueprint.priority,
    due_days: String(Math.min(90, Math.max(1, blueprint.recommended_due_days))),
    tracking_ref: '',
    root_cause_summary: blueprint.root_cause_summary.text,
    fix_plan: blueprint.fix_plan.text,
    verification_criteria: blueprint.verification_criteria.text,
  };
}

export type FollowupCreateValidation =
  | {
      readonly ok: true;
      readonly payload: {
        readonly title: string;
        readonly remediation_kind: RemediationKind;
        readonly priority: RemediationFollowupPriority;
        readonly due_days: number;
        readonly tracking_ref?: string;
        readonly root_cause_summary: string;
        readonly fix_plan: string;
        readonly verification_criteria: string;
      };
    }
  | {
      readonly ok: false;
      readonly field:
        | 'title'
        | 'due_days'
        | 'tracking_ref'
        | 'root_cause_summary'
        | 'fix_plan'
        | 'verification_criteria';
      readonly message: string;
    };

export function validateFollowupCreateInput(draft: FollowupCreateDraft): FollowupCreateValidation {
  const title = draft.title.trim();
  if (title.length === 0 || title.length > 300) {
    return {
      ok: false,
      field: 'title',
      message: 'Enter a follow-up title between 1 and 300 characters.',
    };
  }
  const dueDays = Number(draft.due_days.trim());
  if (!draft.due_days.trim() || !Number.isInteger(dueDays) || dueDays < 1 || dueDays > 90) {
    return {
      ok: false,
      field: 'due_days',
      message: 'Enter a whole number of days from 1 to 90.',
    };
  }
  const trackingRef = draft.tracking_ref.trim();
  if (trackingRef.length > 500) {
    return {
      ok: false,
      field: 'tracking_ref',
      message: 'Tracking reference must be 500 characters or fewer.',
    };
  }
  const rootCause = draft.root_cause_summary.trim();
  if (rootCause.length === 0 || rootCause.length > 4000) {
    return {
      ok: false,
      field: 'root_cause_summary',
      message: 'Enter a root-cause summary between 1 and 4,000 characters.',
    };
  }
  const fixPlan = draft.fix_plan.trim();
  if (fixPlan.length === 0 || fixPlan.length > 8000) {
    return {
      ok: false,
      field: 'fix_plan',
      message: 'Enter a concrete fix plan between 1 and 8,000 characters.',
    };
  }
  const verificationCriteria = draft.verification_criteria.trim();
  if (verificationCriteria.length === 0 || verificationCriteria.length > 4000) {
    return {
      ok: false,
      field: 'verification_criteria',
      message: 'Enter verification criteria between 1 and 4,000 characters.',
    };
  }
  return {
    ok: true,
    payload: {
      title,
      remediation_kind: draft.remediation_kind,
      priority: draft.priority,
      due_days: dueDays,
      ...(trackingRef ? { tracking_ref: trackingRef } : {}),
      root_cause_summary: rootCause,
      fix_plan: fixPlan,
      verification_criteria: verificationCriteria,
    },
  };
}

export type VerifyEvidenceValidation =
  | {
      readonly ok: true;
      readonly evidence: Readonly<Record<string, unknown>>;
    }
  | {
      readonly ok: false;
      readonly message: string;
    };

export function validateVerifyFixedInput(
  noteRaw: string,
  referenceRaw: string
): VerifyEvidenceValidation {
  const note = noteRaw.trim();
  if (note.length === 0) {
    return {
      ok: false,
      message:
        'Enter root-cause verification evidence (commit SHA, PR link, scan receipt, or test result).',
    };
  }
  if (note.length > 2000) {
    return {
      ok: false,
      message: 'Verification note must be 2,000 characters or fewer.',
    };
  }
  const reference = referenceRaw.trim();
  if (reference.length > 500) {
    return {
      ok: false,
      message: 'Verification reference must be 500 characters or fewer.',
    };
  }
  return {
    ok: true,
    evidence: {
      summary: note,
      ...(reference ? { reference } : {}),
      verified_via: 'root_cause_fix',
    },
  };
}

export interface FollowupRowProps {
  readonly item: FollowupViewClient;
  readonly showFindingLink: boolean;
  readonly canWrite: boolean;
  readonly busy: boolean;
  readonly activeTransitionId: string | null;
  readonly onTransition: (item: FollowupViewClient, nextStatus: RemediationFollowupStatus) => void;
  readonly onRequestVerify: (item: FollowupViewClient) => void;
}

export function FollowupItemRow({
  item,
  showFindingLink,
  canWrite,
  busy,
  activeTransitionId,
  onTransition,
  onRequestVerify,
}: FollowupRowProps): ReactNode {
  const steps = nextFollowupProgressions(item.status);
  const isBusyThis = busy && activeTransitionId === item.id;
  const open = isOpenFollowupStatus(item.status);
  const [ticketCopyNotice, setTicketCopyNotice] = useState<{
    readonly text: string;
    readonly failed: boolean;
  } | null>(null);

  async function handleCopyTicket(): Promise<void> {
    const markdown = formatFollowupTicketMarkdown(item);
    const outcome = await copyTextSafely(markdown);
    if (outcome === 'unavailable') {
      setTicketCopyNotice({
        text: 'Could not copy remediation ticket Markdown. Copy from the follow-up fields manually.',
        failed: true,
      });
    } else {
      setTicketCopyNotice({
        text: 'Copied remediation ticket Markdown (Jira / GitHub / Linear) to clipboard.',
        failed: false,
      });
    }
  }

  return (
    <li
      id={`followup-${item.id}`}
      className="space-y-3 rounded-[var(--radius-control)] border border-line bg-sunken p-3 text-xs"
    >
      <div className={bar + ' justify-between'}>
        <div className="min-w-0 flex-1 space-y-1">
          <p className="text-sm font-medium text-ink [overflow-wrap:anywhere]">
            <Text value={item.title} />
          </p>
          {showFindingLink ? (
            <div className={bar + ' text-xs'}>
              <Link
                to={`/findings/${item.finding_id}`}
                state={{ origin: 'work' }}
                className={actionLink + ' [overflow-wrap:anywhere]'}
              >
                <Text value={item.finding_title} />
              </Link>
              <Mark value={item.finding_severity} />
              <FindingStatusBadge status={item.finding_status} />
            </div>
          ) : null}
        </div>
        <code className="shrink-0 text-muted" title={item.id}>
          ID {shortId(item.id)}
        </code>
      </div>

      <div className={bar}>
        <StatusPill tone={followupStatusTone(item.status)} dot={item.status === 'blocked'}>
          {followupStatusLabel(item.status)}
        </StatusPill>
        <StatusPill
          tone={followupPriorityTone(item.priority)}
          dot={item.priority === 'p0_immediate'}
        >
          {followupPriorityLabel(item.priority)}
        </StatusPill>
        <StatusPill tone="neutral">{remediationKindLabel(item.remediation_kind)}</StatusPill>
        {item.overdue && open ? (
          <StatusPill tone="stop" dot>
            Overdue
          </StatusPill>
        ) : null}
        {item.waf_cleanup_needed ? (
          <StatusPill tone="warn" dot>
            WAF cleanup due
          </StatusPill>
        ) : null}
      </div>

      {item.waf_cleanup_needed ? (
        <div
          role="status"
          className="flex flex-wrap items-start gap-2 rounded-[var(--radius-control)] border border-warn/50 bg-page px-3 py-2 text-xs"
        >
          <ShieldWarning size={15} aria-hidden="true" className="mt-0.5 shrink-0 text-warn" />
          <p className="min-w-0 flex-1 text-ink">
            Temporary WAF rule cleanup is due. Confirm the edge rule has been removed from your WAF
            provider and retire the temporary mitigation record on this finding.
          </p>
        </div>
      ) : null}

      <dl className="grid gap-y-1.5 sm:grid-cols-[140px_minmax(0,1fr)] sm:gap-x-3">
        <dt className="text-muted">Owner</dt>
        <dd className="flex items-center gap-1.5 text-ink [overflow-wrap:anywhere]">
          {item.owner_name ? (
            <>
              <UserCircle size={14} aria-hidden="true" className="shrink-0 text-muted" />
              <Text value={item.owner_name} />
            </>
          ) : (
            <span className="text-muted">Unassigned</span>
          )}
        </dd>
        <dt className="text-muted">Due (UTC)</dt>
        <dd className={item.overdue && open ? 'font-mono text-danger' : 'font-mono text-ink'}>
          <time dateTime={item.due_at}>{formatUtcTimestamp(item.due_at)}</time>
        </dd>
        {item.tracking_ref ? (
          <>
            <dt className="text-muted">Tracking ref</dt>
            <dd className="font-mono text-ink [overflow-wrap:anywhere]">
              <Text value={item.tracking_ref} />
            </dd>
          </>
        ) : null}
        {item.mitigation_id ? (
          <>
            <dt className="text-muted">Paired WAF rule</dt>
            <dd className="text-ink">
              <code>{shortId(item.mitigation_id)}</code>
              {item.mitigation_provider
                ? ` (${controlLabel(item.mitigation_provider, item.mitigation_kind)}`
                : ''}
              {item.mitigation_rule_mode
                ? `, ${MITIGATION_MODE_SHORT_LABELS[item.mitigation_rule_mode]}`
                : ''}
              {item.mitigation_provider ? ')' : ''}
              {item.mitigation_expires_at ? (
                <span className="ml-1 text-muted">
                  -- expires{' '}
                  <time dateTime={item.mitigation_expires_at}>
                    {formatUtcTimestamp(item.mitigation_expires_at)}
                  </time>
                </span>
              ) : null}
            </dd>
          </>
        ) : null}
        {item.verified_at ? (
          <>
            <dt className="text-muted">Verified (UTC)</dt>
            <dd className="font-mono text-ink">
              <time dateTime={item.verified_at}>{formatUtcTimestamp(item.verified_at)}</time>
            </dd>
          </>
        ) : null}
        {item.waf_retired_at ? (
          <>
            <dt className="text-muted">WAF retired (UTC)</dt>
            <dd className="font-mono text-ink">
              <time dateTime={item.waf_retired_at}>{formatUtcTimestamp(item.waf_retired_at)}</time>
            </dd>
          </>
        ) : null}
      </dl>

      <div className="space-y-2 rounded-[var(--radius-control)] border border-line bg-page p-2.5">
        <div className="space-y-0.5">
          <h3 className="font-medium text-muted">Root-cause summary</h3>
          <p className="whitespace-pre-wrap text-ink [overflow-wrap:anywhere]">
            <Text value={item.root_cause_summary} />
          </p>
        </div>
        <div className="space-y-0.5 border-t border-line pt-2">
          <h3 className="font-medium text-muted">Fix plan</h3>
          <p className="whitespace-pre-wrap text-ink [overflow-wrap:anywhere]">
            <Text value={item.fix_plan} />
          </p>
        </div>
        <div className="space-y-0.5 border-t border-line pt-2">
          <h3 className="font-medium text-muted">Verification criteria</h3>
          <p className="whitespace-pre-wrap text-ink [overflow-wrap:anywhere]">
            <Text value={item.verification_criteria} />
          </p>
        </div>
        {item.verification_evidence ? (
          <details className="border-t border-line pt-2">
            <summary className="cursor-pointer font-medium text-ink">Verification evidence</summary>
            <pre tabIndex={0} className="parity-pre mt-2 ph-no-capture">
              <Text
                value={{
                  untrusted: true,
                  text: prettyJson(item.verification_evidence.text),
                }}
              />
            </pre>
          </details>
        ) : null}
      </div>

      <div className="space-y-2 border-t border-line pt-2">
        <div className={bar}>
          <Button variant="secondary" onClick={() => void handleCopyTicket()}>
            <ClipboardText size={15} aria-hidden="true" />
            Copy remediation ticket (Jira / GitHub / Linear)
          </Button>
          {canWrite && steps.length > 0
            ? steps.map((step) => (
                <Button
                  key={step.target}
                  variant={step.target === 'verified_fixed' ? 'primary' : 'secondary'}
                  disabled={busy}
                  busy={isBusyThis && !step.requiresVerificationDialog}
                  busyLabel="Updating..."
                  onClick={() => {
                    if (step.requiresVerificationDialog) {
                      onRequestVerify(item);
                    } else {
                      onTransition(item, step.target);
                    }
                  }}
                >
                  {step.target === 'verified_fixed' ? (
                    <CheckCircle size={15} aria-hidden="true" />
                  ) : null}
                  {step.label}
                </Button>
              ))
            : null}
        </div>
        {ticketCopyNotice ? (
          <p
            role={ticketCopyNotice.failed ? 'alert' : 'status'}
            className={ticketCopyNotice.failed ? 'text-danger' : 'text-success'}
          >
            {ticketCopyNotice.text}
          </p>
        ) : null}
      </div>
    </li>
  );
}

interface VerifyFixedDialogProps {
  readonly target: FollowupViewClient | null;
  readonly busy: boolean;
  readonly errorNode: ReactNode;
  readonly onClose: () => void;
  readonly onConfirm: (
    target: FollowupViewClient,
    evidence: Readonly<Record<string, unknown>>
  ) => void;
}

function VerifyFixedDialog({
  target,
  busy,
  errorNode,
  onClose,
  onConfirm,
}: VerifyFixedDialogProps): ReactNode {
  const noteId = useId();
  const noteErrId = useId();
  const refId = useId();
  const cancelRef = useRef<HTMLButtonElement>(null);
  const noteRef = useRef<HTMLTextAreaElement>(null);

  const [note, setNote] = useState('');
  const [reference, setReference] = useState('');
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => {
    if (target !== null) {
      setNote('');
      setReference('');
      setProblem(null);
      cancelRef.current?.focus();
    }
  }, [target]);

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (!target || busy) return;
    const checked = validateVerifyFixedInput(note, reference);
    if (!checked.ok) {
      setProblem(checked.message);
      noteRef.current?.focus();
      return;
    }
    setProblem(null);
    onConfirm(target, checked.evidence);
  }

  return (
    <Dialog
      open={target !== null}
      title="Verify root-cause remediation fixed"
      onClose={() => {
        if (!busy) onClose();
      }}
    >
      {target ? (
        <form className={column + ' ph-no-capture text-sm'} onSubmit={handleSubmit}>
          <p className="font-medium text-ink [overflow-wrap:anywhere]">
            <Text value={target.title} />
          </p>
          <p className={hint}>
            Temporary WAF rules do not verify a root-cause fix. Record verifiable proof of the code,
            dependency, configuration, or architecture remediation.
          </p>
          {target.mitigation_id &&
          target.mitigation_rule_mode !== 'retired' &&
          target.mitigation_rule_mode !== 'rejected' ? (
            <div
              role="status"
              className="rounded-[var(--radius-control)] border border-warn/50 bg-page p-2.5 text-xs text-ink"
            >
              A temporary WAF mitigation is still linked to this follow-up. After verifying this
              fix, remove the temporary edge rule from your WAF provider and retire the mitigation
              record.
            </div>
          ) : null}
          <fieldset className={column} disabled={busy}>
            <Field
              label="Verification evidence"
              htmlFor={noteId}
              hint="Required (1 to 2,000 characters). Cite commit SHA, merged PR, clean scan receipt, or regression test output."
            >
              <textarea
                ref={noteRef}
                id={noteId}
                rows={3}
                maxLength={2000}
                required
                className={INPUT + ' ph-no-capture py-2'}
                value={note}
                onChange={(e) => {
                  setNote(e.target.value);
                  setProblem(null);
                }}
                aria-invalid={problem ? 'true' : undefined}
                aria-describedby={problem ? noteErrId : undefined}
                placeholder="Merged PR #42 replacing raw SQL concatenation with parameterized query; regression tests and scanner recheck passed on main."
              />
            </Field>
            {problem ? (
              <p id={noteErrId} role="alert" className="text-sm text-danger">
                {problem}
              </p>
            ) : null}
            <Field
              label="Verification reference (optional)"
              htmlFor={refId}
              hint="Optional commit SHA, pull request URL, or scan job ID."
            >
              <input
                id={refId}
                className={INPUT + ' ph-no-capture font-mono'}
                maxLength={500}
                value={reference}
                onChange={(e) => setReference(e.target.value)}
                placeholder="commit 8ba036c / PR #42"
              />
            </Field>
          </fieldset>
          {errorNode}
          <div className={bar + ' justify-end'}>
            <Button ref={cancelRef} variant="secondary" autoFocus disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={busy} busyLabel="Verifying...">
              <CheckCircle size={15} aria-hidden="true" />
              Confirm verified fixed
            </Button>
          </div>
        </form>
      ) : null}
    </Dialog>
  );
}

export interface FindingRemediationFollowupContentProps {
  readonly data: FollowupsListClient | null;
  readonly loading: boolean;
  readonly error: string | null;
  readonly canWrite: boolean;
  readonly showCreateForm: boolean;
  readonly draft: FollowupCreateDraft;
  readonly createFieldError: { readonly field: string; readonly message: string } | null;
  readonly createBusy: boolean;
  readonly createFeedback: ReactNode;
  readonly updateBusy: boolean;
  readonly activeTransitionId: string | null;
  readonly updateFeedback: ReactNode;
  readonly cleanupReminder: string | null;
  readonly hasBlueprint: boolean;
  readonly onRetry: () => void;
  readonly onToggleCreate: () => void;
  readonly onApplyBlueprint: () => void;
  readonly onDraftChange: (patch: Partial<FollowupCreateDraft>) => void;
  readonly onSubmitCreate: (event: FormEvent<HTMLFormElement>) => void;
  readonly onTransition: (item: FollowupViewClient, nextStatus: RemediationFollowupStatus) => void;
  readonly onRequestVerify: (item: FollowupViewClient) => void;
}

/** Pure presentational view for the Finding Detail remediation follow-up card. */
export function FindingRemediationFollowupContent({
  data,
  loading,
  error,
  canWrite,
  showCreateForm,
  draft,
  createFieldError,
  createBusy,
  createFeedback,
  updateBusy,
  activeTransitionId,
  updateFeedback,
  cleanupReminder,
  hasBlueprint,
  onRetry,
  onToggleCreate,
  onApplyBlueprint,
  onDraftChange,
  onSubmitCreate,
  onTransition,
  onRequestVerify,
}: FindingRemediationFollowupContentProps): ReactNode {
  const headingId = useId();
  const titleId = useId();
  const kindId = useId();
  const priorityId = useId();
  const dueId = useId();
  const refId = useId();
  const rootId = useId();
  const planId = useId();
  const verifyId = useId();
  const errId = useId();

  const items = data?.items ?? [];

  return (
    <section
      id="remediation-followups"
      aria-labelledby={headingId}
      className={card + ' finding-remediation-followups ph-no-capture col-start-1 text-sm'}
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <ListChecks size={18} aria-hidden="true" />
          <h2 id={headingId} className="font-semibold">
            Root-cause remediation follow-ups ({items.length})
          </h2>
          {data && data.open_count > 0 ? (
            <StatusPill tone="signal">{data.open_count} open</StatusPill>
          ) : null}
          {data && data.overdue_count > 0 ? (
            <StatusPill tone="stop" dot>
              {data.overdue_count} overdue
            </StatusPill>
          ) : null}
          {data && data.waf_cleanup_needed_count > 0 ? (
            <StatusPill tone="warn" dot>
              {data.waf_cleanup_needed_count} WAF cleanup due
            </StatusPill>
          ) : null}
        </div>
        {canWrite ? (
          <Button
            variant={showCreateForm ? 'secondary' : 'primary'}
            onClick={onToggleCreate}
            disabled={createBusy}
          >
            <Plus size={15} aria-hidden="true" />
            {showCreateForm ? 'Hide follow-up form' : 'Create follow-up'}
          </Button>
        ) : null}
      </div>

      <p className={hint}>
        Tracks the permanent code, dependency, configuration, or architecture fix for this finding.
        Temporary WAF rules never close a follow-up or satisfy verification criteria.
      </p>

      {!canWrite ? (
        <p className="text-xs text-muted">
          Read-only access. Members and administrators can create follow-ups and record fix
          verification.
        </p>
      ) : null}

      {cleanupReminder ? (
        <div
          role="status"
          className="flex flex-wrap items-start gap-2 rounded-[var(--radius-control)] border border-warn/60 bg-page px-3 py-2.5 text-xs"
        >
          <StatusPill tone="warn" dot>
            WAF cleanup reminder
          </StatusPill>
          <p className="min-w-0 flex-1 text-ink">{cleanupReminder}</p>
        </div>
      ) : null}

      {updateFeedback}

      {canWrite && showCreateForm ? (
        <form
          aria-label="Create root-cause remediation follow-up"
          className={
            column + ' ph-no-capture rounded-[var(--radius-control)] border border-line bg-page p-3'
          }
          onSubmit={onSubmitCreate}
        >
          <div className={bar + ' justify-between'}>
            <h3 className="font-semibold text-ink">New root-cause remediation follow-up</h3>
            {hasBlueprint ? (
              <Button variant="quiet" onClick={onApplyBlueprint} disabled={createBusy}>
                Load recommended blueprint
              </Button>
            ) : null}
          </div>

          <fieldset className={column} disabled={createBusy}>
            <Field label="Follow-up title" htmlFor={titleId}>
              <input
                id={titleId}
                name="title"
                required
                maxLength={300}
                className={INPUT}
                value={draft.title}
                onChange={(e) => onDraftChange({ title: e.target.value })}
                aria-invalid={createFieldError?.field === 'title' ? 'true' : undefined}
                aria-describedby={createFieldError?.field === 'title' ? errId : undefined}
                placeholder="Parameterize SQL query in search endpoint"
              />
            </Field>

            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="Remediation kind" htmlFor={kindId}>
                <select
                  id={kindId}
                  name="remediation_kind"
                  className={INPUT}
                  value={draft.remediation_kind}
                  onChange={(e) =>
                    onDraftChange({ remediation_kind: e.target.value as RemediationKind })
                  }
                >
                  {REMEDIATION_KINDS.map((kind) => (
                    <option key={kind} value={kind}>
                      {remediationKindLabel(kind)}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Priority" htmlFor={priorityId}>
                <select
                  id={priorityId}
                  name="priority"
                  className={INPUT}
                  value={draft.priority}
                  onChange={(e) =>
                    onDraftChange({ priority: e.target.value as RemediationFollowupPriority })
                  }
                >
                  {REMEDIATION_FOLLOWUP_PRIORITIES.map((priority) => (
                    <option key={priority} value={priority}>
                      {followupPriorityLabel(priority)}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Due in (days)" htmlFor={dueId} hint="Whole number from 1 to 90 days.">
                <input
                  id={dueId}
                  name="due_days"
                  type="number"
                  min={1}
                  max={90}
                  required
                  className={INPUT}
                  value={draft.due_days}
                  onChange={(e) => onDraftChange({ due_days: e.target.value })}
                  aria-invalid={createFieldError?.field === 'due_days' ? 'true' : undefined}
                  aria-describedby={createFieldError?.field === 'due_days' ? errId : undefined}
                />
              </Field>
            </div>

            <Field
              label="Tracking reference (optional)"
              htmlFor={refId}
              hint="Issue tracker ticket or pull request reference."
            >
              <input
                id={refId}
                name="tracking_ref"
                maxLength={500}
                className={INPUT}
                value={draft.tracking_ref}
                onChange={(e) => onDraftChange({ tracking_ref: e.target.value })}
                aria-invalid={createFieldError?.field === 'tracking_ref' ? 'true' : undefined}
                aria-describedby={createFieldError?.field === 'tracking_ref' ? errId : undefined}
                placeholder="ENG-412 or https://github.com/demo/api-service/issues/42"
              />
            </Field>

            <Field label="Root-cause summary" htmlFor={rootId}>
              <textarea
                id={rootId}
                name="root_cause_summary"
                rows={3}
                maxLength={4000}
                required
                className={INPUT + ' py-2'}
                value={draft.root_cause_summary}
                onChange={(e) => onDraftChange({ root_cause_summary: e.target.value })}
                aria-invalid={createFieldError?.field === 'root_cause_summary' ? 'true' : undefined}
                aria-describedby={
                  createFieldError?.field === 'root_cause_summary' ? errId : undefined
                }
              />
            </Field>

            <Field label="Fix plan" htmlFor={planId}>
              <textarea
                id={planId}
                name="fix_plan"
                rows={3}
                maxLength={8000}
                required
                className={INPUT + ' py-2'}
                value={draft.fix_plan}
                onChange={(e) => onDraftChange({ fix_plan: e.target.value })}
                aria-invalid={createFieldError?.field === 'fix_plan' ? 'true' : undefined}
                aria-describedby={createFieldError?.field === 'fix_plan' ? errId : undefined}
              />
            </Field>

            <Field label="Verification criteria" htmlFor={verifyId}>
              <textarea
                id={verifyId}
                name="verification_criteria"
                rows={3}
                maxLength={4000}
                required
                className={INPUT + ' py-2'}
                value={draft.verification_criteria}
                onChange={(e) => onDraftChange({ verification_criteria: e.target.value })}
                aria-invalid={
                  createFieldError?.field === 'verification_criteria' ? 'true' : undefined
                }
                aria-describedby={
                  createFieldError?.field === 'verification_criteria' ? errId : undefined
                }
              />
            </Field>
          </fieldset>

          {createFieldError ? (
            <p id={errId} role="alert" className="text-sm text-danger">
              {createFieldError.message}
            </p>
          ) : null}

          {createFeedback}

          <div className={bar}>
            <Button type="submit" variant="primary" busy={createBusy} busyLabel="Creating...">
              Save remediation follow-up
            </Button>
            <Button variant="secondary" disabled={createBusy} onClick={onToggleCreate}>
              Cancel
            </Button>
          </div>
        </form>
      ) : null}

      {loading && !data ? (
        <p role="status" className={hint}>
          Loading remediation follow-ups...
        </p>
      ) : null}

      <ErrorLine error={error} retry={onRetry} />

      {data && items.length === 0 ? (
        <div className="rounded-[var(--radius-control)] border border-line bg-page p-3 text-xs text-muted">
          No root-cause remediation follow-ups recorded for this finding yet.
          {canWrite
            ? ' Create a follow-up above, or record a temporary WAF mitigation to pair one automatically.'
            : ''}
        </div>
      ) : null}

      {items.length > 0 ? (
        <ul aria-label="Root-cause remediation follow-ups" className="space-y-2.5">
          {items.map((item) => (
            <FollowupItemRow
              key={item.id}
              item={item}
              showFindingLink={false}
              canWrite={canWrite}
              busy={updateBusy}
              activeTransitionId={activeTransitionId}
              onTransition={onTransition}
              onRequestVerify={onRequestVerify}
            />
          ))}
        </ul>
      ) : null}
    </section>
  );
}

export interface FindingRemediationFollowupCardProps {
  readonly findingId: string;
  readonly refreshKey?: number | undefined;
  readonly recommendedFollowup?: RecommendedFollowupClient | null | undefined;
  readonly openCreateSignal?: number | undefined;
  readonly onOpenFollowupsLoaded?: ((items: readonly FollowupViewClient[]) => void) | undefined;
  readonly onMutated?: (() => void) | undefined;
}

/** Self-contained root-cause remediation follow-up card mounted on /findings/:id. */
export function FindingRemediationFollowupCard({
  findingId,
  refreshKey = 0,
  recommendedFollowup = null,
  openCreateSignal = 0,
  onOpenFollowupsLoaded,
  onMutated,
}: FindingRemediationFollowupCardProps): ReactNode {
  const { api, account } = useApp();
  const canWrite = canManageFollowups(account.role);

  const loaded = useLoad(
    () =>
      api.call('followups.list', { finding_id: findingId, limit: 50 }, followupsListClientSchema),
    `followups-${findingId}-${String(refreshKey)}`
  );

  const createAction = useAction();
  const updateAction = useAction();
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [draft, setDraft] = useState<FollowupCreateDraft>(() =>
    buildFollowupCreateDraft(recommendedFollowup)
  );
  const [userEditedDraft, setUserEditedDraft] = useState(false);
  const [createFieldError, setCreateFieldError] = useState<{
    readonly field: string;
    readonly message: string;
  } | null>(null);
  const [activeTransitionId, setActiveTransitionId] = useState<string | null>(null);
  const [verifyTarget, setVerifyTarget] = useState<FollowupViewClient | null>(null);
  const [cleanupReminder, setCleanupReminder] = useState<string | null>(null);
  const lastHandledOpenSignalRef = useRef(0);

  useEffect(() => {
    if (loaded.data && onOpenFollowupsLoaded) {
      onOpenFollowupsLoaded(
        loaded.data.items.filter((entry) => isOpenFollowupStatus(entry.status))
      );
    }
  }, [loaded.data, onOpenFollowupsLoaded]);

  useEffect(() => {
    if (recommendedFollowup && !userEditedDraft) {
      setDraft(buildFollowupCreateDraft(recommendedFollowup));
    }
  }, [recommendedFollowup, userEditedDraft]);

  useEffect(() => {
    if (openCreateSignal > lastHandledOpenSignalRef.current && canWrite) {
      lastHandledOpenSignalRef.current = openCreateSignal;
      setShowCreateForm(true);
      if (typeof document !== 'undefined') {
        document.getElementById('remediation-followups')?.scrollIntoView({ behavior: 'auto' });
      }
    }
  }, [openCreateSignal, canWrite]);

  function handleDraftChange(patch: Partial<FollowupCreateDraft>): void {
    setUserEditedDraft(true);
    setDraft((prev) => ({ ...prev, ...patch }));
    setCreateFieldError(null);
    createAction.reset();
  }

  function handleApplyBlueprint(): void {
    if (!recommendedFollowup) return;
    setDraft(buildFollowupCreateDraft(recommendedFollowup));
    setUserEditedDraft(false);
    setCreateFieldError(null);
    createAction.reset();
  }

  function handleSubmitCreate(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (!canWrite || createAction.busy) return;
    const checked = validateFollowupCreateInput(draft);
    if (!checked.ok) {
      setCreateFieldError({ field: checked.field, message: checked.message });
      const node = event.currentTarget.querySelector<HTMLElement>(`[name="${checked.field}"]`);
      node?.focus();
      return;
    }
    setCreateFieldError(null);
    createAction.run(async () => {
      await api.call(
        'followups.create',
        {
          finding_id: findingId,
          ...checked.payload,
        },
        followupCreateResponseSchema
      );
      setShowCreateForm(false);
      setUserEditedDraft(false);
      setDraft(buildFollowupCreateDraft(recommendedFollowup));
      loaded.reload();
      onMutated?.();
      return 'Root-cause remediation follow-up created.';
    });
  }

  function handleTransition(item: FollowupViewClient, nextStatus: RemediationFollowupStatus): void {
    if (!canWrite || updateAction.busy) return;
    setActiveTransitionId(item.id);
    setCleanupReminder(null);
    updateAction.run(async () => {
      const response = await api.call(
        'followups.update',
        { id: item.id, status: nextStatus },
        followupUpdateResponseSchema
      );
      setActiveTransitionId(null);
      if (response.waf_cleanup_reminder) {
        setCleanupReminder(response.waf_cleanup_reminder);
      }
      loaded.reload();
      onMutated?.();
      return `Follow-up status updated to ${followupStatusLabel(nextStatus)}.`;
    });
  }

  function handleConfirmVerify(
    target: FollowupViewClient,
    evidence: Readonly<Record<string, unknown>>
  ): void {
    if (!canWrite || updateAction.busy) return;
    setActiveTransitionId(target.id);
    setCleanupReminder(null);
    updateAction.run(async () => {
      const response = await api.call(
        'followups.update',
        {
          id: target.id,
          status: 'verified_fixed',
          verification_evidence: evidence,
        },
        followupUpdateResponseSchema
      );
      setVerifyTarget(null);
      setActiveTransitionId(null);
      if (response.waf_cleanup_reminder) {
        setCleanupReminder(response.waf_cleanup_reminder);
      }
      loaded.reload();
      onMutated?.();
      return 'Root-cause remediation verified fixed.';
    });
  }

  return (
    <>
      <FindingRemediationFollowupContent
        data={loaded.data}
        loading={loaded.loading}
        error={loaded.error}
        canWrite={canWrite}
        showCreateForm={showCreateForm}
        draft={draft}
        createFieldError={createFieldError}
        createBusy={createAction.busy}
        createFeedback={createAction.feedback}
        updateBusy={updateAction.busy}
        activeTransitionId={activeTransitionId}
        updateFeedback={verifyTarget ? null : updateAction.feedback}
        cleanupReminder={cleanupReminder}
        hasBlueprint={recommendedFollowup !== null}
        onRetry={loaded.reload}
        onToggleCreate={() => {
          setShowCreateForm((prev) => !prev);
          setCreateFieldError(null);
          createAction.reset();
        }}
        onApplyBlueprint={handleApplyBlueprint}
        onDraftChange={handleDraftChange}
        onSubmitCreate={handleSubmitCreate}
        onTransition={handleTransition}
        onRequestVerify={(item) => {
          updateAction.reset();
          setVerifyTarget(item);
        }}
      />
      <VerifyFixedDialog
        target={verifyTarget}
        busy={updateAction.busy}
        errorNode={verifyTarget ? updateAction.feedback : null}
        onClose={() => setVerifyTarget(null)}
        onConfirm={handleConfirmVerify}
      />
    </>
  );
}

export interface ConsolidationPreviewSnapshot {
  readonly data: MitigationsConsolidatePreviewClient;
  readonly provider: NativeWafProvider;
  readonly severity: '' | Severity;
}

export interface WafConsolidationPreviewPanelProps {
  readonly provider: NativeWafProvider;
  readonly severity: '' | Severity;
  readonly data: MitigationsConsolidatePreviewClient | null;
  readonly dataProvider?: NativeWafProvider | undefined;
  readonly dataSeverity?: '' | Severity | undefined;
  readonly loading: boolean;
  readonly error: string | null;
  readonly onProviderChange: (next: NativeWafProvider) => void;
  readonly onSeverityChange: (next: '' | Severity) => void;
  readonly onRunPreview: () => void;
  readonly onClose?: (() => void) | undefined;
}

/** Multi-finding temporary WAF rule consolidation preview and unified sprint plan panel. */
export function WafConsolidationPreviewPanel({
  provider,
  severity,
  data,
  dataProvider,
  dataSeverity,
  loading,
  error,
  onProviderChange,
  onSeverityChange,
  onRunPreview,
  onClose,
}: WafConsolidationPreviewPanelProps): ReactNode {
  const headingId = useId();
  const providerSelectId = useId();
  const severitySelectId = useId();
  const [copyNotice, setCopyNotice] = useState<{
    readonly text: string;
    readonly failed: boolean;
  } | null>(null);

  const boundProvider = dataProvider ?? provider;
  const boundSeverity = dataSeverity ?? severity;
  const matchesSelection =
    data !== null && boundProvider === provider && boundSeverity === severity;
  const activeData = matchesSelection ? data : null;

  async function handleCopy(labelText: string, value: string): Promise<void> {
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

  return (
    <section aria-labelledby={headingId} className={card + ' ph-no-capture space-y-3 text-xs'}>
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <Stack size={16} aria-hidden="true" />
          <h3 id={headingId} className="text-sm font-semibold text-ink">
            Multi-finding WAF rule consolidation preview
          </h3>
          <StatusPill tone="warn">Temporary mitigation only</StatusPill>
        </div>
        {onClose ? (
          <Button variant="quiet" onClick={onClose}>
            Hide consolidation
          </Button>
        ) : null}
      </div>

      <div
        role="note"
        aria-label="Consolidation temporary mitigation disclaimer"
        className="flex flex-wrap items-start gap-2 rounded-[var(--radius-control)] border border-warn/50 bg-page px-3 py-2"
      >
        <StatusPill tone="warn" dot>
          Temporary mitigation
        </StatusPill>
        <p className="min-w-0 flex-1 leading-5 text-ink">
          Temporary mitigation only -- not a remediation. Consolidated edge rules reduce duplicate
          WAF rule sprawl while engineering completes the unified root-cause sprint plan; they never
          close findings or pause SLA clocks.
        </p>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]">
        <Field label="Target WAF provider" htmlFor={providerSelectId}>
          <select
            id={providerSelectId}
            className={INPUT}
            value={provider}
            disabled={loading}
            onChange={(e) => onProviderChange(e.target.value as NativeWafProvider)}
          >
            {NATIVE_WAF_PROVIDERS.map((entry) => (
              <option key={entry} value={entry}>
                {providerDisplayLabel(entry)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Open finding severity scope" htmlFor={severitySelectId}>
          <select
            id={severitySelectId}
            className={INPUT}
            value={severity}
            disabled={loading}
            onChange={(e) => onSeverityChange(e.target.value as '' | Severity)}
          >
            <option value="">All open severities</option>
            {SEVERITIES.map((sev) => (
              <option key={sev} value={sev}>
                {label(sev)}
              </option>
            ))}
          </select>
        </Field>
        <div className={bar + ' self-end'}>
          <Button
            variant="secondary"
            busy={loading}
            busyLabel="Analyzing..."
            onClick={onRunPreview}
          >
            <Stack size={15} aria-hidden="true" />
            Run consolidation preview
          </Button>
        </div>
      </div>

      {copyNotice ? (
        <p
          role={copyNotice.failed ? 'alert' : 'status'}
          className={copyNotice.failed ? 'text-danger' : 'text-success'}
        >
          {copyNotice.text}
        </p>
      ) : null}

      {error ? (
        isCapabilityNotWired(error) ? (
          <div className="v2-callout" data-tone="neutral" role="status">
            <div className={bar}>
              <StatusPill tone="neutral">Not run</StatusPill>
              <span>
                Multi-finding WAF rule consolidation preview is not enabled on this API revision.
              </span>
            </div>
          </div>
        ) : (
          <ErrorLine error={error} retry={onRunPreview} />
        )
      ) : null}

      {loading && !activeData ? (
        <p role="status" className={hint}>
          Evaluating open findings for consolidated temporary WAF rules and sprint workstreams...
        </p>
      ) : null}

      {activeData ? (
        <div className="space-y-4">
          <KpiStrip
            label="WAF rule consolidation savings"
            items={[
              {
                term: 'Findings analyzed',
                value: activeData.total_findings_analyzed,
              },
              {
                term: 'WAF applicable',
                value: `${String(activeData.waf_applicable_count)} (${String(activeData.non_applicable_count)} non-WAF)`,
              },
              {
                term: 'Rules saved',
                value: activeData.rules_saved_count,
                tone: activeData.rules_saved_count > 0 ? 'go' : 'neutral',
              },
              {
                term: 'Est. WCU saved',
                value: activeData.estimated_wcu_saved,
                tone: activeData.estimated_wcu_saved > 0 ? 'go' : 'neutral',
              },
            ]}
          />

          <div className="space-y-2">
            <h4 className="font-semibold text-ink">
              Consolidated temporary WAF rule groups ({activeData.consolidated_groups.length})
            </h4>
            {activeData.consolidated_groups.length === 0 ? (
              <p className="rounded-[var(--radius-control)] border border-line bg-page p-3 text-muted">
                No WAF-applicable open findings matched this consolidation scope. Track root-cause
                fixes directly in the follow-ups list below.
              </p>
            ) : (
              <ul aria-label="Consolidated temporary WAF rule groups" className="space-y-2.5">
                {activeData.consolidated_groups.map((group) => (
                  <li
                    key={group.group_key}
                    className="space-y-2 rounded-[var(--radius-control)] border border-line bg-sunken p-3"
                  >
                    <div className={bar + ' justify-between'}>
                      <div className={bar}>
                        <Mark value={group.severity} />
                        <StatusPill tone="neutral">{label(group.attack_class)}</StatusPill>
                        <StatusPill tone="signal">
                          {group.finding_count} {group.finding_count === 1 ? 'finding' : 'findings'}
                        </StatusPill>
                        <span className="font-mono text-muted">
                          TTL {group.recommended_ttl_days}d
                        </span>
                      </div>
                      <span className="font-mono text-ink [overflow-wrap:anywhere]">
                        <Text value={group.route_prefix} />
                        {group.hostname ? (
                          <>
                            {' '}
                            (<Text value={group.hostname} />)
                          </>
                        ) : null}
                      </span>
                    </div>

                    <div className="space-y-0.5">
                      <p className="font-medium text-ink [overflow-wrap:anywhere]">
                        Rule: <Text value={group.rule_name} />
                      </p>
                      <p className="text-muted [overflow-wrap:anywhere]">
                        Scope:{' '}
                        <code className="text-ink">
                          <Text value={group.target_scope} />
                        </code>
                      </p>
                    </div>

                    <details className="rounded-[var(--radius-control)] border border-line bg-page px-2.5 py-2">
                      <summary className="cursor-pointer font-medium text-ink">
                        Audit and enforce expressions ({providerDisplayLabel(boundProvider)})
                      </summary>
                      <div className="mt-2 space-y-2">
                        <div className={bar + ' justify-between'}>
                          <span className="font-medium text-muted">Audit / Log first</span>
                          <Button
                            variant="secondary"
                            onClick={() =>
                              void handleCopy(
                                `consolidated ${providerDisplayLabel(boundProvider)} audit rule`,
                                group.audit_expression.text
                              )
                            }
                          >
                            <Copy size={14} aria-hidden="true" />
                            Copy audit rule
                          </Button>
                        </div>
                        <pre tabIndex={0} className="parity-pre ph-no-capture">
                          <Text value={group.audit_expression} />
                        </pre>
                        <div className={bar + ' justify-between'}>
                          <span className="font-medium text-muted">Enforce / Block</span>
                          <Button
                            variant="secondary"
                            onClick={() =>
                              void handleCopy(
                                `consolidated ${providerDisplayLabel(boundProvider)} enforce rule`,
                                group.enforce_expression.text
                              )
                            }
                          >
                            <Copy size={14} aria-hidden="true" />
                            Copy enforce rule
                          </Button>
                        </div>
                        <pre tabIndex={0} className="parity-pre ph-no-capture">
                          <Text value={group.enforce_expression} />
                        </pre>
                      </div>
                    </details>

                    {group.finding_ids.length > 0 ? (
                      <div className={bar}>
                        <span className="text-muted">Covered findings:</span>
                        {group.finding_ids.slice(0, 8).map((fid) => (
                          <Link
                            key={fid}
                            to={`/findings/${fid}`}
                            state={{ origin: 'work' }}
                            className={actionLink + ' font-mono'}
                          >
                            {shortId(fid)}
                          </Link>
                        ))}
                        {group.finding_ids.length > 8 ? (
                          <span className="font-mono text-muted">
                            +{group.finding_ids.length - 8} more
                          </span>
                        ) : null}
                      </div>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="space-y-2 border-t border-line pt-3">
            <h4 className="font-semibold text-ink">
              Unified root-cause remediation sprint plan (
              {activeData.remediation_sprint_plan.length})
            </h4>
            {activeData.remediation_sprint_plan.length === 0 ? (
              <p className="text-muted">No remediation sprint workstreams generated.</p>
            ) : (
              <ol aria-label="Unified root-cause remediation sprint plan" className="space-y-2">
                {activeData.remediation_sprint_plan.map((item, idx) => {
                  const matchingGroup = findConsolidatedGroupForSprintItem(
                    item,
                    activeData.consolidated_groups
                  );
                  return (
                    <li
                      key={`${item.consolidated_group_key ?? `${item.attack_class}-${item.route_prefix.text}`}-${String(idx)}`}
                      className="space-y-1.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5"
                    >
                      <div className={bar + ' justify-between'}>
                        <div className={bar}>
                          <StatusPill
                            tone={followupPriorityTone(item.priority)}
                            dot={item.priority === 'p0_immediate'}
                          >
                            {followupPriorityLabel(item.priority)}
                          </StatusPill>
                          <StatusPill tone="neutral">{label(item.attack_class)}</StatusPill>
                          <span className="font-mono text-ink">
                            <Text value={item.route_prefix} />
                          </span>
                          <span className="font-mono text-muted">
                            ({item.finding_count}{' '}
                            {item.finding_count === 1 ? 'finding' : 'findings'})
                          </span>
                        </div>
                        <Button
                          variant="secondary"
                          onClick={() =>
                            void handleCopy(
                              'sprint remediation ticket (Jira / GitHub / Linear)',
                              formatSprintWorkstreamTicketMarkdown(
                                item,
                                boundProvider,
                                matchingGroup
                              )
                            )
                          }
                        >
                          <ClipboardText size={14} aria-hidden="true" />
                          Copy remediation ticket (Jira / GitHub / Linear)
                        </Button>
                      </div>
                      <p className="text-ink [overflow-wrap:anywhere]">
                        <Text value={item.shared_root_cause_action} />
                      </p>
                    </li>
                  );
                })}
              </ol>
            )}
          </div>

          <p className="text-muted">{activeData.mitigation_disclaimer}</p>
        </div>
      ) : null}
    </section>
  );
}

export interface WorkFollowupsFilterState {
  readonly status: '' | RemediationFollowupStatus;
  readonly mineOnly: boolean;
  readonly overdueOnly: boolean;
  readonly cleanupNeededOnly: boolean;
}

export interface WorkFollowupsContentProps {
  readonly data: FollowupsListClient | null;
  readonly loading: boolean;
  readonly error: string | null;
  readonly filter: WorkFollowupsFilterState;
  readonly canWrite: boolean;
  readonly updateBusy: boolean;
  readonly activeTransitionId: string | null;
  readonly updateFeedback: ReactNode;
  readonly cleanupReminder: string | null;
  readonly showConsolidation?: boolean | undefined;
  readonly consolidationProvider?: NativeWafProvider | undefined;
  readonly consolidationSeverity?: '' | Severity | undefined;
  readonly consolidationData?: MitigationsConsolidatePreviewClient | null | undefined;
  readonly consolidationDataProvider?: NativeWafProvider | undefined;
  readonly consolidationDataSeverity?: '' | Severity | undefined;
  readonly consolidationLoading?: boolean | undefined;
  readonly consolidationError?: string | null | undefined;
  readonly onToggleConsolidation?: (() => void) | undefined;
  readonly onConsolidationProviderChange?: ((next: NativeWafProvider) => void) | undefined;
  readonly onConsolidationSeverityChange?: ((next: '' | Severity) => void) | undefined;
  readonly onRunConsolidation?: (() => void) | undefined;
  readonly onFilterChange: (patch: Partial<WorkFollowupsFilterState>) => void;
  readonly onClearFilters: () => void;
  readonly onRefresh: () => void;
  readonly onTransition: (item: FollowupViewClient, nextStatus: RemediationFollowupStatus) => void;
  readonly onRequestVerify: (item: FollowupViewClient) => void;
}

/** Pure presentational view for the /work?view=followups desk tracker. */
export function WorkFollowupsContent({
  data,
  loading,
  error,
  filter,
  canWrite,
  updateBusy,
  activeTransitionId,
  updateFeedback,
  cleanupReminder,
  showConsolidation = false,
  consolidationProvider = 'cloudflare',
  consolidationSeverity = '',
  consolidationData = null,
  consolidationDataProvider,
  consolidationDataSeverity,
  consolidationLoading = false,
  consolidationError = null,
  onToggleConsolidation,
  onConsolidationProviderChange,
  onConsolidationSeverityChange,
  onRunConsolidation,
  onFilterChange,
  onClearFilters,
  onRefresh,
  onTransition,
  onRequestVerify,
}: WorkFollowupsContentProps): ReactNode {
  const headingId = useId();
  const statusSelectId = useId();
  const ownerSelectId = useId();

  const items = data?.items ?? [];
  const hasFilters = Boolean(
    filter.status || filter.mineOnly || filter.overdueOnly || filter.cleanupNeededOnly
  );

  return (
    <section aria-labelledby={headingId} className={column + ' ph-no-capture'}>
      <div className={bar + ' justify-between'}>
        <div>
          <h2 id={headingId} className="text-base font-semibold text-ink">
            Root-cause remediation follow-ups
          </h2>
          <p className={hint}>
            Tracked permanent fixes paired with findings and temporary WAF mitigations across the
            desk. Temporary edge rules never close findings or pause remediation SLA clocks.
          </p>
        </div>
        <div className={bar}>
          {onToggleConsolidation ? (
            <Button
              variant="secondary"
              aria-expanded={showConsolidation}
              onClick={onToggleConsolidation}
            >
              <Stack size={16} aria-hidden="true" />
              {showConsolidation ? 'Hide WAF consolidation' : 'Preview WAF rule consolidation'}
            </Button>
          ) : null}
          <Button onClick={onRefresh} busy={loading} busyLabel="Refreshing...">
            <ArrowClockwise size={16} aria-hidden="true" />
            Refresh
          </Button>
        </div>
      </div>

      {showConsolidation &&
      onConsolidationProviderChange &&
      onConsolidationSeverityChange &&
      onRunConsolidation ? (
        <WafConsolidationPreviewPanel
          provider={consolidationProvider}
          severity={consolidationSeverity}
          data={consolidationData}
          dataProvider={consolidationDataProvider}
          dataSeverity={consolidationDataSeverity}
          loading={consolidationLoading}
          error={consolidationError}
          onProviderChange={onConsolidationProviderChange}
          onSeverityChange={onConsolidationSeverityChange}
          onRunPreview={onRunConsolidation}
          onClose={onToggleConsolidation}
        />
      ) : null}

      {data ? (
        <KpiStrip
          label="Remediation follow-up summary"
          items={[
            {
              term: 'Open follow-ups',
              value: data.open_count,
              tone: data.open_count > 0 ? 'neutral' : 'go',
            },
            {
              term: 'Overdue',
              value: data.overdue_count,
              tone: data.overdue_count > 0 ? 'stop' : 'neutral',
            },
            {
              term: 'WAF cleanup due',
              value: data.waf_cleanup_needed_count,
              tone: data.waf_cleanup_needed_count > 0 ? 'warn' : 'neutral',
            },
            {
              term: 'Shown',
              value: items.length,
            },
          ]}
        />
      ) : null}

      <div className={card + ' gap-3'}>
        <div className="grid gap-3 sm:grid-cols-2 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]">
          <Field label="Status" htmlFor={statusSelectId}>
            <select
              id={statusSelectId}
              className={INPUT}
              value={filter.status}
              onChange={(e) =>
                onFilterChange({ status: e.target.value as '' | RemediationFollowupStatus })
              }
            >
              <option value="">All statuses</option>
              {REMEDIATION_FOLLOWUP_STATUSES.map((status) => (
                <option key={status} value={status}>
                  {followupStatusLabel(status)}
                </option>
              ))}
            </select>
          </Field>

          <Field label="Owner" htmlFor={ownerSelectId}>
            <select
              id={ownerSelectId}
              className={INPUT}
              value={filter.mineOnly ? 'mine' : 'all'}
              onChange={(e) => onFilterChange({ mineOnly: e.target.value === 'mine' })}
            >
              <option value="all">All owners</option>
              <option value="mine">Assigned to me</option>
            </select>
          </Field>

          <div className={bar + ' self-end'}>
            <Button variant="quiet" disabled={!hasFilters} onClick={onClearFilters}>
              Clear filters
            </Button>
          </div>
        </div>

        <div className={bar + ' gap-4'}>
          <label className={check}>
            <input
              type="checkbox"
              checked={filter.overdueOnly}
              onChange={(e) => onFilterChange({ overdueOnly: e.target.checked })}
            />
            <span>Overdue only</span>
          </label>
          <label className={check}>
            <input
              type="checkbox"
              checked={filter.cleanupNeededOnly}
              onChange={(e) => onFilterChange({ cleanupNeededOnly: e.target.checked })}
            />
            <span>WAF cleanup due only</span>
          </label>
        </div>
      </div>

      {!canWrite ? (
        <p className="text-xs text-muted">
          Read-only access. Members and administrators can advance follow-ups and record fix
          verification.
        </p>
      ) : null}

      {cleanupReminder ? (
        <div
          role="status"
          className="flex flex-wrap items-start gap-2 rounded-[var(--radius-control)] border border-warn/60 bg-surface px-4 py-3 text-xs"
        >
          <StatusPill tone="warn" dot>
            WAF cleanup reminder
          </StatusPill>
          <p className="min-w-0 flex-1 text-ink">{cleanupReminder}</p>
        </div>
      ) : null}

      {updateFeedback}

      {loading && !data ? (
        <p role="status" className={hint}>
          Loading remediation follow-ups...
        </p>
      ) : null}

      <ErrorLine error={error} retry={onRefresh} />

      {data && items.length === 0 ? (
        <div className={card + ' text-sm text-muted'}>
          <p>
            {hasFilters
              ? 'No remediation follow-ups match these filters.'
              : 'No root-cause remediation follow-ups recorded yet. Open a finding to create a remediation follow-up or record a temporary WAF mitigation.'}
          </p>
          {hasFilters ? (
            <div className="mt-2">
              <Button variant="secondary" onClick={onClearFilters}>
                Clear filters
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}

      {items.length > 0 ? (
        <ul aria-label="Desk remediation follow-ups" className="space-y-3">
          {items.map((item) => (
            <FollowupItemRow
              key={item.id}
              item={item}
              showFindingLink
              canWrite={canWrite}
              busy={updateBusy}
              activeTransitionId={activeTransitionId}
              onTransition={onTransition}
              onRequestVerify={onRequestVerify}
            />
          ))}
        </ul>
      ) : null}
    </section>
  );
}

const EMPTY_WORK_FILTER: WorkFollowupsFilterState = {
  status: '',
  mineOnly: false,
  overdueOnly: false,
  cleanupNeededOnly: false,
};

/** Full-desk Root-Cause Remediation Follow-Ups view rendered inside /work?view=followups. */
export function WorkFollowupsView(): ReactNode {
  const { api, account } = useApp();
  const canWrite = canManageFollowups(account.role);

  const [filter, setFilter] = useState<WorkFollowupsFilterState>(EMPTY_WORK_FILTER);
  const [activeTransitionId, setActiveTransitionId] = useState<string | null>(null);
  const [verifyTarget, setVerifyTarget] = useState<FollowupViewClient | null>(null);
  const [cleanupReminder, setCleanupReminder] = useState<string | null>(null);
  const [showConsolidation, setShowConsolidation] = useState(false);
  const [consolidationProvider, setConsolidationProvider] =
    useState<NativeWafProvider>('cloudflare');
  const [consolidationSeverity, setConsolidationSeverity] = useState<'' | Severity>('');
  const [consolidationSnapshot, setConsolidationSnapshot] =
    useState<ConsolidationPreviewSnapshot | null>(null);
  const [consolidationLoading, setConsolidationLoading] = useState(false);
  const [consolidationError, setConsolidationError] = useState<string | null>(null);
  const consolidationRequestIdRef = useRef(0);
  const updateAction = useAction();

  async function runConsolidationPreview(
    nextProvider: NativeWafProvider = consolidationProvider,
    nextSeverity: '' | Severity = consolidationSeverity
  ): Promise<void> {
    const reqId = ++consolidationRequestIdRef.current;
    setConsolidationLoading(true);
    setConsolidationError(null);
    setConsolidationSnapshot((prev) =>
      prev && prev.provider === nextProvider && prev.severity === nextSeverity ? prev : null
    );
    try {
      const result = await api.call(
        'mitigations.consolidate_preview',
        {
          provider: nextProvider,
          limit: 50,
          ...(nextSeverity ? { severity: nextSeverity } : {}),
        },
        mitigationsConsolidatePreviewClientSchema
      );
      if (consolidationRequestIdRef.current !== reqId) return;
      setConsolidationSnapshot({
        data: result,
        provider: nextProvider,
        severity: nextSeverity,
      });
    } catch (caught) {
      if (consolidationRequestIdRef.current !== reqId) return;
      const code =
        caught && typeof caught === 'object' && 'code' in caught && typeof caught.code === 'string'
          ? caught.code
          : 'internal';
      setConsolidationSnapshot(null);
      setConsolidationError(code);
    } finally {
      if (consolidationRequestIdRef.current === reqId) {
        setConsolidationLoading(false);
      }
    }
  }

  const queryParams = {
    ...(filter.status ? { status: filter.status } : {}),
    ...(filter.mineOnly ? { owner_account_id: account.id } : {}),
    ...(filter.overdueOnly ? { overdue_only: true } : {}),
    ...(filter.cleanupNeededOnly ? { cleanup_needed_only: true } : {}),
    limit: 50,
  };

  const loaded = useLoad(
    () => api.call('followups.list', queryParams, followupsListClientSchema),
    'work-followups-' + JSON.stringify(queryParams)
  );

  function handleTransition(item: FollowupViewClient, nextStatus: RemediationFollowupStatus): void {
    if (!canWrite || updateAction.busy) return;
    setActiveTransitionId(item.id);
    setCleanupReminder(null);
    updateAction.run(async () => {
      const response = await api.call(
        'followups.update',
        { id: item.id, status: nextStatus },
        followupUpdateResponseSchema
      );
      setActiveTransitionId(null);
      if (response.waf_cleanup_reminder) {
        setCleanupReminder(response.waf_cleanup_reminder);
      }
      loaded.reload();
      return `Follow-up status updated to ${followupStatusLabel(nextStatus)}.`;
    });
  }

  function handleConfirmVerify(
    target: FollowupViewClient,
    evidence: Readonly<Record<string, unknown>>
  ): void {
    if (!canWrite || updateAction.busy) return;
    setActiveTransitionId(target.id);
    setCleanupReminder(null);
    updateAction.run(async () => {
      const response = await api.call(
        'followups.update',
        {
          id: target.id,
          status: 'verified_fixed',
          verification_evidence: evidence,
        },
        followupUpdateResponseSchema
      );
      setVerifyTarget(null);
      setActiveTransitionId(null);
      if (response.waf_cleanup_reminder) {
        setCleanupReminder(response.waf_cleanup_reminder);
      }
      loaded.reload();
      return 'Root-cause remediation verified fixed.';
    });
  }

  return (
    <>
      <WorkFollowupsContent
        data={loaded.data}
        loading={loaded.loading}
        error={loaded.error}
        filter={filter}
        canWrite={canWrite}
        updateBusy={updateAction.busy}
        activeTransitionId={activeTransitionId}
        updateFeedback={verifyTarget ? null : updateAction.feedback}
        cleanupReminder={cleanupReminder}
        showConsolidation={showConsolidation}
        consolidationProvider={consolidationProvider}
        consolidationSeverity={consolidationSeverity}
        consolidationData={consolidationSnapshot?.data ?? null}
        consolidationDataProvider={consolidationSnapshot?.provider}
        consolidationDataSeverity={consolidationSnapshot?.severity}
        consolidationLoading={consolidationLoading}
        consolidationError={consolidationError}
        onToggleConsolidation={() => {
          setShowConsolidation((prev) => {
            const next = !prev;
            if (next && consolidationSnapshot === null && !consolidationLoading) {
              void runConsolidationPreview(consolidationProvider, consolidationSeverity);
            }
            return next;
          });
        }}
        onConsolidationProviderChange={(next) => {
          const shouldRefresh = consolidationSnapshot !== null || consolidationLoading;
          setConsolidationProvider(next);
          setConsolidationSnapshot(null);
          setConsolidationError(null);
          if (shouldRefresh) {
            void runConsolidationPreview(next, consolidationSeverity);
          } else {
            consolidationRequestIdRef.current += 1;
          }
        }}
        onConsolidationSeverityChange={(next) => {
          const shouldRefresh = consolidationSnapshot !== null || consolidationLoading;
          setConsolidationSeverity(next);
          setConsolidationSnapshot(null);
          setConsolidationError(null);
          if (shouldRefresh) {
            void runConsolidationPreview(consolidationProvider, next);
          } else {
            consolidationRequestIdRef.current += 1;
          }
        }}
        onRunConsolidation={() =>
          void runConsolidationPreview(consolidationProvider, consolidationSeverity)
        }
        onFilterChange={(patch) => setFilter((prev) => ({ ...prev, ...patch }))}
        onClearFilters={() => setFilter(EMPTY_WORK_FILTER)}
        onRefresh={loaded.reload}
        onTransition={handleTransition}
        onRequestVerify={(item) => {
          updateAction.reset();
          setVerifyTarget(item);
        }}
      />
      <VerifyFixedDialog
        target={verifyTarget}
        busy={updateAction.busy}
        errorNode={verifyTarget ? updateAction.feedback : null}
        onClose={() => setVerifyTarget(null)}
        onConfirm={handleConfirmVerify}
      />
    </>
  );
}

/** Alias exported for callers referencing FollowupsWorkspaceTab. */
export const FollowupsWorkspaceTab = WorkFollowupsView;
