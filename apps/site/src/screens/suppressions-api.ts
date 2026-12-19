// Client schemas and helpers for workspace suppression & auto-triage capabilities (`suppressions.*`).
import { z } from 'zod';
import { type ApiClient, pageOf } from '../api.js';
import { SEVERITIES } from '../enums.js';
import { outside } from './workflow-ui.js';

export const SUPPRESSION_ACTIONS = [
  'suppress_at_scan',
  'auto_false_positive',
  'lower_severity',
] as const;
export type SuppressionAction = (typeof SUPPRESSION_ACTIONS)[number];

export const SUPPRESSION_TARGET_SEVERITIES = ['low', 'info'] as const;
export type SuppressionTargetSeverity = (typeof SUPPRESSION_TARGET_SEVERITIES)[number];

export const SUPPRESSION_MAX_DAYS = 365;

export const suppressionRuleSchema = z.object({
  id: z.guid(),
  name: outside,
  repo_name: outside.nullable(),
  source: outside.nullable(),
  rule_pattern: outside,
  path_glob: outside.nullable(),
  action: z.enum(SUPPRESSION_ACTIONS),
  target_severity: z.enum(SUPPRESSION_TARGET_SEVERITIES).nullable(),
  reason: outside,
  expires_at: z.string(),
  allow_critical: z.boolean(),
  created_by: z.guid().nullable(),
  created_at: z.string(),
  revoked_at: z.string().nullable(),
  revoked_by: z.guid().nullable(),
  hit_count: z.int().min(0),
  last_hit_at: z.string().nullable(),
});
export type SuppressionRule = z.output<typeof suppressionRuleSchema>;

export const suppressionListSchema = pageOf(suppressionRuleSchema);
export type SuppressionList = z.output<typeof suppressionListSchema>;

export const suppressionPreviewSchema = z.object({
  count: z.int().min(0),
  stamp: z.string(),
  sample: z.array(
    z.object({
      id: z.guid(),
      severity: z.enum(SEVERITIES),
      rule_id: z.string(),
      title: outside,
      path: outside.nullable(),
    })
  ),
});
export type SuppressionPreview = z.output<typeof suppressionPreviewSchema>;

export interface SuppressionDraftInput {
  name: string;
  repo_name?: string | null;
  source?: string | null;
  rule_pattern: string;
  path_glob?: string | null;
  action: SuppressionAction;
  target_severity?: SuppressionTargetSeverity | null;
  reason: string;
  expires_days: number;
  allow_critical: boolean;
}

export type SuppressionStatus = 'active' | 'expired' | 'revoked';

export function suppressionStatusOf(
  item: Pick<SuppressionRule, 'revoked_at' | 'expires_at'>,
  nowMs = Date.now()
): SuppressionStatus {
  if (item.revoked_at !== null) return 'revoked';
  const expiresMs = Date.parse(item.expires_at);
  return Number.isNaN(expiresMs) || expiresMs <= nowMs ? 'expired' : 'active';
}

export function suppressionActionLabel(
  action: SuppressionAction,
  targetSeverity: SuppressionTargetSeverity | null
): string {
  if (action === 'suppress_at_scan') return 'Suppress at scan';
  if (action === 'auto_false_positive') return 'Auto false positive';
  return `Lower to ${targetSeverity ?? 'low'}`;
}

export function validateSuppressionDraft(draft: SuppressionDraftInput): string | null {
  if (!draft.name.trim()) return 'Name this suppression rule.';
  const pattern = draft.rule_pattern.trim();
  if (!pattern) return 'Enter a rule ID or wildcard pattern.';
  const catchAllPattern = /^[*?:]+$/.test(pattern) || !/[a-zA-Z0-9]/.test(pattern);
  const glob = draft.path_glob?.trim() ?? '';
  const catchAllGlob = glob === '' || /^[/*?\\]+$/.test(glob);
  if (catchAllPattern && !draft.repo_name?.trim() && !draft.source?.trim() && catchAllGlob) {
    return 'Narrow a wildcard rule pattern with a repository, source, or non-wildcard path glob.';
  }
  if (draft.action === 'lower_severity' && !draft.target_severity) {
    return 'Choose a target severity (low or info).';
  }
  if (
    !Number.isInteger(draft.expires_days) ||
    draft.expires_days < 1 ||
    draft.expires_days > SUPPRESSION_MAX_DAYS
  ) {
    return `Expiry must be between 1 and ${String(SUPPRESSION_MAX_DAYS)} days.`;
  }
  if (draft.reason.trim().length < 4) {
    return 'Enter a justification of at least 4 characters.';
  }
  return null;
}

export function validateSuppressionRevokeReason(reason: string): string | null {
  const trimmed = reason.trim();
  if (trimmed.length > 0 && trimmed.length < 4) {
    return 'Enter a revoke reason of at least 4 characters, or leave it blank.';
  }
  return null;
}

export function listSuppressions(
  api: ApiClient,
  params: { include_revoked?: boolean; include_expired?: boolean; limit?: number; cursor?: string }
): Promise<SuppressionList> {
  return api.call('suppressions.list', params, suppressionListSchema);
}

export function previewSuppression(
  api: ApiClient,
  draft: SuppressionDraftInput
): Promise<SuppressionPreview> {
  return api.call('suppressions.preview', draft, suppressionPreviewSchema);
}

export function createSuppression(
  api: ApiClient,
  input: SuppressionDraftInput & { stamp: string }
): Promise<SuppressionRule> {
  return api.call('suppressions.create', input, suppressionRuleSchema);
}

export function revokeSuppression(
  api: ApiClient,
  input: { id: string; reason?: string }
): Promise<SuppressionRule> {
  return api.call('suppressions.revoke', input, suppressionRuleSchema);
}
