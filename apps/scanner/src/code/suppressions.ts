// Workspace finding suppression and auto-triage evaluation for scanner jobs (`code.scan`,
// `history.scan`, `dependabot.check`). Reuses the bounded linear glob/prefix matcher from
// `@panoptes/capabilities` so preview and scan-time enforcement share identical semantics.

import {
  type ActiveSuppressionRule,
  type SuppressionCandidate,
  isFixtureManifestPath,
  isProtectedCriticalCandidate,
  loadActiveSuppressions,
  loweredSeverity,
  matchWorkspaceSuppression,
  matchesPathGlob,
  matchesRulePattern,
  matchesSuppressionRule,
  recordSuppressionHits,
} from '@panoptes/capabilities';
import type { Severity } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { cutText } from '../close.js';

export {
  type ActiveSuppressionRule,
  type SuppressionCandidate,
  isFixtureManifestPath,
  isProtectedCriticalCandidate,
  loadActiveSuppressions,
  loweredSeverity,
  matchWorkspaceSuppression,
  matchesPathGlob,
  matchesRulePattern,
  matchesSuppressionRule,
  recordSuppressionHits,
};

export type SuppressionDecision =
  | { kind: 'none' }
  | { kind: 'suppress_at_scan'; rule: ActiveSuppressionRule }
  | { kind: 'auto_false_positive'; rule: ActiveSuppressionRule; reason: string }
  | { kind: 'lower_severity'; rule: ActiveSuppressionRule; severity: Severity };

/**
 * Evaluates active unexpired workspace suppression rules against a scanner finding candidate.
 * Fail-closed: never suppresses critical findings, Stripe live secrets, or private key rules
 * unless the matching rule explicitly sets `allow_critical = true`.
 */
export function evaluateSuppression(
  candidate: SuppressionCandidate,
  rules: readonly ActiveSuppressionRule[],
  at?: Date
): SuppressionDecision {
  const matched = matchWorkspaceSuppression(candidate, rules, at);
  if (matched === null) return { kind: 'none' };
  if (matched.action === 'suppress_at_scan') {
    return { kind: 'suppress_at_scan', rule: matched };
  }
  if (matched.action === 'auto_false_positive') {
    return {
      kind: 'auto_false_positive',
      rule: matched,
      reason: cutText(`Workspace suppression (${matched.name}): ${matched.reason}`, 1_900),
    };
  }
  const severity =
    matched.target_severity === null
      ? candidate.severity
      : loweredSeverity(candidate.severity, matched.target_severity);
  return { kind: 'lower_severity', rule: matched, severity };
}

export const COMMENT_SUPPRESSION_GONE =
  'Reopened by the scanner: the workspace suppression rule expired or was revoked.';

const priorSuppressionRowSchema = z.object({
  id: z.guid(),
  status: z.string(),
  suppressed_reason: z.string().nullable(),
  false_positive_severity: z.string().nullable(),
  evidence: z.record(z.string(), z.unknown()).nullable(),
});

export interface PriorSuppressionState {
  id: string;
  status: string;
  suppressedReason: string | null;
  falsePositiveSeverity: string | null;
  wasWorkspaceRuleSuppressed: boolean;
  isHumanFalsePositive: boolean;
}

/**
 * Loads prior finding suppression provenance before `fileFinding` updates evidence, ensuring
 * human `false_positive` decisions are never overwritten with `workspace_rule` provenance and
 * workspace-rule-suppressed findings reopen cleanly when the rule expires or is revoked.
 */
export async function readPriorSuppressionState(
  tx: TransactionSql,
  findingFingerprint: string
): Promise<PriorSuppressionState | undefined> {
  const [priorRow] = await tx`
    select id, status, suppressed_reason, false_positive_severity, evidence
    from findings where fingerprint = ${findingFingerprint} for no key update`;
  if (priorRow === undefined) return undefined;
  const prior = priorSuppressionRowSchema.parse(priorRow);
  let humanOverride = false;
  if (prior.status === 'false_positive' && prior.evidence?.suppressed_by === 'workspace_rule') {
    const [latestFp] = await tx<{ author_kind: string }[]>`
      select author_kind from finding_comments
      where finding_id = ${prior.id} and body like 'false_positive - %'
      order by created_at desc, id desc limit 1`;
    humanOverride = latestFp !== undefined && latestFp.author_kind !== 'system';
  }
  const wasWorkspaceRuleSuppressed =
    prior.status === 'false_positive' &&
    prior.evidence?.suppressed_by === 'workspace_rule' &&
    !humanOverride;
  const isHumanFalsePositive = prior.status === 'false_positive' && !wasWorkspaceRuleSuppressed;
  return {
    id: prior.id,
    status: prior.status,
    suppressedReason: prior.suppressed_reason,
    falsePositiveSeverity: prior.false_positive_severity,
    wasWorkspaceRuleSuppressed,
    isHumanFalsePositive,
  };
}
