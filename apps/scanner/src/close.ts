// Closing a finding the scanner filed, shared by the engines that file them (the repository
// posture check and the inventory sync's coverage finding).

import {
  type FindingClosureEvidence,
  LICENSE_POLICY_MARK,
  setStatus,
  storableText,
} from '@panoptes/capabilities';
import type { TransactionSql } from '@panoptes/db';

/** Text as a text column takes it: cut to `max` and made storable. */
export function cutText(text: string, max: number): string {
  let kept = text.slice(0, max);
  const last = kept.charCodeAt(kept.length - 1);
  if (text.length > max && last >= 0xd800 && last <= 0xdbff) kept = kept.slice(0, -1);
  return storableText(kept);
}

export interface CloseFindingOptions {
  /**
   * When true (deterministic auto-verifiable repo/domain scanners such as code, osv, pqc, intel),
   * also resolve `triaged` findings cleanly when verified absent across all required branches,
   * preserving `owner_account_id` and all prior human triage comments.
   */
  includeTriaged?: boolean;
  /** Structured sanitized verification evidence stored on `findings.closure_evidence`. */
  closureEvidence?: FindingClosureEvidence;
}

/**
 * Closes a finding as fixed with a system note. Never closes a `false_positive` or `accepted_risk`
 * decision, but does close one a license policy accepted; closes `triaged` only when `options.includeTriaged` is true (preserving owner and
 * prior human comments). Records `verified_absent_at` and optional structured `closure_evidence`.
 */
export async function closeFinding(
  tx: TransactionSql,
  findingId: string,
  now: Date,
  comment: string,
  options: CloseFindingOptions = {}
): Promise<boolean> {
  const allowed =
    options.includeTriaged === true
      ? ['open', 'awaiting_promotion', 'triaged']
      : ['open', 'awaiting_promotion'];
  const open = await tx`
    select id from findings
    where id = ${findingId} and (status = any(${allowed}::text[])
      or (status = 'accepted_risk' and evidence ->> 'suppressed_by' = ${LICENSE_POLICY_MARK}))
    for no key update`;
  if (open[0] === undefined) return false;
  await setStatus(tx, [findingId], 'fixed', cutText(comment, 1_900), { kind: 'system' }, now, {
    verifiedAbsentAt: now,
    ...(options.closureEvidence === undefined ? {} : { closureEvidence: options.closureEvidence }),
  });
  return true;
}
