// Closing a finding the scanner filed, shared by the engines that file them (the repository
// posture check and the inventory sync's coverage finding).

import { setStatus, storableText } from '@panoptes/capabilities';
import type { TransactionSql } from '@panoptes/db';

/** Text as a text column takes it: cut to `max` and made storable. */
export function cutText(text: string, max: number): string {
  let kept = text.slice(0, max);
  const last = kept.charCodeAt(kept.length - 1);
  if (text.length > max && last >= 0xd800 && last <= 0xdbff) kept = kept.slice(0, -1);
  return storableText(kept);
}

/**
 * Closes a finding as fixed with a system note, if it is open or awaiting promotion; one a
 * person triaged, marked a false positive or accepted is left as it is. Returns whether it closed.
 *
 * The caller chooses the finding by its own source and rule, so an engine closes only what it
 * filed. The status change itself goes through the desk's one place for it, so the note, the
 * resolution time and the workflow bookkeeping are the same as for any other close.
 */
export async function closeFinding(
  tx: TransactionSql,
  findingId: string,
  now: Date,
  comment: string
): Promise<boolean> {
  const open = await tx`
    select id from findings
    where id = ${findingId} and status in ('open', 'awaiting_promotion')
    for no key update`;
  if (open[0] === undefined) return false;
  await setStatus(tx, [findingId], 'fixed', cutText(comment, 1_900), { kind: 'system' }, now);
  return true;
}
