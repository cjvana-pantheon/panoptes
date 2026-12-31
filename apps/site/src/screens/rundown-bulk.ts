// Bulk review on the rundown saves one finding at a time. A batch can stop part way, so its result
// always says what was saved and which findings are left. Nothing already saved is sent again.
import { ApiError, errorCodeOf } from '../api.js';
import { errorSentence } from '../errors.js';

export interface BulkOutcome {
  updated: number;
  /** Changed or removed by someone else since the list was read. */
  skipped: number;
  /** The findings to try again, in order. Empty when the batch finished. */
  remaining: string[];
  /** The code of the error that stopped the batch. */
  error: string | null;
  /** The finding to read before it is sent again: its reply was lost, so it may still be saved. */
  lost: string | null;
  /** The record of that finding could not be read either, so nobody knows whether it was saved. */
  unconfirmed: boolean;
}

/**
 * Saves each target in turn and stops at the first unexpected error. A save whose reply was lost
 * may still have landed, so `wasSaved` reads that record before the target counts as unsaved. A
 * target that `mayBeSaved` names lost its reply in an earlier batch, so it is read before it is sent.
 */
export async function applyInTurn<T extends { id: string }>(
  targets: readonly T[],
  save: (target: T) => Promise<unknown>,
  wasSaved: (target: T) => Promise<boolean>,
  mayBeSaved: (target: T) => boolean = () => false
): Promise<BulkOutcome> {
  let updated = 0;
  let skipped = 0;
  for (const [at, target] of targets.entries()) {
    let inDoubt = mayBeSaved(target);
    try {
      if (!inDoubt || !(await wasSaved(target))) {
        inDoubt = false;
        await save(target);
      }
      updated += 1;
    } catch (failure) {
      const error = errorCodeOf(failure);
      if (error === 'conflict' || error === 'not_found') {
        skipped += 1;
        continue;
      }
      inDoubt ||= failure instanceof ApiError && failure.responseMissing;
      const saved = inDoubt ? await wasSaved(target).catch(() => null) : false;
      if (saved) {
        updated += 1;
        continue;
      }
      return {
        updated,
        skipped,
        remaining: targets.slice(at).map((left) => left.id),
        error,
        lost: inDoubt ? target.id : null,
        unconfirmed: saved === null,
      };
    }
  }
  return { updated, skipped, remaining: [], error: null, lost: null, unconfirmed: false };
}

/**
 * Whether a finding shows this status decision: its status, and the note the decision left at
 * `since` or later. An older identical note belongs to another review.
 */
export function reviewRecorded(
  finding: { status: string; comments: readonly { body: { text: string }; created_at: string }[] },
  status: string,
  reason: string,
  since: string
): boolean {
  return (
    finding.status === status &&
    finding.comments.some(
      (note) =>
        note.body.text === `${status} - ${reason}` &&
        Date.parse(note.created_at) >= Date.parse(since)
    )
  );
}

/** What the desk says about a batch: the count saved, then anything that was not. */
export function bulkMessage(outcome: BulkOutcome): string {
  const { updated, skipped, remaining, error, unconfirmed } = outcome;
  const left = remaining.length;
  const total = updated + skipped + left;
  const count = error === null ? `${updated}` : `${updated} of ${total}`;
  const noun = (error === null ? updated : total) === 1 ? 'finding' : 'findings';
  const saved =
    `Updated ${count} ${noun}` +
    (skipped > 0 ? `; ${skipped} skipped after concurrent change.` : '.');
  if (error === null) return saved;
  if (unconfirmed) {
    const unsent = left - 1;
    const rest =
      unsent === 0 ? '' : ` and ${unsent} ${unsent === 1 ? 'was not saved' : 'were not saved'}`;
    return `${saved} 1 could not be confirmed${rest}. ${errorSentence(error)} A saved decision is not sent twice.`;
  }
  return `${saved} ${left} ${left === 1 ? 'was not saved and stays' : 'were not saved and stay'} selected. ${errorSentence(error)}`;
}
