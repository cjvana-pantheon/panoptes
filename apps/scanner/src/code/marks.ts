// Marks a repository writes in its own code to record a reviewed hit: `nosemgrep` or `noopengrep`
// in a comment (//, /*, {/*, #, -- or <!--), then `:`, the rule ids it is about (separated by commas
// or spaces), then ` -- ` and the reason. A mark applies to the line it is on, or, when it stands
// alone in a comment, to the line below. opengrep runs with --disable-nosem, so it reports the hit
// anyway; the scan reads the mark and files the hit as suppressed with the reason, never drops it.
// A mark suppresses a hit only when it names one of the rule's ids (the platform's own, with or
// without its namespace, or an id the rule maps, such as an Aikido rule id) and gives a reason.
// The reason is the repository's text: bounded, made storable and kept as outside text.

import { storableText } from '@panoptes/capabilities';

/** The longest reason kept from a mark. */
export const MARK_REASON_MAX = 500;

export interface Mark {
  /** The rule ids the mark names; empty when it names none. */
  ids: string[];
  /** The text after ` -- `, or null when there is none. */
  reason: string | null;
}

const MARK = /(\/\/|\/\*|#|--|<!--)\s*no(?:sem|open)grep\b(.*)$/;
const RULE_ID = /^[A-Za-z0-9_.:/@+#~=-]{1,200}$/;

/** The line with control characters turned to spaces, made storable and cut to MARK_REASON_MAX. */
function reasonText(text: string): string | null {
  const plain = [...text].map((char) => (char.charCodeAt(0) < 32 ? ' ' : char)).join('');
  const trimmed = plain.replace(/\s+/g, ' ').trim();
  if (trimmed === '') return null;
  return storableText([...trimmed].slice(0, MARK_REASON_MAX).join(''));
}

/** The mark on one line, and whether the comment holding it is all the line holds. */
function markOn(text: string): { mark: Mark; alone: boolean } | undefined {
  // `.*$` matches only after the last character that `.` does not match, so the search starts at the
  // comment sign (at most 4 characters) that can stand before it. From an earlier start each mark on
  // the line would read on to that character in vain.
  const ends = ['\n', '\r', '\u2028', '\u2029'].map((end) => text.lastIndexOf(end));
  const start = Math.max(text.slice(0, Math.max(...ends) + 1).trimEnd().length - 4, 0);
  const found = MARK.exec(text.slice(start));
  if (found?.[2] === undefined) return undefined;
  const before = text.slice(0, start + found.index).trim();
  const alone = before === '' || before === '{';
  // The rest of the comment, without the closing of a block, JSX or HTML comment (linear O(n)).
  let rest = found[2].trimEnd();
  if (rest.endsWith('-->')) {
    rest = rest.slice(0, -3).trimEnd();
  } else if (rest.endsWith('*/}')) {
    rest = rest.slice(0, -3).trimEnd();
  } else if (rest.endsWith('}')) {
    const withoutBrace = rest.slice(0, -1).trimEnd();
    if (withoutBrace.endsWith('*/')) rest = withoutBrace.slice(0, -2).trimEnd();
  } else if (rest.endsWith('*/')) {
    rest = rest.slice(0, -2).trimEnd();
  }
  let ids: string[] = [];
  rest = rest.trimStart();
  if (rest.startsWith(':')) {
    const body = rest.slice(1);
    const split = body.search(/\s--(\s|$)/);
    const idText = split < 0 ? body : body.slice(0, split);
    ids = idText.split(/[\s,]+/).filter((id) => RULE_ID.test(id));
    rest = split < 0 ? '' : body.slice(split).replace(/^\s--/, '');
  } else {
    const split = rest.search(/(^|\s)--(\s|$)/);
    rest = split < 0 ? '' : rest.slice(split).replace(/^\s?--/, '');
  }
  return { mark: { ids, reason: reasonText(rest) }, alone };
}

/**
 * The mark that applies to a hit starting on `line` (1-based) of a file's `lines`: one on that line,
 * else one alone on the line above. Undefined when there is none.
 */
export function markFor(lines: readonly string[], line: number): Mark | undefined {
  const own = lines[line - 1];
  const here = own === undefined ? undefined : markOn(own);
  if (here !== undefined) return here.mark;
  const previous = lines[line - 2];
  const above = previous === undefined ? undefined : markOn(previous);
  return above?.alone === true ? above.mark : undefined;
}

export type MarkJudgement =
  { outcome: 'suppressed'; reason: string } | { outcome: 'none' | 'other_rule' | 'no_reason' };

/** What a mark does to a hit of a rule known by `ruleIds`. */
export function judgeMark(mark: Mark | undefined, ruleIds: readonly string[]): MarkJudgement {
  if (mark === undefined) return { outcome: 'none' };
  if (!mark.ids.some((id) => ruleIds.includes(id))) return { outcome: 'other_rule' };
  if (mark.reason === null) return { outcome: 'no_reason' };
  return { outcome: 'suppressed', reason: mark.reason };
}

/**
 * What the marks on each line of a finding that covers several lines do to it: suppressed only when
 * every line is, with the distinct reasons joined; otherwise a mark without a reason is reported as
 * such, and anything else suppresses nothing.
 */
export function judgeMarks(
  marks: readonly (Mark | undefined)[],
  ruleIds: readonly string[]
): MarkJudgement {
  const judged = marks.map((mark) => judgeMark(mark, ruleIds));
  const reasons: string[] = [];
  for (const one of judged) {
    if (one.outcome !== 'suppressed') {
      return judged.some((other) => other.outcome === 'no_reason')
        ? { outcome: 'no_reason' }
        : { outcome: one.outcome === 'other_rule' ? 'other_rule' : 'none' };
    }
    if (!reasons.includes(one.reason)) reasons.push(one.reason);
  }
  if (reasons.length === 0) return { outcome: 'none' };
  return {
    outcome: 'suppressed',
    reason: [...reasons.join('; ')].slice(0, MARK_REASON_MAX).join(''),
  };
}
