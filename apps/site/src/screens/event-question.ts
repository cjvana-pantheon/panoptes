import type { EventAction, EventOutcome } from '@panoptes/core';
import { HUNT_BUCKETS, type HuntGroup } from '../enums.js';
import { localInputValue } from '../format.js';

// Only these editable fields can change. Source, actor kind and row limit
// stay as the reader set them, including any narrower scope.
interface Fields {
  since: string;
  until: string;
  action: EventAction | '';
  outcome: EventOutcome | '';
  groups: HuntGroup[];
  bucket: (typeof HUNT_BUCKETS)[number] | '';
}
type Suggestion = { ok: true; fields: Fields } | { ok: false; message: string };
const actions = new Map<string, Fields['action']>([
  ['events', ''],
  ['all events', ''],
  ['sign-ins', 'sign_in'],
  ['sign ins', 'sign_in'],
  ['sign-outs', 'sign_out'],
  ['sign outs', 'sign_out'],
  ['exports', 'export'],
  ['reads', 'read'],
  ['bulk reads', 'bulk_read'],
  ['deletions', 'delete'],
  ['role changes', 'role_change'],
  ['account creations', 'account_created'],
  ['provider changes', 'provider_change'],
]);
const groups = new Map<string, HuntGroup>([
  ['actor', 'actor_id'],
  ['actor id', 'actor_id'],
  ['actor kind', 'actor_kind'],
  ['action', 'action'],
  ['source', 'source'],
  ['country', 'country'],
  ['outcome', 'outcome'],
  ['project', 'project_id'],
  ['organization', 'org_id'],
  ['target kind', 'target_kind'],
]);

const outcomes = new Map<string, EventOutcome>([
  ['failed', 'failure'],
  ['successful', 'success'],
  ['denied', 'denied'],
]);
const minute = 60_000;
const maxSpan = 92 * 1440;
const syntax =
  /^(?:show|count) (?:(failed|denied|successful) )?([a-z -]+?) by ([a-z ]+?) (?:over|in) the (?:past|last) (-?[0-9]+) (minute|hour|day)s?\??$/;

function refusal(message: string): Suggestion {
  return { ok: false, message };
}

/** Match the entire question locally. Never pass through unrecognized words. */
export function draftFromQuestion(text: string, now: Date = new Date()): Suggestion {
  if (text.length > 160) return refusal('Shorten the question to 160 characters or fewer.');
  if (!text.trim()) return refusal('Enter a question or choose an example.');
  const match = syntax.exec(text.trim().toLowerCase().replace(/\s+/g, ' '));
  if (!match)
    return refusal('Use one event type, one grouping and a time range. Try one of the examples.');
  const [, qualifier, subject, dimension, amount, unit] = match;
  const action = actions.get(subject ?? '');
  if (action === undefined)
    return refusal('Choose one event type, such as sign-ins, exports, reads or all events.');
  const group = groups.get(dimension ?? '');
  const bucket = HUNT_BUCKETS.find((value) => value === dimension) ?? '';
  if (!group && !bucket)
    return refusal('Group by one field, such as actor or country, or by minute, hour or day.');
  const width = Number(amount) * (unit === 'day' ? 1440 : unit === 'hour' ? 60 : 1);
  if (!Number.isSafeInteger(width) || width < 1 || width > maxSpan)
    return refusal('Use a whole number of minutes, hours or days from 1 minute to 92 days.');

  // The API uses an exclusive end. Include the current minute while keeping
  // the span exact, even at the upper limit or over a clock change.
  const end = (Math.floor(now.getTime() / minute) + 1) * minute;
  const start = end - width * minute;
  const since = localInputValue(new Date(start));
  const until = localInputValue(new Date(end));
  if (Date.parse(since) !== start || Date.parse(until) !== end)
    return refusal(
      'This time range cannot be shown exactly in local time. Set From and Until manually.'
    );
  const outcome = outcomes.get(qualifier ?? '') ?? '';
  return {
    ok: true,
    fields: {
      since,
      until,
      action: action === 'sign_in' && outcome === 'failure' ? 'sign_in_failed' : action,
      outcome,
      groups: group ? [group] : [],
      bucket,
    },
  };
}
