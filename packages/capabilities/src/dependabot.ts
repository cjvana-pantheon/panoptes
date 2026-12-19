import { DEPENDABOT_STATES, PanoptesError, TABLE_RECORDS } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  cursorBigintPart,
  cursorSchema,
  cursorTimePart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';

const record = TABLE_RECORDS.dependabot_alerts;
const source = record.row.shape.source;
const state = z.enum(DEPENDABOT_STATES);
const count = z.int().nonnegative();
const counts = z.object({
  total: count,
  open: count,
  fixed: count,
  dismissed: count,
  auto_dismissed: count,
  missing: count,
});

// Each successful snapshot observes every present alert. Keep the stored
// timestamp frozen on absence and leave human review revisions untouched.
function observedAt(db: TransactionSql) {
  return db`case when a.missing then a.last_seen_at
    else greatest(a.last_seen_at,p.collected_through) end`;
}

export function findingObservation(db: TransactionSql) {
  return db`left join (
    select a.finding_id,${observedAt(db)} as seen_at
    from dependabot_alerts a join provider_feeds p using(source)
    where a.finding_id is not null
  ) observation on observation.finding_id=f.id`;
}

const lastSuccess = z.date().nullable();

export const dependabotList = defineCapability({
  name: 'dependabot.list',
  title: 'List saved Dependabot alerts',
  description:
    'Reads one repository feed, newest GitHub update first. Counts include every saved state, regardless of the filter. ' +
    'Missing alerts retain their last known state. A finding links to local work and can have a different status.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    source,
    state: state.optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(
      z.tuple([source, z.union([state, z.literal('all')]), cursorTimePart, cursorBigintPart])
    ).optional(),
  }),
  output: pageSchema(record.schema.omit({ source: true })).extend({
    last_ok_at: lastSuccess,
    counts,
  }),
  async handler({ db }, input) {
    const after = input.cursor;
    const filter = input.state ?? 'all';
    if (after && (after[0] !== input.source || after[1] !== filter))
      throw new PanoptesError('invalid_input', 'Use the cursor with its original feed and filter.');

    const [summary] = await db`select p.last_ok_at,
      count(a.number)::int as total, count(*) filter (where a.state='open')::int as open,
      count(*) filter (where a.state='fixed')::int as fixed,
      count(*) filter (where a.state='dismissed')::int as dismissed,
      count(*) filter (where a.state='auto_dismissed')::int as auto_dismissed,
      count(*) filter (where a.missing)::int as missing
      from provider_feeds p left join dependabot_alerts a using(source)
      where p.source=${input.source} and p.provider='dependabot' and p.current_scope
      group by p.source`;
    if (!summary) throw new PanoptesError('not_found', 'Dependabot feed unavailable.');

    const rows = await db`select a.*,
        ${observedAt(db)} as observed_at,
        to_char(a.updated_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as position_time
      from dependabot_alerts a join provider_feeds p using(source)
      where a.source=${input.source}
      ${input.state ? db`and a.state=${input.state}` : db``}
      ${after ? db`and (a.updated_at,a.number)<(${after[2]}::timestamptz,${after[3]}::bigint)` : db``}
      order by a.updated_at desc,a.number desc limit ${input.limit + 1}`;
    return {
      last_ok_at: lastSuccess.parse(summary.last_ok_at),
      counts: counts.parse(summary),
      ...pageFrom(
        rows,
        input.limit,
        (row) => record.fromRow({ ...row, last_seen_at: z.date().parse(row.observed_at) }),
        (row) => [
          input.source,
          filter,
          z.string().parse(row.position_time),
          String(z.int().parse(row.number)),
        ]
      ),
    };
  },
});
