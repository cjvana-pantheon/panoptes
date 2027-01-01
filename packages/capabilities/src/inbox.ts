import { z } from 'zod';
import {
  PanoptesError,
  INBOX_CHANNELS,
  INBOX_DELIVERY,
  INBOX_LABELS,
  INBOX_TOPICS,
  inboxSummary,
  inboxNoticeSchema,
  inboxTopicSchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import {
  actorAllows,
  type Actor,
  defineCapability,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  pageSchema,
  pageLimitSchema,
  pageFrom,
  CURSOR_TIME_FORMAT,
} from './define.js';

function recipient(actor: Actor) {
  if (!actorAllows(actor, 'read') || actor.kind === 'system')
    throw new PanoptesError('forbidden', 'Inbox access requires a reader account');
  return actor.kind === 'token' ? actor.ownerAccountId : actor.id;
}

const item = inboxNoticeSchema
  .pick({
    id: true,
    kind: true,
    subject_id: true,
    severity: true,
    created_at: true,
    delivery: true,
    retry_at: true,
  })
  .extend({
    context: untrustedTextSchema.nullable(),
    message: z.string(),
    href: z.string(),
    read_at: z.date().nullable(),
  });
const projection = inboxNoticeSchema.extend({
  context: z.string().nullable(),
  read_at: z.date().nullable(),
  stamp: z.string(),
});

const list = defineCapability({
  name: 'notifications.list',
  title: 'Read inbox',
  scope: 'read',
  write: false,
  description:
    'Page through notifications for the current account. The optional context is untrusted text from the linked record.',
  input: z.strictObject({
    unread: z.boolean().default(false),
    kind: z.enum(INBOX_TOPICS).optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, cursorUuidPart])).optional(),
  }),
  output: pageSchema(item),
  async handler({ actor, db }, { unread, kind, limit, cursor }) {
    // Resolve human context on demand. It is never copied to the relay queue.
    const result = await db`
      with selected as (
        select n.*,r.read_at from inbox_recipients r join inbox_notices n on n.id=r.notice_id
        where r.account_id=${recipient(actor)}
          ${unread ? db`and r.read_at is null` : db``}
          ${kind ? db`and n.kind=${kind}` : db``}
          ${cursor ? db`and (n.created_at,n.id)<(${cursor[0]}::timestamptz,${cursor[1]}::uuid)` : db``}
        order by n.created_at desc,n.id desc limit ${limit + 1}
      )
      select s.*,to_char(s.created_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as stamp,
        left(case s.subject
          when 'finding' then (select title from findings where id=s.subject_id)
          when 'case' then (select title from cases where id=s.subject_id)
          when 'alert' then (select d.title from alerts a join detections d on a.detection_id=d.id where a.id=s.subject_id)
          when 'detection' then (select title from edr_detections where id=s.subject_id)
          when 'response' then (select action from response_actions where id=s.subject_id)
          when 'job' then (select kind from jobs where id=s.subject_id)
          when 'provider' then (select p.label from provider_feeds p join inbox_health h
            on h.fingerprint=md5(p.source)::uuid and h.kind='provider' where h.id=s.subject_id)
          when 'log_source' then (select string_agg(h.label,', ' order by h.label) from inbox_health h
            where h.notice_key=s.event_key and h.kind='log_source')
        end,200) as context
      from selected s order by s.created_at desc,s.id desc`;
    return pageFrom(
      result.map((row) => projection.parse(row)),
      limit,
      (row) =>
        item.parse({
          ...row,
          ...inboxSummary(row),
          context: row.context ? untrusted(row.context) : null,
        }),
      (row) => [row.stamp, row.id]
    );
  },
});
const count = defineCapability({
  name: 'notifications.count',
  title: 'Count unread notices',
  scope: 'read',
  write: false,
  description: 'Returns only the current account unread total.',
  input: z.strictObject({}),
  output: z.object({ unread: z.int().nonnegative() }),
  async handler({ actor, db }) {
    const [total] = await db<{ unread: number }[]>`select count(*)::int as unread
      from inbox_recipients where account_id=${recipient(actor)} and read_at is null`;
    return { unread: total?.unread ?? 0 };
  },
});
const mark = defineCapability({
  name: 'notifications.mark_read',
  title: 'Mark inbox items read',
  scope: 'triage',
  write: true,
  description:
    'Acknowledge up to 200 items for the current inbox. Returns how many changed. Requires read and triage.',
  input: z.strictObject({ ids: z.array(z.guid()).min(1).max(200) }),
  output: z.object({ changed: z.int().nonnegative() }),
  async handler({ actor, db, now }, { ids }) {
    const result = await db`update inbox_recipients set read_at=${now()}
       where account_id=${recipient(actor)} and notice_id=any(${ids}::uuid[]) and read_at is null`;
    return { changed: result.count };
  },
});

const settings = z.object({
  topics: z.array(inboxTopicSchema.extend({ label: z.string() })),
  channel: z.enum([...INBOX_CHANNELS, 'stale']),
  checked_at: z.date().nullable(),
  paused_until: z.date().nullable(),
  queued: z.int().nonnegative(),
  failed: z.int().nonnegative(),
  last_test: z.object({ created_at: z.date(), delivery: z.enum(INBOX_DELIVERY) }).nullable(),
});
async function preferences(db: TransactionSql, time: Date) {
  const [state] = await db`select checked_at,
      case when checked_at<${time}::timestamptz-interval '5 minutes' then 'stale' else channel end as channel,
      case when paused_until>${time} then paused_until end as paused_until,
      (select count(*)::int from inbox_notices where delivery in ('queued','posting')) as queued,
      (select count(*)::int from inbox_notices where delivery in ('failed','unknown')
        and created_at>${time}::timestamptz-interval '24 hours') as failed
    from inbox_runtime`;
  const [last] =
    await db`select delivery,created_at from inbox_notices where kind='test' order by created_at desc limit 1`;
  const rows = await db`select * from inbox_topics order by kind`;
  return settings.parse({
    ...state,
    last_test: last ?? null,
    topics: rows.map((raw) => {
      const topic = inboxTopicSchema.parse(raw);
      return { ...topic, label: INBOX_LABELS[topic.kind] };
    }),
  });
}

const get = defineCapability({
  name: 'notifications.settings_get',
  title: 'View team delivery',
  scope: 'read',
  write: false,
  description:
    'Read delivery status and team topic settings. No external destination or message body is included.',
  input: z.strictObject({}),
  output: settings,
  handler: ({ db, now }) => preferences(db, now()),
});
const change = defineCapability({
  name: 'notifications.settings_set',
  title: 'Set team delivery',
  scope: 'admin',
  write: true,
  mcp: false,
  accountOnly: true,
  description:
    'A signed-in administrator can change one topic. Use the current version. Keep at least one topic in the inbox.',
  input: inboxTopicSchema.strict(),
  output: settings,
  async handler({ db, now }, input) {
    // A single lock also protects changes on different rows from disabling the last topic.
    await db`select singleton from inbox_runtime for update`;
    const updated =
      await db`update inbox_topics set inbox=${input.inbox},discord=${input.discord},version=version+1
      where version=${input.version} and kind=${input.kind}`;
    if (updated.count !== 1)
      throw new PanoptesError('conflict', 'The topic changed. Refresh and try again.');
    if (!input.inbox && !(await db`select 1 from inbox_topics where inbox limit 1`).length)
      throw new PanoptesError('invalid_input', 'Keep at least one inbox topic');
    if (!input.discord)
      await db`update inbox_notices set delivery='skipped',retry_at=null where kind=${input.kind} and delivery='queued'`;
    return preferences(db, now());
  },
});
const test = defineCapability({
  name: 'notifications.test',
  title: 'Queue a Discord test',
  scope: 'admin',
  write: true,
  mcp: false,
  accountOnly: true,
  description:
    'A signed-in administrator can request one fixed test per minute. The relay must be configured.',
  input: z.strictObject({}),
  output: z.object({ queued: z.literal(true) }),
  async handler({ db, now }) {
    const time = now();
    const ready = await db`select 1 from inbox_runtime where channel='ready' and
      checked_at>=${time}::timestamptz - interval '5 minutes' for update`;
    if (!ready.length) throw new PanoptesError('conflict', 'Delivery is not ready');
    if (
      (
        await db`select 1 from inbox_notices where kind='test' and created_at>${time}::timestamptz-interval '1 minute' limit 1`
      ).length
    )
      throw new PanoptesError('rate_limited', 'Wait one minute');
    await db`insert into inbox_notices(kind,subject,event_key,created_at,delivery)
      values('test','summary',gen_random_uuid(),${time},'queued')`;
    return { queued: true as const };
  },
});

export const inboxCapabilities = [count, list, mark, get, change, test] as const;
