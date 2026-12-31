// Activity events: ingesting them from collectors, searching them, and hunting over them with a
// structured query. Direct writes are append-only. Narrow database functions manage address
// minimization, enrichment and retention of events outside the search window.

import {
  PanoptesError,
  telemetrySource,
  COUNTRY_CODE_PATTERN,
  EVENT_ACTIONS,
  EVENT_ACTOR_KINDS,
  EVENT_OUTCOMES,
  PROVIDER_SOURCE_PATTERN,
  type EventInput,
  activityEventFromRow,
  activityEventSchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  cursorBigintPart,
  cursorSchema,
  cursorTimePart,
  defineCapability,
  identifierSchema,
  jsonObjectSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { retentionWarning } from './reports-retention.js';
import { isAddress, isAddressOrBlock } from './detect/net.js';

/** The most events one ingest takes. */
export const INGEST_BATCH_MAX = 1_000;

/** The longest a source's own detail may be, as JSON text. */
export const EVENT_DETAIL_MAX_CHARACTERS = 4_000;

/**
 * A source name: 1 to 100 lower-case letters, digits, `.`, `_` and `-`, starting with a letter or
 * digit. It holds no `:`, so `<source>:<event id>`, the stored ingest key, names one event.
 */
export const SOURCE_PATTERN = /^[a-z0-9][a-z0-9._-]{0,99}$/;

const sourceSchema = z.string().regex(SOURCE_PATTERN);

/** An event id at its source: an identifier of at most 190 characters. */
const eventIdSchema = identifierSchema.max(190);

const TIME_RANGE_MESSAGE = 'the time must fall in the years 1 to 9999 UTC';

/** ISO 8601 text with a Z or an offset, read as a Date in the years 1 to 9999 UTC. */
export const isoTimeSchema = z.iso.datetime({ offset: true }).transform((text, ctx) => {
  const time = new Date(text);
  const year = time.getUTCFullYear();
  if (Number.isNaN(time.getTime()) || year < 1 || year > 9999) {
    ctx.issues.push({ code: 'custom', message: TIME_RANGE_MESSAGE, input: text });
    return z.NEVER;
  }
  return time;
});

const addressSchema = z.string().refine(isAddress, 'not an IPv4 or IPv6 address');
const blockSchema = z.string().max(49).refine(isAddressOrBlock, 'not an address or a CIDR block');

/** An autonomous system number as events.asn (a PostgreSQL integer) holds it. */
const asnSchema = z.int().min(0).max(2_147_483_647);

const detailSchema = jsonObjectSchema.refine(
  (value) => JSON.stringify(value).length <= EVENT_DETAIL_MAX_CHARACTERS,
  'the detail must be at most 4000 characters of JSON'
);

/** One event as events.ingest takes it: the EventInput shape of @panoptes/core, every field checked. */
export const eventInputSchema = z.strictObject({
  source: sourceSchema,
  event_id: eventIdSchema,
  at: isoTimeSchema,
  actor: z.strictObject({
    kind: z.enum(EVENT_ACTOR_KINDS),
    id: storedTextSchema(1, 300).optional(),
  }),
  action: z.enum(EVENT_ACTIONS),
  outcome: z.enum(EVENT_OUTCOMES).default('success'),
  target: z
    .strictObject({ kind: identifierSchema.max(100), id: storedTextSchema(1, 300).optional() })
    .optional(),
  org_id: z.guid().optional(),
  project_id: z.guid().optional(),
  ip: addressSchema.optional(),
  country: z.string().regex(COUNTRY_CODE_PATTERN).optional(),
  asn: asnSchema.optional(),
  user_agent: storedTextSchema(1, 1_000).optional(),
  detail: detailSchema.optional(),
});

/** Every EventInput (the shape collectors produce) has the shape this schema reads. */
export function asIngestInput(event: EventInput): z.input<typeof eventInputSchema> {
  return event;
}

type ParsedEvent = z.output<typeof eventInputSchema>;

/**
 * The advisory lock every ingest holds for its whole transaction. Ingests take it one at a time,
 * so an event's id is assigned and committed before any later ingest assigns one: ids become
 * visible in order, and the detection job's cursor (the last id it judged) never passes an event
 * that commits later.
 */
export const EVENTS_INGEST_LOCK = 'panoptes.events.ingest';

const EVENT_INSERT_COLUMNS = [
  'at',
  'source',
  'actor_kind',
  'actor_id',
  'action',
  'target_kind',
  'target_id',
  'org_id',
  'project_id',
  'ip',
  'country',
  'asn',
  'user_agent',
  'outcome',
  'attrs',
  'ingest_key',
  'asn_name',
  'address_lists',
  'intel_at',
] as const;

const intelRowSchema = z.object({
  n: z.coerce.number(),
  country: z.string().nullable(),
  asn: z.number().nullable(),
  asn_name: z.string().nullable(),
  lists: z.array(z.string()),
  looked: z.boolean(),
  at: z.date(),
});

/**
 * What each address of a batch matches in the stored address sources (address_intel, 0014), by
 * its place in `ips`: looked up when the event is stored, before its address is ever truncated.
 */
async function addressIntel(
  db: TransactionSql,
  ips: readonly string[]
): Promise<z.infer<typeof intelRowSchema>[]> {
  if (ips.length === 0) return [];
  const rows = await db`
    select a.n, i.country, i.asn, i.asn_name, i.lists, i.looked, now() as at
    from unnest(${[...ips]}::text[]) with ordinality as a(ip, n)
    cross join lateral address_intel(a.ip::inet) i
    order by a.n`;
  return rows.map((row) => intelRowSchema.parse(row));
}

/** What one ingest stored: how many events it was given, added, and already held. */
export interface IngestResult {
  received: number;
  inserted: number;
  duplicates: number;
}

/**
 * Stores `events` in one statement, under EVENTS_INGEST_LOCK, in the caller's transaction. An event
 * whose source and id are already stored, or repeated in the batch, is left as it is.
 */
export async function ingestEvents(
  db: TransactionSql,
  events: readonly ParsedEvent[]
): Promise<IngestResult> {
  await db`select pg_advisory_xact_lock(hashtextextended(${EVENTS_INGEST_LOCK}, 0))`;
  if (events.length === 0) return { received: 0, inserted: 0, duplicates: 0 };
  const ips = [...new Set(events.flatMap((event) => (event.ip === undefined ? [] : [event.ip])))];
  const found = await addressIntel(db, ips);
  const intelOf = new Map(ips.map((ip, index) => [ip, found[index]]));
  const rows = events.map((event) => {
    const intel = event.ip === undefined ? undefined : intelOf.get(event.ip);
    return {
      ...baseRow(event),
      // What the source said wins; the owner's name and the lists come from the lookup.
      country: event.country ?? intel?.country ?? null,
      asn: event.asn ?? intel?.asn ?? null,
      asn_name: intel?.asn_name ?? null,
      address_lists: intel?.lists ?? [],
      intel_at: intel?.looked === true ? intel.at : null,
    };
  });
  const inserted = await db`
    insert into events ${db(rows, EVENT_INSERT_COLUMNS)}
    on conflict (ingest_key) do nothing
    returning id`;
  return {
    received: events.length,
    inserted: inserted.length,
    duplicates: events.length - inserted.length,
  };

  function baseRow(event: ParsedEvent) {
    return {
      at: event.at,
      source: event.source,
      actor_kind: event.actor.kind,
      actor_id: event.actor.id ?? null,
      action: event.action,
      target_kind: event.target?.kind ?? null,
      target_id: event.target?.id ?? null,
      org_id: event.org_id ?? null,
      project_id: event.project_id ?? null,
      ip: event.ip ?? null,
      user_agent: event.user_agent ?? null,
      outcome: event.outcome,
      attrs: db.json(event.detail ?? {}),
      ingest_key: `${event.source}:${event.event_id}`,
    };
  }
}

// External batches cannot assert a managed feed's provenance or contribute
// synthetic review events. Only the internal scoring job records a crossing.
const externalEvent = eventInputSchema.extend({
  source: sourceSchema.refine(
    (source) => source !== 'review' && !PROVIDER_SOURCE_PATTERN.test(source),
    'reserved source'
  ),
  action: eventInputSchema.shape.action.refine(
    (action) => action !== 'risk_score_crossed',
    'reserved review event'
  ),
});

export const eventsIngest = defineCapability({
  name: 'events.ingest',
  title: 'Ingest activity events',
  description:
    'Stores a batch of 1 to 1000 normalised activity events from a collector: source, the event id ' +
    'at that source, time, actor kind and id, action from the closed list, outcome, target, ' +
    'organisation, project, address, country, network number, user agent and the source detail. ' +
    'Idempotent on source and event id: an event already stored is counted, not added. Events are ' +
    'never changed once stored. Managed feeds, otlp.* sources, the review source and risk_score_crossed are reserved.',
  scope: 'run',
  write: true,
  // A batch that added nothing (a collector resending what it sent) writes no audit row; every
  // batch that adds events does, with its arguments summarised once they pass 64,000 characters.
  auditOk: (output) => output.inserted > 0,
  input: z.strictObject({ events: z.array(externalEvent).min(1).max(INGEST_BATCH_MAX) }),
  output: z.object({
    received: z.int().min(0),
    inserted: z.int().min(0),
    duplicates: z.int().min(0),
  }),
  async handler(ctx, input) {
    const collector = ctx.actor.kind === 'token' ? ctx.actor.collector : null;
    if (
      input.events.some((event) =>
        collector ? event.source !== telemetrySource(collector) : event.source.startsWith('otlp.')
      )
    )
      throw new PanoptesError('forbidden', 'Telemetry sources require the assigned collector.');
    const result = await ingestEvents(ctx.db, input.events);
    ctx.track('events_ingested', {
      ...result,
      sources: new Set(input.events.map((event) => event.source)).size,
    });
    return result;
  },
});

const EVENT_COLUMNS = Object.keys(activityEventSchema.shape);

// Events are listed newest first by (at, id); the cursor holds both.
const eventsCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorBigintPart]));

const eventExtrasSchema = z.object({ at_cursor: z.string() });

// The chart and paginated event list must agree, including IP ranges,
// actor IDs containing punctuation, and the exclusive end of the window.
const eventFilter = z.strictObject({
  actor_kind: z.enum(EVENT_ACTOR_KINDS).optional(),
  actor_id: storedTextSchema(1, 300).optional(),
  action: z.array(z.enum(EVENT_ACTIONS)).min(1).max(EVENT_ACTIONS.length).optional(),
  source: sourceSchema.optional(),
  outcome: z.enum(EVENT_OUTCOMES).optional(),
  address: blockSchema.optional(),
  since: isoTimeSchema.optional(),
  until: isoTimeSchema.optional(),
});
function eventPredicate(db: TransactionSql, input: z.output<typeof eventFilter>) {
  return db`true
        ${input.actor_kind === undefined ? db`` : db`and actor_kind = ${input.actor_kind}`}
        ${input.actor_id === undefined ? db`` : db`and actor_id = ${input.actor_id}`}
        ${input.action === undefined ? db`` : db`and action = any(${input.action}::text[])`}
        ${input.source === undefined ? db`` : db`and source = ${input.source}`}
        ${input.outcome === undefined ? db`` : db`and outcome = ${input.outcome}`}
        ${input.address === undefined ? db`` : db`and ip <<= ${input.address}::inet`}
        ${input.since === undefined ? db`` : db`and at >= ${input.since}::timestamptz`}
        ${input.until === undefined ? db`` : db`and at < ${input.until}::timestamptz`}`;
}
const totals = z.object({
  success: z.int().nonnegative(),
  failure: z.int().nonnegative(),
  denied: z.int().nonnegative(),
});
const slot = totals.extend({ since: z.date(), until: z.date() });
const slotRow = totals.extend({
  first: z.int(),
  stop: z.int(),
  step: z.int().positive(),
  bucket: z.int().min(0).max(35),
});
export const eventsVolume = defineCapability({
  name: 'events.volume',
  title: 'Event outcomes over time',
  description:
    'Counts the complete filtered event set across up to 36 consecutive time intervals. Returns counts only. Times are inclusive at the start and exclusive at the end.',
  input: eventFilter,
  scope: 'read',
  write: false,
  output: z.object({ items: z.array(slot).max(36) }),
  async handler({ db }, input) {
    if (input.since && input.until && input.until <= input.since)
      throw new PanoptesError('invalid_input', 'Choose an end after the start.');
    // A single statement pins the extent and counts to the same snapshot.
    // Bound the result independently of data volume. Rounding in UTC also
    // handles dates before epoch and local days with clock changes.
    // Keep sizing materialized. PostgreSQL inlines a CTE that is read once, and would then pick
    // the step again for every event.
    const rows = await db`with selected as not materialized (
    select at,outcome from events where ${eventPredicate(db, input)}
   ), bounds as (
     select floor(extract(epoch from coalesce(${input.since ?? null}::timestamptz,min(at)))/60)::bigint as first,
        coalesce(ceil(extract(epoch from ${input.until ?? null}::timestamptz)/60)::bigint,
            floor(extract(epoch from max(at))/60)::bigint+1) as stop
     from selected
   ), estimate as (
     select *,ceil((stop-first)/36.0)::bigint as needed from bounds
   ), sizing as materialized (
     select first,stop,coalesce((select min(n) from unnest(array[1,2,5,10,15,30,60,120,180,240,360,720,1440,2880,4320,10080,20160,43200,129600,525600]) as choices(n)
       where n>=needed),needed) as step from estimate
   )
   select first::float8,stop::float8,step::float8,
      ((floor(extract(epoch from at)/60)::bigint-first)/step)::int as bucket,
      count(*) filter(where outcome='success')::float8 as success,
      count(*) filter(where outcome='failure')::float8 as failure,
      count(*) filter(where outcome='denied')::float8 as denied
   from selected cross join sizing group by first,stop,step,bucket order by bucket`;
    const points = rows.map((r) => slotRow.parse(r));
    if (!points[0]) return { items: [] };
    const { first, stop, step } = points[0];
    const occupied = new Map(points.map((p) => [p.bucket, p]));
    const size = Math.ceil((stop - first) / step);
    if (size < 1 || size > 36) throw new Error('Unexpected event window.');
    const items = Array.from({ length: size }, (_, i) => {
      const point = occupied.get(i);
      const lo = (first + i * step) * 60000;
      const hi = Math.min(first + (i + 1) * step, stop) * 60000;
      return {
        since: new Date(Math.max(lo, input.since?.valueOf() ?? lo)),
        until: new Date(Math.min(hi, input.until?.valueOf() ?? hi)),
        success: point?.success ?? 0,
        failure: point?.failure ?? 0,
        denied: point?.denied ?? 0,
      };
    });
    return { items };
  },
});

export const eventsSearch = defineCapability({
  name: 'events.search',
  title: 'Search activity events',
  description:
    'Lists activity events, newest first, filtered by actor kind and id, one or more actions, ' +
    'source, outcome, an address or CIDR block the address falls in, and a time range (since ' +
    'inclusive, until exclusive). Actor ids, targets, user agents and source detail are outside ' +
    'text.',
  scope: 'read',
  write: false,
  input: eventFilter.extend({
    limit: pageLimitSchema,
    cursor: eventsCursorSchema.optional(),
  }),
  output: pageSchema(activityEventSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const { cursor } = input;
    const rows = await db`
      select ${db(EVENT_COLUMNS)},
             to_char(at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as at_cursor
      from events
      where ${eventPredicate(db, input)}
        ${
          cursor === undefined
            ? db``
            : db`and (at, id) < (${cursor[0]}::timestamptz, ${cursor[1]}::bigint)`
        }
      order by at desc, id desc
      limit ${input.limit + 1}`;
    const entries = rows.map((row) => ({
      event: activityEventFromRow(row),
      cursor: eventExtrasSchema.parse(row).at_cursor,
    }));
    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.event,
      (entry) => [entry.cursor, entry.event.id]
    );
  },
});

// Hunting: a structured query over events. Every column it can filter or group on is named here,
// with the SQL it reads; nothing a caller sends becomes SQL text, only a bound parameter.

/** The longest time range one hunt may cover. */
export const HUNT_RANGE_MAX_DAYS = 92;
/** The most result rows one hunt returns. */
export const HUNT_ROWS_MAX = 500;

export const HUNT_GROUPS = [
  'action',
  'actor_kind',
  'actor_id',
  'source',
  'outcome',
  'country',
  'asn',
  'network',
  'org_id',
  'project_id',
  'target_kind',
] as const;
type HuntGroup = (typeof HUNT_GROUPS)[number];

const GROUP_SQL: Record<HuntGroup, string> = {
  action: 'action',
  actor_kind: 'actor_kind',
  actor_id: 'actor_id',
  source: 'source',
  outcome: 'outcome',
  country: 'country',
  asn: 'asn',
  // The /24 or /48 prefix, the same key alerts and cases name a network by.
  network: 'network(set_masklen(ip, case when family(ip) = 4 then 24 else 48 end))::text',
  org_id: 'org_id::text',
  project_id: 'project_id::text',
  target_kind: 'target_kind',
};

export const HUNT_BUCKETS = ['minute', 'hour', 'day'] as const;

const huntWhereSchema = z
  .strictObject({
    action: z
      .array(z.enum(EVENT_ACTIONS))
      .min(1)
      .max(EVENT_ACTIONS.length)
      .optional()
      .describe('Keep events whose action is one of these.'),
    actor_kind: z
      .array(z.enum(EVENT_ACTOR_KINDS))
      .min(1)
      .max(EVENT_ACTOR_KINDS.length)
      .optional()
      .describe('Keep events whose actor kind is one of these.'),
    actor_id: z
      .array(storedTextSchema(1, 300))
      .min(1)
      .max(100)
      .optional()
      .describe('Keep events whose actor id is one of these, matched exactly.'),
    source: z.array(sourceSchema).min(1).max(20).optional().describe('Keep these sources.'),
    outcome: z.array(z.enum(EVENT_OUTCOMES)).min(1).max(3).optional().describe('Keep outcomes.'),
    country: z
      .array(z.string().regex(COUNTRY_CODE_PATTERN))
      .min(1)
      .max(50)
      .optional()
      .describe('Keep these two-letter country codes.'),
    asn: z.array(asnSchema).min(1).max(50).optional().describe('Keep these network numbers.'),
    address: blockSchema
      .optional()
      .describe('Keep events whose address is this address or falls in this CIDR block.'),
    org_id: z.array(z.guid()).min(1).max(50).optional().describe('Keep these organisations.'),
    project_id: z.array(z.guid()).min(1).max(50).optional().describe('Keep these projects.'),
    target_kind: z
      .array(identifierSchema.max(100))
      .min(1)
      .max(20)
      .optional()
      .describe('Keep events whose target kind is one of these.'),
  })
  .describe('Filters, all of which an event must pass. Each list matches any of its values.');

const huntInputSchema = z.strictObject({
  since: isoTimeSchema.describe('Start of the time range, inclusive, ISO 8601.'),
  until: isoTimeSchema.describe('End of the time range, exclusive, ISO 8601; at most 92 days on.'),
  where: huntWhereSchema.default({}),
  group_by: z
    .array(z.enum(HUNT_GROUPS))
    .max(4)
    .default([])
    .describe(
      'Columns to count by, at most 4. network is the /24 or /48 prefix of the address. With ' +
        'none, one row counts every event that passed the filters.'
    ),
  bucket: z
    .enum(HUNT_BUCKETS)
    .optional()
    .describe('Also count per time bucket of this size (UTC), oldest first.'),
  limit: z
    .int()
    .min(1)
    .max(HUNT_ROWS_MAX)
    .default(100)
    .describe('Most rows returned; rows are ordered by bucket, then count, highest first.'),
});

type HuntInput = z.output<typeof huntInputSchema>;

/** A hunt as SQL text with numbered parameters, built only from the names above. */
export function huntSql(input: HuntInput): { sql: string; params: (string | number | string[])[] } {
  const params: (string | number | string[])[] = [];
  const bind = (value: string | number | string[]): string => {
    params.push(value);
    return `$${params.length}`;
  };
  const where = [
    `at >= ${bind(input.since.toISOString())}::timestamptz`,
    `at < ${bind(input.until.toISOString())}::timestamptz`,
  ];
  const w = input.where;
  const list = (column: string, values: readonly string[] | undefined, type: string): void => {
    if (values !== undefined) where.push(`${column} = any(${bind([...values])}::${type}[])`);
  };
  list('action', w.action, 'text');
  list('actor_kind', w.actor_kind, 'text');
  list('actor_id', w.actor_id, 'text');
  list('source', w.source, 'text');
  list('outcome', w.outcome, 'text');
  list('country', w.country, 'text');
  list('asn', w.asn?.map(String), 'int');
  list('org_id', w.org_id, 'uuid');
  list('project_id', w.project_id, 'uuid');
  list('target_kind', w.target_kind, 'text');
  if (w.address !== undefined) where.push(`ip <<= ${bind(w.address)}::inet`);
  const groups = [...new Set(input.group_by)];
  const selected = groups.map((group) => `${GROUP_SQL[group]} as "${group}"`);
  const grouped = groups.map((group) => GROUP_SQL[group]);
  if (input.bucket !== undefined) {
    selected.push(`date_trunc('${input.bucket}', at at time zone 'UTC') as "bucket"`);
    grouped.push(`date_trunc('${input.bucket}', at at time zone 'UTC')`);
  }
  selected.push('count(*)::int as "count"');
  const order = input.bucket === undefined ? 'count(*) desc' : '"bucket", count(*) desc';
  const sql =
    `select ${selected.join(', ')} from events where ${where.join(' and ')}` +
    (grouped.length === 0 ? '' : ` group by ${grouped.join(', ')}`) +
    ` order by ${order}` +
    (grouped.length === 0 ? '' : `, ${grouped.map((_, index) => String(index + 1)).join(', ')}`) +
    ` limit ${bind(input.limit + 1)}`;
  return { sql, params };
}

const groupValueSchema = z.union([untrustedTextSchema, z.string(), z.number(), z.null()]);

const huntRowSchema = z.object({
  group: z.record(z.string(), groupValueSchema),
  bucket: z.date().nullable(),
  count: z.int().min(0),
});

export const eventsHunt = defineCapability({
  name: 'events.hunt',
  title: 'Hunt over activity events',
  description:
    'Runs a read-only structured query over events and returns the rows with the exact query that ' +
    'ran (its SQL and parameters). Give since and until (at most 92 days apart), optional filters ' +
    'in where, up to 4 group_by columns, an optional time bucket (minute, hour, day) and a row ' +
    'limit up to 500. Each row has the group values, the bucket and a count. Turn a question in ' +
    'plain English into these fields yourself; actor ids in rows are outside text.',
  scope: 'read',
  write: false,
  input: huntInputSchema.refine(
    (input) =>
      input.until.getTime() > input.since.getTime() &&
      input.until.getTime() - input.since.getTime() <= HUNT_RANGE_MAX_DAYS * 86_400_000,
    'until must come after since, by at most 92 days'
  ),
  output: z.object({
    query: z.object({
      since: z.date(),
      until: z.date(),
      where: z.record(z.string(), z.unknown()),
      group_by: z.array(z.enum(HUNT_GROUPS)),
      bucket: z.enum(HUNT_BUCKETS).nullable(),
      limit: z.int(),
      sql: z.string(),
      params: z.array(z.union([z.string(), z.number(), z.array(z.string())])),
    }),
    retention_warning: z.string().nullable(),
    rows: z.array(huntRowSchema),
    truncated: z.boolean(),
  }),
  async handler(ctx, input) {
    const { sql, params } = huntSql(input);
    const rows = await ctx.db.unsafe(sql, params);
    const groups = [...new Set(input.group_by)];
    const parsed = rows.slice(0, input.limit).map((row) => {
      const values = new Map<string, unknown>(Object.entries(row));
      const group: Record<string, z.infer<typeof groupValueSchema>> = {};
      for (const name of groups) {
        // Every grouped column is selected as text (asn as an integer), so anything else is null.
        const value = values.get(name);
        if (typeof value === 'number') group[name] = value;
        else if (typeof value !== 'string') group[name] = null;
        else group[name] = name === 'actor_id' ? untrusted(value) : value;
      }
      const bucket = values.get('bucket');
      return {
        group,
        bucket: bucket instanceof Date ? bucket : null,
        count: Number(values.get('count')),
      };
    });
    return {
      query: {
        since: input.since,
        until: input.until,
        where: input.where,
        group_by: groups,
        bucket: input.bucket ?? null,
        limit: input.limit,
        sql,
        params,
      },
      retention_warning: retentionWarning(input.since, ctx.now()),
      rows: parsed,
      truncated: rows.length > input.limit,
    };
  },
});
