// Retrohunts as capabilities: start one from a saved rule (its current version or an earlier one)
// or an unsaved draft, over at most 92 days of stored events; read one with its matches; list
// recent ones; and open a case from a match, which is a person's explicit act (triage). A hunt
// itself never raises an alert or opens a case (detect/hunt.ts runs it as a job).
//
// The document a hunt ran, its title, a match's identity, summary and evidence came from a
// person, a file or an event, so they leave as untrusted text.

import {
  PanoptesError,
  HUNT_STATES,
  activityEventFromRow,
  activityEventSchema,
  SEVERITIES,
  type Severity,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
  validateRuleDocument,
} from '@panoptes/core';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  type HandlerCtx,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import { compileRule } from './detect/language.js';
import { HUNT_KEEP_DAYS, HUNT_ROW_CAP, HUNT_STATEMENT_TIMEOUT_MS } from './detect/hunt.js';
import { allDetections } from './detect/registry.js';
import { knownListNames } from './detect/store.js';
import { HUNT_RANGE_MAX_DAYS, isoTimeSchema } from './events.js';
import { retentionWarning } from './reports-retention.js';
import { enqueueJob } from './jobs.js';

/** The job that runs one hunt. Payload: { hunt }. */
export const HUNTS_RUN = 'hunts.run';

const DAY_MS = 86_400_000;

function actorOf(ctx: HandlerCtx): { kind: 'account' | 'token' | 'system'; id: string | null } {
  return ctx.actor.kind === 'system'
    ? { kind: 'system', id: null }
    : { kind: ctx.actor.kind, id: ctx.actor.id };
}

export const huntsStart = defineCapability({
  name: 'hunts.start',
  title: 'Start a retrohunt',
  description:
    'Runs a rule over a past range of stored events (at most 92 days) as a job: a saved or ' +
    'built-in rule by key (its current version, or the version given), or an unsaved draft ' +
    'document. It never raises an alert or opens a case; it stores what matched, and states the ' +
    'row cap and statement timeout when hit. Returns the hunt and its job.',
  scope: 'triage',
  write: true,
  input: z
    .strictObject({
      key: z
        .string()
        .regex(/^[a-z_]{1,60}$/)
        .optional(),
      version: z.int().min(1).max(2_147_483_647).optional(),
      document: z.record(z.string(), z.unknown()).optional(),
      since: isoTimeSchema,
      until: isoTimeSchema,
    })
    .refine(
      (input) => (input.key === undefined) !== (input.document === undefined),
      'give a key or a document'
    )
    .refine(
      (input) =>
        input.until.getTime() > input.since.getTime() &&
        input.until.getTime() - input.since.getTime() <= HUNT_RANGE_MAX_DAYS * DAY_MS,
      'until must come after since, by at most 92 days'
    ),
  output: z.object({ id: z.guid(), job_id: z.guid(), state: z.enum(HUNT_STATES) }),
  async handler(ctx, input) {
    const { db } = ctx;
    let document: unknown = input.document;
    let version: number | null = null;
    if (input.key !== undefined) {
      const rule = (await allDetections(db, await knownListNames(db))).find(
        (candidate) => candidate.key === input.key
      );
      if (rule === undefined) throw new PanoptesError('not_found', 'no detection has this key');
      if (!('document' in rule)) {
        throw new PanoptesError(
          'conflict',
          'a detection written in code is re-run by detections.run, not hunted'
        );
      }
      const rows = await db`
        select v.version, v.document from detection_versions v
        join detections d on d.id = v.detection_id
        where d.key = ${input.key} and v.version = coalesce(${input.version ?? null}::int, d.version)`;
      const stored = z
        .object({ version: z.number(), document: z.unknown() })
        .optional()
        .parse(rows[0]);
      if (stored === undefined && input.version !== undefined) {
        throw new PanoptesError('not_found', 'this detection has no such version');
      }
      // A built-in rule not yet synced to the database hunts with its file's document.
      document = stored?.document ?? rule.document;
      version = stored?.version ?? null;
    }
    const validated = validateRuleDocument(document);
    const compiled = validated.ok
      ? compileRule(validated.document, { knownLists: await knownListNames(db) })
      : undefined;
    if (!validated.ok || compiled?.ok !== true) {
      throw new PanoptesError(
        'invalid_input',
        'the rule is not valid; detections.validate says why'
      );
    }
    const by = actorOf(ctx);
    const inserted = await db<{ id: string }[]>`
      insert into hunts (detection_key, rule_version, document, since, until, state,
                         started_by_kind, started_by_id, created_at)
      values (${input.key ?? null}, ${version}, ${db.json(validated.document)}, ${input.since},
              ${input.until}, 'queued', ${by.kind}, ${by.id}, ${ctx.now()})
      returning id`;
    const id = inserted[0]?.id;
    if (id === undefined) throw new Error('the hunt was not written');
    // The person was admitted with triage scope above; the job is queued by the platform on their
    // behalf (queueing needs run), and this call's audit row names who asked.
    const job = await enqueueJob(
      { db, actor: { kind: 'system' }, now: ctx.now() },
      {
        kind: HUNTS_RUN,
        payload: { hunt: id },
        dedupe_key: `${HUNTS_RUN}:${id}`,
        max_attempts: 1,
        lease_seconds: 900,
      }
    );
    return { id, job_id: job.id, state: 'queued' as const };
  },
});

const huntRowSchema = z.object({
  id: z.guid(),
  detection_key: z.string().nullable(),
  rule_version: z.number().nullable(),
  document: z.record(z.string(), z.unknown()),
  since: z.date(),
  until: z.date(),
  state: z.enum(HUNT_STATES),
  created_at: z.date(),
  finished_at: z.date().nullable(),
  result: z.record(z.string(), z.unknown()).nullable(),
});

const matchRowSchema = z.object({
  id: z.guid(),
  identity_key: z.string().nullable(),
  network: z.string().nullable(),
  event_count: z.number(),
  first_at: z.date(),
  last_at: z.date(),
  sample_event_ids: z.array(z.string()),
  severity: z.enum(SEVERITIES),
  summary: z.string().nullable(),
  evidence: z.record(z.string(), z.unknown()),
  case_id: z.guid().nullable(),
});

const huntOutputSchema = z.object({
  id: z.guid(),
  detection_key: z.string().nullable(),
  rule_version: z.int().nullable(),
  title: untrustedTextSchema,
  since: z.date(),
  until: z.date(),
  state: z.enum(HUNT_STATES),
  created_at: z.date(),
  finished_at: z.date().nullable(),
  /** Events read, the bounds hit, and how many events lacked address data (null: not asked). */
  result: z.record(z.string(), z.unknown()).nullable(),
});

function titleOf(document: Record<string, unknown>): string {
  return typeof document.title === 'string' ? document.title : '';
}

function huntOut(row: z.infer<typeof huntRowSchema>) {
  return {
    id: row.id,
    detection_key: row.detection_key,
    rule_version: row.rule_version,
    title: untrusted(titleOf(row.document)),
    since: row.since,
    until: row.until,
    state: row.state,
    created_at: row.created_at,
    finished_at: row.finished_at,
    result: row.result,
  };
}

export const huntsGet = defineCapability({
  name: 'hunts.get',
  title: 'Get a retrohunt',
  description:
    'Reads one hunt: the rule it ran (its document as untrusted text), the range, its state, its ' +
    'result (events read, whether the row cap or statement timeout was hit, events with no ' +
    'address data) and every match: subject, event count, first and last time, up to ten sample ' +
    'event ids, summary and evidence, and the case opened from it. With match_id, also that ' +
    `match's sample events in full. Hunts are kept ${HUNT_KEEP_DAYS} days.`,
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ id: z.guid(), match_id: z.guid().optional() }),
  output: huntOutputSchema.extend({
    retention_warning: z.string().nullable(),
    document: untrustedTextSchema,
    /** The sample events of the match asked for (match_id), in full; empty otherwise. */
    samples: z.array(activityEventSchema),
    bounds: z.object({ row_cap: z.int(), statement_timeout_ms: z.int(), range_days: z.int() }),
    matches: z.array(
      z.object({
        id: z.guid(),
        identity: untrustedTextSchema.nullable(),
        network: z.string().nullable(),
        events: z.int(),
        first_at: z.date(),
        last_at: z.date(),
        sample_event_ids: z.array(z.string()),
        severity: z.enum(SEVERITIES),
        summary: untrustedTextSchema.nullable(),
        evidence: untrustedTextSchema,
        case_id: z.guid().nullable(),
      })
    ),
  }),
  async handler(ctx, input) {
    const rows = await ctx.db`select * from hunts where id = ${input.id}`;
    const row = huntRowSchema.optional().parse(rows[0]);
    if (row === undefined) throw new PanoptesError('not_found', 'no hunt has this id');
    const matches = (
      await ctx.db`
        select id, identity_key, network, event_count, first_at, last_at,
               sample_event_ids::text[] as sample_event_ids, severity, summary, evidence, case_id
        from hunt_matches where hunt_id = ${input.id} order by first_at, network nulls last`
    ).map((match) => matchRowSchema.parse(match));
    const asked = matches.find((match) => match.id === input.match_id);
    if (input.match_id !== undefined && asked === undefined) {
      throw new PanoptesError('not_found', 'no such match in this hunt');
    }
    const samples =
      asked === undefined
        ? []
        : (
            await ctx.db`
              select ${ctx.db(Object.keys(activityEventSchema.shape))} from events
              where id = any(${asked.sample_event_ids}::bigint[]) order by id`
          ).map((event) => activityEventFromRow(event));
    return {
      ...huntOut(row),
      retention_warning: retentionWarning(row.since, row.finished_at ?? ctx.now()),
      document: untrustedJson(row.document),
      samples,
      bounds: {
        row_cap: HUNT_ROW_CAP,
        statement_timeout_ms: HUNT_STATEMENT_TIMEOUT_MS,
        range_days: HUNT_RANGE_MAX_DAYS,
      },
      matches: matches.map((match) => ({
        id: match.id,
        identity: match.identity_key === null ? null : untrusted(match.identity_key),
        network: match.network,
        events: match.event_count,
        first_at: match.first_at,
        last_at: match.last_at,
        sample_event_ids: match.sample_event_ids,
        severity: match.severity,
        summary: match.summary === null ? null : untrusted(match.summary),
        evidence: untrustedJson(match.evidence),
        case_id: match.case_id,
      })),
    };
  },
});

const huntsCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const huntsList = defineCapability({
  name: 'hunts.list',
  title: 'List retrohunts',
  description:
    'Lists hunts, newest first, a page at a time: the rule (key and version, or a draft), its ' +
    `title, the range, state, result and how many match groups it stored. Kept ${HUNT_KEEP_DAYS} days.`,
  scope: 'read',
  write: false,
  input: z.strictObject({
    limit: pageLimitSchema,
    cursor: huntsCursorSchema.optional(),
  }),
  output: pageSchema(huntOutputSchema.extend({ matches: z.int() })),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select h.*, (select count(*)::int from hunt_matches m where m.hunt_id = h.id) as matches,
             to_char(h.created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as created_at_cursor
      from hunts h
      ${
        input.cursor === undefined
          ? db``
          : db`where (h.created_at, h.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
      }
      order by h.created_at desc, h.id desc
      limit ${input.limit + 1}`;
    return pageFrom(
      rows,
      input.limit,
      (row) => ({
        ...huntOut(huntRowSchema.parse(row)),
        matches: z.object({ matches: z.number() }).parse(row).matches,
      }),
      (row) => {
        const keys = z.object({ id: z.guid(), created_at_cursor: z.string() }).parse(row);
        return [keys.created_at_cursor, keys.id];
      }
    );
  },
});

export const huntsOpenCase = defineCapability({
  name: 'hunts.open_case',
  title: 'Open a case from a hunt match',
  description:
    'Opens a case about one match of a hunt: titled for the rule, about its identity or network, ' +
    'at its severity, and queued for analysis. A match opens one case; opening it again is a ' +
    'conflict. Returns the case.',
  scope: 'triage',
  write: true,
  input: z.strictObject({ hunt_id: z.guid(), match_id: z.guid() }),
  output: z.object({ case_id: z.guid() }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select m.identity_key, m.network, m.severity, m.last_at, m.case_id, h.document
      from hunt_matches m join hunts h on h.id = m.hunt_id
      where m.id = ${input.match_id} and m.hunt_id = ${input.hunt_id}
      for update of m`;
    const match = z
      .object({
        identity_key: z.string().nullable(),
        network: z.string().nullable(),
        severity: z.enum(SEVERITIES),
        last_at: z.date(),
        case_id: z.guid().nullable(),
        document: z.record(z.string(), z.unknown()),
      })
      .optional()
      .parse(rows[0]);
    if (match === undefined) throw new PanoptesError('not_found', 'no such match in this hunt');
    if (match.case_id !== null)
      throw new PanoptesError('conflict', 'this match already has a case');
    const by = actorOf(ctx);
    const severity: Severity = match.severity;
    const opened = await db<{ id: string }[]>`
      insert into cases (title, status, verdict, written_by_kind, written_by_id, opened_at,
                         severity, identity_keys, network_keys, last_alert_at, updated_at)
      values (${titleOf(match.document).slice(0, 300) || 'Retrohunt match'}, 'open',
              'undetermined', ${by.kind}, ${by.id}, ${ctx.now()}, ${severity},
              ${match.identity_key === null ? [] : [match.identity_key]}::text[],
              ${match.network === null ? [] : [match.network]}::text[], ${match.last_at},
              ${ctx.now()})
      returning id`;
    const caseId = opened[0]?.id;
    if (caseId === undefined) throw new Error('the case was not written');
    await db`update hunt_matches set case_id = ${caseId} where id = ${input.match_id}`;
    await db`
      insert into analysis_items (kind, subject_id, priority, created_at)
      values ('case', ${caseId}, ${SEVERITIES.indexOf(severity)}, ${ctx.now()})
      on conflict (kind, subject_id) where state in ('queued', 'claimed') do nothing`;
    return { case_id: caseId };
  },
});
