// Alerts and cases. The detection job writes them (detect/store.ts); these capabilities read them,
// change a case's status, severity and assignee, and add notes. Alerts and cases are read like
// findings: everything that came from an event, and every text a caller wrote, is untrusted.

import {
  ALERT_STATES,
  CASE_STATUSES,
  EVENT_ACTOR_KINDS,
  PanoptesError,
  RUN_FAILURES,
  SEVERITIES,
  activityEventFromRow,
  activityEventSchema,
  alertFromRow,
  alertSchema,
  analysisItemFromRow,
  analysisItemSchema,
  caseFromRow,
  caseNoteFromRow,
  caseNoteSchema,
  caseSchema,
  findingFromRow,
  findingSchema,
  identityFromRow,
  identitySchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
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
  storedTextSchema,
} from './define.js';
import { checkOwner, expectedOwner } from './ticket-owner.js';
import { caseProposals } from './case-context.js';
import { investigationQueue } from './investigator-queue.js';
import { parseIdentityKey } from './detect/engine.js';
import { recomputeRisk } from './detect/risk.js';
import { isoTimeSchema } from './events.js';

const ALERT_COLUMNS = Object.keys(alertSchema.shape).map((column) => `a.${column}`);
const CASE_COLUMNS = Object.keys(caseSchema.shape);

const alertListItemSchema = alertSchema.extend({
  detection: z.string(),
  detection_title: untrustedTextSchema,
});
const ruleFields = z.object({ detection: z.string(), detection_title: z.string() });
function ruleLabel(row: unknown) {
  const { detection, detection_title } = ruleFields.parse(row);
  return { detection, detection_title: untrusted(detection_title) };
}
// Display names belong to signed-in team views. Keep service integrations
// and system readers on account references, including for a single case.
function caseOwner(db: TransactionSql, show: boolean) {
  const name = show
    ? db`(select u.display_name from accounts u where u.id=cases.assignee_account_id and u.disabled_at is null)`
    : db`null::text`;
  return db`${name} as assignee_name,exists(select 1 from accounts u
    where u.id=cases.assignee_account_id and u.disabled_at is not null) as owner_inactive`;
}
const ownerField = z.object({ assignee_name: z.string().nullable(), owner_inactive: z.boolean() });
function ownerLabel(row: unknown) {
  const { assignee_name, owner_inactive } = ownerField.parse(row);
  return {
    owner_inactive,
    assignee_name: assignee_name === null ? null : untrusted(assignee_name),
  };
}

const alertsCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const alertsSearch = defineCapability({
  name: 'alerts.search',
  title: 'Search alerts',
  description:
    'Lists alerts, most recent events first, filtered by rule title or key, state, severity, the ' +
    'identity (actor kind and id) or network they are about, case, and a time range their events ' +
    'fall in. Each alert holds its detection, subject, events, summary and evidence.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    q: storedTextSchema(1, 160).optional(),
    detection: z
      .string()
      .regex(/^[a-z_]{1,60}$/)
      .optional(),
    state: z.enum(ALERT_STATES).optional(),
    severity: z.enum(SEVERITIES).optional(),
    actor_kind: z.enum(EVENT_ACTOR_KINDS).optional(),
    actor_id: storedTextSchema(1, 300).optional(),
    network: z
      .string()
      .regex(/^[0-9a-f.:]{2,45}[/][0-9]{1,3}$/)
      .optional(),
    case_id: z.guid().optional(),
    since: isoTimeSchema.optional(),
    until: isoTimeSchema.optional(),
    limit: pageLimitSchema,
    cursor: alertsCursorSchema.optional(),
  }),
  output: pageSchema(alertListItemSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const { cursor } = input;
    const rows = await db`
      select ${db.unsafe(ALERT_COLUMNS.join(', '))}, d.key as detection, d.title as detection_title,
             to_char(a.last_event_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as last_cursor
      from alerts a join detections d on d.id = a.detection_id
      where true
        ${input.q === undefined ? db`` : db`and (strpos(lower(d.title),lower(${input.q}))>0 or strpos(lower(d.key),lower(${input.q}))>0)`}
        ${input.detection === undefined ? db`` : db`and d.key = ${input.detection}`}
        ${input.state === undefined ? db`` : db`and a.state = ${input.state}`}
        ${input.severity === undefined ? db`` : db`and a.severity = ${input.severity}`}
        ${input.actor_kind === undefined ? db`` : db`and a.actor_kind = ${input.actor_kind}`}
        ${input.actor_id === undefined ? db`` : db`and a.actor_id = ${input.actor_id}`}
        ${input.network === undefined ? db`` : db`and a.network = ${input.network}`}
        ${input.case_id === undefined ? db`` : db`and a.case_id = ${input.case_id}`}
        ${input.since === undefined ? db`` : db`and a.last_event_at >= ${input.since}::timestamptz`}
        ${input.until === undefined ? db`` : db`and a.first_event_at < ${input.until}::timestamptz`}
        ${
          cursor === undefined
            ? db``
            : db`and (a.last_event_at, a.id) < (${cursor[0]}::timestamptz, ${cursor[1]}::uuid)`
        }
      order by a.last_event_at desc, a.id desc
      limit ${input.limit + 1}`;
    const entries = rows.map((row) => {
      const extras = z.object({ last_cursor: z.string() }).parse(row);
      return {
        alert: { ...alertFromRow(row), ...ruleLabel(row) },
        cursor: extras.last_cursor,
      };
    });
    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.alert,
      (entry) => [entry.cursor, entry.alert.id]
    );
  },
});

const casesCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

const caseListItemSchema = caseSchema.extend({
  assignee_name: untrustedTextSchema.nullable(),
  owner_inactive: z.boolean(),
  alerts: z.int().min(0),
});

export const casesSearch = defineCapability({
  name: 'cases.search',
  title: 'Search cases',
  description:
    'Lists cases, most recent alert first, filtered by title fragment or full ID, status, severity, assignee, an identity ' +
    '(as kind and id) or a network a case is about. Each case holds its title, severity, verdict, ' +
    'identities and networks, and how many alerts it groups.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    q: storedTextSchema(1, 160).optional(),
    status: z.enum(CASE_STATUSES).optional(),
    severity: z.enum(SEVERITIES).optional(),
    assignee_account_id: z.guid().optional(),
    identity_kind: z.enum(['user', 'api_key', 'share_link']).optional(),
    identity_id: storedTextSchema(1, 300).optional(),
    network: z
      .string()
      .regex(/^[0-9a-f.:]{2,45}[/][0-9]{1,3}$/)
      .optional(),
    limit: pageLimitSchema,
    cursor: casesCursorSchema.optional(),
  }),
  output: pageSchema(caseListItemSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const { cursor } = input;
    if ((input.identity_kind === undefined) !== (input.identity_id === undefined)) {
      throw new PanoptesError('invalid_input', 'give identity_kind and identity_id together');
    }
    const identityKey =
      input.identity_kind === undefined || input.identity_id === undefined
        ? undefined
        : `${input.identity_kind}:${input.identity_id}`;
    const rows = await db`
      select ${db(CASE_COLUMNS)},
             ${caseOwner(db, ctx.actor.kind === 'account')},
             (select count(*)::int from alerts a where a.case_id = cases.id) as alert_count,
             to_char(last_alert_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as last_cursor
      from cases
      where true
        ${input.q === undefined ? db`` : db`and (strpos(lower(title),lower(${input.q}))>0 or id::text=lower(${input.q}))`}
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
        ${input.severity === undefined ? db`` : db`and severity = ${input.severity}`}
        ${
          input.assignee_account_id === undefined
            ? db``
            : db`and assignee_account_id = ${input.assignee_account_id}`
        }
        ${identityKey === undefined ? db`` : db`and ${identityKey}::text = any(identity_keys)`}
        ${input.network === undefined ? db`` : db`and ${input.network}::text = any(network_keys)`}
        ${
          cursor === undefined
            ? db``
            : db`and (last_alert_at, id) < (${cursor[0]}::timestamptz, ${cursor[1]}::uuid)`
        }
      order by last_alert_at desc, id desc
      limit ${input.limit + 1}`;
    const entries = rows.map((row) => {
      const extras = z.object({ alert_count: z.int(), last_cursor: z.string() }).parse(row);
      return {
        item: { ...caseFromRow(row), alerts: extras.alert_count, ...ownerLabel(row) },
        cursor: extras.last_cursor,
      };
    });
    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.item,
      (entry) => [entry.cursor, entry.item.id]
    );
  },
});

/** The most events cases.get puts on a case's timeline: the earliest ones. */
export const CASE_TIMELINE_MAX = 500;
/** The most open findings cases.get lists. */
export const CASE_FINDINGS_MAX = 100;
/** The most notes cases.get returns: the most recent. */
export const CASE_NOTES_MAX = 200;

const ANALYSIS_COLUMNS = Object.keys(analysisItemSchema.shape).filter(
  (name) => name !== 'proposals'
);
const EVENT_COLUMNS = Object.keys(activityEventSchema.shape).map((column) => `e.${column}`);

const queueFields = z.object({
  queue_status: z.enum(['queued', 'delayed', 'manual_retry_required']).nullable(),
  last_failure: z.enum(RUN_FAILURES).nullable(),
});

export const caseDetailSchema = caseSchema.extend({
  assignee_name: untrustedTextSchema.nullable(),
  owner_inactive: z.boolean(),
  alerts: z.array(alertListItemSchema),
  identities: z.array(identitySchema),
  timeline: z.array(activityEventSchema).max(CASE_TIMELINE_MAX),
  timeline_total: z.int().min(0),
  findings: z.array(findingSchema.extend({ asset_key: z.string() })).max(CASE_FINDINGS_MAX),
  notes: z.array(caseNoteSchema).max(CASE_NOTES_MAX),
  analysis: z.array(analysisItemSchema.extend(queueFields.shape)),
});

/** Reads one case with everything cases.get returns; not_found when there is no such case. */
export async function readCase(
  db: TransactionSql,
  id: string,
  showOwner = false,
  now = new Date()
): Promise<z.infer<typeof caseDetailSchema>> {
  const cases = await db`select ${db(CASE_COLUMNS)},
    ${caseOwner(db, showOwner)}
    from cases where id = ${id}`;
  if (cases[0] === undefined) throw new PanoptesError('not_found', 'no case has this id');
  const record = caseFromRow(cases[0]);
  const keys = z.object({ identity_keys: z.array(z.string()) }).parse(cases[0]).identity_keys;
  const alertRows = await db`
    select ${db.unsafe(ALERT_COLUMNS.join(', '))}, d.key as detection, d.title as detection_title
    from alerts a join detections d on d.id = a.detection_id
    where a.case_id = ${id}
    order by a.first_event_at, a.id`;
  const alerts = alertRows.map((row) => ({
    ...alertFromRow(row),
    ...ruleLabel(row),
  }));
  const wanted = new Set(keys);
  const identityIds = [...new Set(keys.map((key) => parseIdentityKey(key).id))];
  const identityRows = (
    await db`
      select * from identities
      where kind in ('user', 'api_key', 'share_link') and external_id = any(${identityIds}::text[])
      order by kind, external_id`
  ).filter((row) => {
    const pair = z.object({ kind: z.string(), external_id: z.string() }).parse(row);
    return wanted.has(`${pair.kind}:${pair.external_id}`);
  });
  // A case opened from a retrohunt keeps its sample after the hunt expires.
  const held = await db<{ event_id: string }[]>`
    select event_id::text as event_id from report_case_events where case_id = ${id}`;
  const eventIds = [
    ...new Set([...alerts.flatMap((alert) => alert.event_ids), ...held.map((row) => row.event_id)]),
  ];
  const totals = await db<{ total: number }[]>`
    select count(*)::int as total from events where id = any(${eventIds}::bigint[])`;
  const timelineRows = await db`
    select ${db.unsafe(EVENT_COLUMNS.join(', '))} from events e
    where e.id = any(${eventIds}::bigint[])
    order by e.at, e.id
    limit ${CASE_TIMELINE_MAX}`;
  // The assets the case's events act on: an asset whose key is `<target kind>:<target id>`.
  const findingRows = await db`
    select f.*, a.key as asset_key
    from findings f join assets a on a.id = f.asset_id
    where f.status in ('open', 'triaged', 'awaiting_promotion')
      and a.key in (
        select e.target_kind || ':' || e.target_id from events e
        where e.id = any(${eventIds}::bigint[]) and e.target_kind is not null
          and e.target_id is not null
      )
    order by array_position(${SEVERITIES}::text[], f.severity) desc, f.last_seen_at desc
    limit ${CASE_FINDINGS_MAX}`;
  const noteRows = await db`
    select * from (
      select * from case_notes where case_id = ${id} order by created_at desc, id desc
      limit ${CASE_NOTES_MAX}
    ) recent order by created_at, id`;
  const analysisRows = await db`
    select ${db(ANALYSIS_COLUMNS)}, ${caseProposals(db, showOwner)} as proposals,
      ${record.status === 'open' ? investigationQueue(db, now) : db`null`} as queue_status,
      (select case when outcome='failed' then failure end from investigator_runs
        where item_id=i.id order by started_at desc,id desc limit 1) as last_failure
    from analysis_items i where kind = 'case' and subject_id = ${id}
    order by created_at, id`;
  return {
    ...record,
    ...ownerLabel(cases[0]),
    alerts,
    identities: identityRows.map(identityFromRow),
    timeline: timelineRows.map(activityEventFromRow),
    timeline_total: totals[0]?.total ?? 0,
    findings: findingRows.map((row) => ({
      ...findingFromRow(row),
      asset_key: z.object({ asset_key: z.string() }).parse(row).asset_key,
    })),
    notes: noteRows.map(caseNoteFromRow),
    analysis: analysisRows.map((row) => ({
      ...analysisItemFromRow(row),
      ...queueFields.parse(row),
    })),
  };
}

export const casesGet = defineCapability({
  name: 'cases.get',
  title: 'Get a case',
  description:
    'Gets one case with its alerts, the stored context of the identities it is about, a timeline ' +
    'of events from its alerts and case evidence (the earliest 500), the open findings on assets those events ' +
    'act on, its notes and its analysis queue items.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ id: z.guid() }),
  output: caseDetailSchema,
  async handler(ctx, input) {
    return readCase(ctx.db, input.id, ctx.actor.kind === 'account', ctx.now());
  },
});

export const casesUpdate = defineCapability({
  name: 'cases.update',
  title: 'Update a case',
  description:
    'Changes a case status (open or closed), severity or assignee (an account id, or null to ' +
    'clear it). Pass expected_owner from the displayed assignment to reject a changed owner. ' +
    'Closing a case closes its alerts. Reopening it leaves them closed. Returns the case.',
  scope: 'triage',
  write: true,
  input: z
    .strictObject({
      id: z.guid(),
      status: z.enum(CASE_STATUSES).optional(),
      severity: z.enum(SEVERITIES).optional(),
      assignee_account_id: z.guid().nullable().optional(),
      expected_owner: expectedOwner.optional(),
    })
    .refine(
      (input) => input.expected_owner === undefined || input.assignee_account_id !== undefined,
      'expected_owner applies only to assignment changes'
    )
    .refine(
      (input) =>
        input.status !== undefined ||
        input.severity !== undefined ||
        input.assignee_account_id !== undefined,
      'give a status, a severity or an assignee'
    ),
  output: caseSchema,
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const before = await db<
      {
        status: string;
        severity: (typeof SEVERITIES)[number];
        opened_at: Date;
        assignee_account_id: string | null;
      }[]
    >`
      select status, severity, opened_at, assignee_account_id from cases where id = ${input.id} for update`;
    const current = before[0];
    if (current === undefined) throw new PanoptesError('not_found', 'no case has this id');
    if (input.expected_owner !== undefined && input.assignee_account_id !== undefined)
      await checkOwner(
        db,
        current.assignee_account_id,
        input.expected_owner,
        input.assignee_account_id
      );
    if (input.assignee_account_id !== undefined && input.assignee_account_id !== null) {
      const accounts = await db`
        select 1 from accounts where id = ${input.assignee_account_id} and disabled_at is null for share`;
      if (accounts[0] === undefined) {
        throw new PanoptesError('invalid_input', 'no active account has this id');
      }
    }
    const status = input.status ?? current.status;
    const closing = status === 'closed' && current.status !== 'closed';
    const rows = await db`
      update cases set
        status = ${status},
        severity = ${input.severity ?? current.severity},
        assignee_account_id = ${
          input.assignee_account_id === undefined
            ? db`assignee_account_id`
            : db`${input.assignee_account_id}`
        },
        closed_at = ${closing ? db`${now}` : status === 'open' ? db`null` : db`closed_at`},
        updated_at = ${now}
      where id = ${input.id}
      returning ${db(CASE_COLUMNS)}`;
    if (closing) {
      const closed = await db<{ count: number }[]>`
        with changed as (
          update alerts set state = 'closed', updated_at = ${now}
          where case_id = ${input.id} and state <> 'closed'
          returning 1
        )
        select (select count(*)::int from alerts where case_id = ${input.id}) as count`;
      // Closed alerts no longer count towards a risk score.
      await recomputeRisk(db, now);
      ctx.track('case_closed', {
        case_id: input.id,
        severity: input.severity ?? current.severity,
        alerts: closed[0]?.count ?? 0,
        hours_open: Math.max(
          0,
          Math.floor((now.getTime() - current.opened_at.getTime()) / 3_600_000)
        ),
      });
    }
    return caseFromRow(rows[0]);
  },
});

/** The most notes one case may hold. */
export const CASE_NOTES_LIMIT = 1_000;

export const casesAddNote = defineCapability({
  name: 'cases.add_note',
  title: 'Add a note to a case',
  description:
    'Adds a note of 1 to 20000 characters to a case, by the caller. A case holds at most 1000 ' +
    'notes. Returns the note.',
  scope: 'triage',
  write: true,
  input: z.strictObject({ id: z.guid(), body: storedTextSchema(1, 20_000) }),
  output: caseNoteSchema,
  async handler(ctx, input) {
    return addCaseNote(ctx, input.id, input.body);
  },
});

/** Adds a note to a case as the caller; not_found for no such case, conflict when it is full. */
export async function addCaseNote(
  ctx: HandlerCtx,
  caseId: string,
  body: string
): Promise<z.infer<typeof caseNoteSchema>> {
  const { db, actor } = ctx;
  const found = await db`select 1 from cases where id = ${caseId} for update`;
  if (found[0] === undefined) throw new PanoptesError('not_found', 'no case has this id');
  const counted = await db<{ count: number }[]>`
    select count(*)::int as count from case_notes where case_id = ${caseId}`;
  if ((counted[0]?.count ?? 0) >= CASE_NOTES_LIMIT) {
    throw new PanoptesError('conflict', 'this case holds as many notes as it may');
  }
  const rows = await db`
    insert into case_notes (case_id, author_kind, author_id, body, created_at)
    values (${caseId}, ${actor.kind}, ${actor.kind === 'system' ? null : actor.id}, ${body},
            ${ctx.now()})
    returning *`;
  return caseNoteFromRow(rows[0]);
}
