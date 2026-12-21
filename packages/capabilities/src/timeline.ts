import { createHash } from 'node:crypto';
import {
  ACTOR_KINDS,
  CASE_STATUSES,
  CASE_VERDICTS,
  PanoptesError,
  HANDOFF_ASSESSMENTS,
  SEVERITIES,
  TIMELINE_CATEGORIES,
  timelineRecords,
  timelineStateSchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { auditText } from './audit.js';
import { handoffActions } from './response-domain.js';
import {
  type HandlerCtx,
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';

const MAX_HANDOFF = 2000;
const count = z.int().nonnegative();
const stamp = z.string().regex(/^[a-f0-9]{64}$/);
const filters = z.enum([
  'all',
  'case',
  'alerts',
  'notes',
  'tasks',
  'drafts',
  'responses',
  'conclusions',
]);
const groups: Record<z.infer<typeof filters>, readonly (typeof TIMELINE_CATEGORIES)[number][]> = {
  all: TIMELINE_CATEGORIES,
  case: ['opening', 'status', 'severity', 'verdict', 'assignment'],
  alerts: ['alert'],
  notes: ['note'],
  tasks: ['checklist', 'task'],
  drafts: ['draft'],
  responses: ['proposal'],
  conclusions: ['conclusion'],
};
const signature = z.object({
  at: z.date(),
  assessment: z.enum(HANDOFF_ASSESSMENTS),
  later_changes: count,
});
const summary = z.strictObject({
  status: z.enum(CASE_STATUSES),
  severity: z.enum(SEVERITIES),
  verdict: z.enum(CASE_VERDICTS),
  assigned: z.boolean(),
  operations: count,
  reconstructed: count,
  notes: count,
  alerts: count,
  reported_events: count,
  retained_events: count,
  first_activity: z.date().nullable(),
  last_activity: z.date().nullable(),
  tasks: count,
  completed: count,
  drafts: count,
  accepted: count,
  dismissed: count,
  proposals: count,
  approvals: count,
  signoff: signature.nullable(),
});
type Summary = z.infer<typeof summary>;
const record = timelineRecords.case_transitions.row;
const detail = record.extend({ detail: untrustedTextSchema.nullable() });
const withTime = record.extend({
  sort_time: cursorTimePart,
  sort_recorded: cursorTimePart,
  detail: z.string().nullable(),
});
const signed = timelineRecords.case_conclusions.schema;
const web = { accountOnly: true, mcp: false } as const;

function digest(input: string) {
  return createHash('sha256').update(input).digest('hex');
}
function stale(): never {
  throw new PanoptesError(
    'conflict',
    'Case history changed. Refresh and review it before continuing.'
  );
}
async function snapshot({ db, actor }: HandlerCtx, id: string, lock: boolean) {
  if (actor.kind !== 'account')
    throw new PanoptesError('forbidden', 'Sign in to inspect this case.');
  const [account] = await db`select id from accounts where id=${actor.id} and disabled_at is null
      ${lock ? db`for share` : db``}`;
  if (!account) throw new PanoptesError('forbidden', 'This account is no longer active.');
  // A new transition must take a foreign key lock on this same case. This lets the
  // handoff and signature check the entire history before releasing a writer.
  if (lock) {
    const [subject] = await db`select id from cases where id=${id} for update`;
    if (!subject) throw new PanoptesError('not_found', 'Case unavailable.');
  }
  const [raw] = await db<Record<string, unknown>[]>`
   with related as (select id,event_ids,event_count from alerts where case_id=${id}),
   cited as (select unnest(event_ids) id from related union
     select event_id from report_case_events where case_id=${id}),
   activity as (select count(*)::int retained_events,min(at) first_activity,max(at) last_activity
     from events join cited using(id)),
   totals as (select count(*)::int operations,count(*) filter(where reconstructed)::int reconstructed,
      count(*) filter(where category='note')::int notes,
      count(distinct record_id) filter(where category='draft')::int drafts,
      count(*) filter(where category='draft' and state='accepted')::int accepted,
      count(*) filter(where category='draft' and state='dismissed')::int dismissed,
      count(distinct record_id) filter(where category='proposal')::int proposals,
      count(*) filter(where category='proposal' and state='approved')::int approvals
      from case_transitions where case_id=${id}),
   checklist as (select count(*)::int tasks,count(*) filter(where done)::int completed
      from playbook_tasks where case_id=${id})
   select c.status,c.severity,c.verdict,c.assignee_account_id is not null assigned,
     (select count(*)::int from related) alerts,(select coalesce(sum(event_count),0)::float8 from related) reported_events,
     activity.*,totals.*,checklist.*,s.signed_at,s.assessment,totals.operations-s.reviewed_count-1 later_changes,
     ${lock ? db`null` : db`to_jsonb(s)`} latest
   from cases c cross join activity cross join totals cross join checklist
   left join lateral (select * from case_conclusions where case_id=c.id order by reviewed_count desc limit 1) s on true
   where c.id=${id}`;
  if (!raw) throw new PanoptesError('not_found', 'Case unavailable.');
  const { latest: privateSignoff, signed_at, assessment, later_changes, ...counters } = raw;
  const latest =
    privateSignoff === null
      ? null
      : timelineRecords.case_conclusions.fromRow(
          timelineRecords.case_conclusions.row
            .extend({ signed_at: z.coerce.date() })
            .parse(privateSignoff)
        );
  const facts = summary.parse({
    ...counters,
    signoff: signed_at === null ? null : { at: signed_at, assessment, later_changes },
  });
  // Rows are append-only, so every extra operation changes the revision, even
  // a backdated note or a change followed by its reversal.
  return {
    facts,
    latest,
    revision: digest(JSON.stringify([id.toLowerCase(), facts])),
    author: actor.id,
  };
}

const list = defineCapability({
  ...web,
  name: 'timeline.list',
  scope: 'read',
  write: false,
  repeatableRead: true,
  title: 'Read case history',
  description:
    'Read chronological case changes, activity coverage, decisions and signed conclusions. Each page is tied to one case revision and filter.',
  input: z.strictObject({
    case_id: z.guid(),
    group: filters.default('all'),
    limit: pageLimitSchema,
    cursor: cursorSchema(
      z.tuple([stamp, filters, cursorTimePart, cursorTimePart, z.guid()])
    ).optional(),
  }),
  output: pageSchema(detail).extend({
    revision: stamp,
    summary,
    latest: signed.nullable(),
    export_limit: count,
  }),
  async handler(ctx, { case_id: id, group, limit, cursor }) {
    const { db } = ctx;
    const { facts, latest, revision } = await snapshot(ctx, id, false);
    if (cursor && cursor[1] !== group)
      throw new PanoptesError('invalid_input', 'Use the cursor for this filter.');
    if (cursor && cursor[0] !== revision) stale();
    const rows = await db`
      select t.*,to_char(t.at at time zone 'UTC',${CURSOR_TIME_FORMAT}) sort_time,
        to_char(t.recorded_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) sort_recorded,
        coalesce(n.body,p.title,r.title,s.brief,d.key,h.action) detail
      from case_transitions t
        left join case_notes n on t.category='note' and n.id=t.record_id and n.case_id=t.case_id
        left join playbook_tasks p on t.category='task' and p.id=t.record_id and p.case_id=t.case_id
        left join playbook_runs r on t.category='checklist' and r.id=t.record_id and r.case_id=t.case_id
        left join case_conclusions s on t.category='conclusion' and s.id=t.record_id and s.case_id=t.case_id
        left join alerts a on t.category='alert' and a.id=t.record_id and a.case_id=t.case_id
        left join detections d on d.id=a.detection_id
        left join response_actions h on t.category='proposal' and h.id=t.record_id and h.case_id=t.case_id
      where t.case_id=${id} and t.category=any(${[...groups[group]]}::text[])
      ${cursor ? db`and (t.at,t.recorded_at,t.id)>(${cursor[2]}::timestamptz,${cursor[3]}::timestamptz,${cursor[4]}::uuid)` : db``}
      order by t.at,t.recorded_at,t.id limit ${limit + 1}`;
    // A read-only request cannot lock the subject. Reject a mixed page if another
    // transaction committed between the summary and history queries.
    const [check] =
      await db`select count(*)::int operations from case_transitions where case_id=${id}`;
    if (check?.operations !== facts.operations) stale();
    const page = pageFrom(
      rows.map((row) => withTime.parse(row)),
      limit,
      (row) => {
        const text =
          row.category === 'proposal'
            ? (handoffActions.find((action) => action.action === row.detail)?.title ?? null)
            : row.detail;
        return { ...record.parse(row), detail: text === null ? null : untrusted(text) };
      },
      (row) => [revision, group, row.sort_time, row.sort_recorded, row.id]
    );
    return { ...page, revision, summary: facts, latest, export_limit: MAX_HANDOFF };
  },
});

const reviewed = z.strictObject({ case_id: z.guid(), revision: stamp });
const conclude = defineCapability({
  ...web,
  name: 'timeline.conclude',
  scope: 'triage',
  write: true,
  title: 'Sign a case conclusion',
  description:
    'Save a personal assessment and local text against the reviewed case history. This never closes the case, edits a verdict or approves a proposal.',
  input: reviewed.extend({
    assessment: z.enum(HANDOFF_ASSESSMENTS),
    brief: storedTextSchema(1, 2000).refine(
      (value) => value.trim().length > 0 && auditText(value) === value
    ),
  }),
  output: signed,
  async handler(ctx, input) {
    const { db } = ctx;
    const { facts, revision, author } = await snapshot(ctx, input.case_id, true);
    if (input.revision !== revision) stale();
    const [row] =
      await db`insert into case_conclusions(case_id,author_id,signed_at,reviewed_count,assessment,brief)
      values(${input.case_id},${author},${ctx.now()},${facts.operations},${input.assessment},${input.brief.trim()})
      returning *`;
    return timelineRecords.case_conclusions.fromRow(row);
  },
});

const format = z.enum(['json', 'markdown']);
const portable = z.strictObject({
  at: cursorTimePart,
  category: z.enum(TIMELINE_CATEGORIES),
  item: z.int().positive(),
  previous_state: timelineStateSchema.nullable(),
  state: timelineStateSchema,
  severity: z.enum(SEVERITIES).nullable(),
  event_count: count.nullable(),
  actor: z.enum(ACTOR_KINDS).nullable(),
  reconstructed: z.boolean(),
});
type Operation = z.infer<typeof portable>;
const scope =
  'Complete local case history through the snapshot, including any marked reconstructions. Earlier changes may be unknown. Assignment is anonymous. Counts refer to linked alerts and distinct retained activity. Alert totals may overlap or include events outside the retained sample. Proposal states are recorded decisions only. Text, personal identifiers and provider records are omitted.';
function phrase(state: string) {
  return state.replaceAll('_', ' ');
}
function quantity(n: number, name: string, plural = name + 's') {
  return n + ' ' + (n === 1 ? name : plural);
}
function markdown(reference: string, created: string, s: Summary, rows: Operation[]) {
  const lines = [
    '# Incident handoff ' + reference,
    '',
    'Prepared ' + created + '. All times are UTC.',
    '',
    scope,
    '',
    '## Current position',
    '',
    '- Case is ' + s.status + ' with ' + s.severity + ' severity. Verdict is ' + s.verdict + '.',
    s.assigned ? '- An operator is assigned.' : '- No operator is assigned.',
    '- ' +
      quantity(s.alerts, 'linked alert') +
      ' reporting ' +
      quantity(s.reported_events, 'event') +
      '. ' +
      quantity(s.retained_events, 'distinct retained event') +
      '.',
    ...(s.first_activity && s.last_activity
      ? [
          '- Retained activity spans ' +
            s.first_activity.toISOString() +
            ' to ' +
            s.last_activity.toISOString() +
            '.',
        ]
      : []),
    '- ' +
      quantity(s.notes, 'note') +
      '. ' +
      s.completed +
      ' of ' +
      quantity(s.tasks, 'task') +
      ' complete.',
    '- ' +
      quantity(s.drafts, 'investigation run') +
      ', ' +
      s.accepted +
      ' accepted and ' +
      s.dismissed +
      ' dismissed.',
    '- ' +
      quantity(s.proposals, 'proposal') +
      ' and ' +
      quantity(s.approvals, 'recorded approval') +
      '.',
    '- ' +
      quantity(s.operations, 'entry', 'entries') +
      ' including ' +
      quantity(s.reconstructed, 'reconstructed record') +
      '.',
    '',
    '## Human assessment',
    '',
    s.signoff
      ? 'Signed as ' +
        phrase(s.signoff.assessment) +
        ' at ' +
        s.signoff.at.toISOString() +
        '. ' +
        (s.signoff.later_changes
          ? s.signoff.later_changes === 1
            ? 'One later change needs review.'
            : s.signoff.later_changes + ' later changes need review.'
          : 'No later changes recorded.')
      : 'No signed conclusion recorded.',
    '',
    '## Case history',
    '',
    'Item numbers group changes to the same record within this handoff.',
    '',
    '| Time | Item | Change | Severity | Reported events | Actor type | Origin |',
    '| --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const row of rows) {
    const change =
      row.previous_state && row.previous_state !== row.state
        ? phrase(row.previous_state) + ' to ' + phrase(row.state)
        : phrase(row.state);
    lines.push(
      '| ' +
        [
          row.at,
          row.category + ' ' + String(row.item),
          change,
          row.severity ?? '-',
          row.event_count ?? '-',
          row.actor ?? '-',
          row.reconstructed ? 'Reconstructed' : 'Recorded',
        ].join(' | ') +
        ' |'
    );
  }
  return lines.join('\n') + '\n';
}

const handoff = defineCapability({
  ...web,
  name: 'timeline.export',
  scope: 'read',
  write: true,
  title: 'Prepare a redacted handoff',
  description:
    'Audit and prepare a complete redacted case history in JSON or Markdown. The operation fails if the case changed or exceeds the export limit.',
  input: reviewed.extend({ format }),
  output: z.strictObject({ format, content: z.string(), operations: count }),
  async handler(ctx, input) {
    const { db } = ctx;
    const { facts, revision } = await snapshot(ctx, input.case_id, true);
    if (input.revision !== revision) stale();
    if (facts.operations > MAX_HANDOFF)
      throw new PanoptesError('conflict', 'This history exceeds the complete export limit.');
    // No text or personal identifiers in the selection. Only a document-local
    // ordinal identifies repeated records, and states must pass a closed enum.
    const raw = await db<
      Record<string, unknown>[]
    >`select to_char(at at time zone 'UTC',${CURSOR_TIME_FORMAT}) at_utc,
      category,record_id,previous_state,state,severity,event_count,actor_kind,reconstructed
      from case_transitions where case_id=${input.case_id}
      order by at,recorded_at,id limit ${MAX_HANDOFF + 1}`;
    if (raw.length !== facts.operations) stale();
    const numbers = new Map<string, number>();
    const rows = raw.map((row) => {
      const key = z.guid().parse(row.record_id);
      const item = numbers.get(key) ?? numbers.size + 1;
      numbers.set(key, item);
      return portable.parse({
        at: row.at_utc,
        category: row.category,
        item,
        previous_state: row.previous_state,
        state: row.state,
        severity: row.severity,
        event_count: row.event_count,
        actor: row.actor_kind,
        reconstructed: row.reconstructed,
      });
    });
    const reference = digest('incident:' + input.case_id.toLowerCase()).slice(0, 12);
    const created = ctx.now().toISOString();
    const content =
      input.format === 'json'
        ? JSON.stringify(
            { version: 1, reference, created, scope, summary: facts, history: rows },
            null,
            2
          ) + '\n'
        : markdown(reference, created, facts, rows);
    return { format: input.format, content, operations: rows.length };
  },
});
export const timelineCapabilities = [list, conclude, handoff] as const;
