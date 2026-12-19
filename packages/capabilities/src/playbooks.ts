// A declarative review is limited to local case coordination. It has no endpoint,
// shell, query or response operation, including when a workflow starts it.
import { randomUUID } from 'node:crypto';
import {
  CASE_STATUSES,
  PanoptesError,
  SEVERITIES,
  type Severity,
  playbookRunSchema,
  playbookTaskFromRow,
  playbookTaskSchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { writeAudit } from './audit.js';
import {
  CURSOR_TIME_FORMAT,
  type HandlerCtx,
  cursorSchema,
  cursorTimePart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { platformRules, readDocuments } from './detect/registry.js';
import { enqueueCase } from './detect/store.js';

const TASK_MAX = 200;
const title = storedTextSchema(1, 240)
  .transform((s) => s.trim())
  .pipe(z.string().min(1));
const step = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('gather') }),
  z.strictObject({
    kind: z.literal('checklist'),
    tasks: z
      .array(title)
      .min(1)
      .max(8)
      .refine((a) => new Set(a).size === a.length),
  }),
  z.strictObject({ kind: z.literal('analysis') }),
  z.strictObject({ kind: z.literal('due'), days: z.int().min(1).max(3650) }),
  z.strictObject({ kind: z.literal('notify') }),
]);
const bookSchema = z.strictObject({
  key: z.string().regex(/^[a-z][a-z_]{0,59}$/),
  version: z.int().positive().max(2147483647),
  title: storedTextSchema(1, 100),
  trigger: z.enum(['alert', 'manual']),
  steps: z.array(step).min(2).max(5),
});
type Book = z.infer<typeof bookSchema>;
export function validatePlaybook(input: unknown) {
  const b = bookSchema.parse(input);
  const keys = new Set(b.steps.map((s) => s.kind));
  if (b.steps[0]?.kind !== 'gather' || !keys.has('checklist') || keys.size !== b.steps.length)
    throw new Error('Start with context and include one checklist.');
  if (
    b.trigger === 'manual'
      ? b.key !== 'case_review' || keys.size !== 2
      : !platformRules().some((r) => r.key === b.key)
  )
    throw new Error('Unknown trigger or unsupported manual operation.');
  return b;
}
let catalog: Book[] | undefined;
export function readPlaybooks() {
  if (catalog) return catalog;
  const books = readDocuments('playbooks').map(({ file, document }) => {
    const book = validatePlaybook(document);
    if (file !== book.key + '.yaml') throw new Error('The playbook filename must match its key.');
    return book;
  });
  if (books.length !== platformRules().length + 1 || !books.some((b) => b.trigger === 'manual'))
    throw new Error('The playbook library is incomplete.');
  catalog = books;
  return catalog;
}
function review() {
  const book = readPlaybooks().find((b) => b.trigger === 'manual');
  if (!book) throw new Error('Case review is unavailable.');
  return book;
}
const count = z.int().nonnegative();
const context = z.object({
  alerts: count,
  events: count,
  truncated: z.boolean(),
  sources: count,
  identities: count,
  known_identities: count,
  admins: count,
  projects: count,
  organisations: count,
  recent_events: count,
  sign_ins: count,
});
async function gather(db: TransactionSql, id: string, now: Date) {
  const [row] = await db`
  with linked as (select event_ids,event_count from alerts where case_id=${id}),
  cited as (select distinct unnest(event_ids) id from linked),
  sample as (select e.id,e.source,e.actor_id,e.actor_kind from events e join cited using(id) order by id desc limit 1000),
  actors as (select distinct source,actor_kind,actor_id from sample where actor_id is not null),
  people as (select distinct unnest(identity_keys) as key from cases where id=${id}),
  known as (select i.* from people p join identities i on i.kind=split_part(p.key,':',1)
    and i.external_id=substr(p.key,strpos(p.key,':')+1))
  select (select count(*)::int from linked) alerts,(select count(*)::int from sample) events,
   (exists(select 1 from linked where event_count>cardinality(event_ids)) or
     (select count(*) from cited)>(select count(*) from sample)) truncated,
   (select count(distinct source)::int from sample) sources,(select count(*)::int from people) identities,
   (select count(*)::int from known) known_identities,(select count(*)::int from known where team_admin) admins,
   (select count(distinct p)::int from known,unnest(project_ids)p) projects,
   (select count(distinct o)::int from known,unnest(org_ids)o) organisations,
   count(*)::int recent_events,count(*) filter(where action='sign_in' and outcome='success')::int sign_ins
  from actors join events using(source,actor_kind,actor_id)
   where at>${now}::timestamptz-interval '24 hours' and at<=${now}`;
  return context.parse(row);
}
async function openCase(db: TransactionSql, id: string) {
  const [row] = await db<
    { status: string; severity: Severity }[]
  >`select status,severity from cases where id=${id} for update`;
  if (!row) throw new PanoptesError('not_found', 'Case unavailable.');
  if (row.status !== 'open')
    throw new PanoptesError('conflict', 'Reopen this case to change its checklist.');
  return row.severity;
}
async function addTasks(ctx: HandlerCtx, id: string, titles: string[], run: string | null) {
  const { db, actor } = ctx;
  const existing = await db<
    { title: string }[]
  >`select title from playbook_tasks where case_id=${id}`;
  const fresh = titles.filter((t) => !existing.some((r) => r.title === t));
  const added: z.output<typeof playbookTaskSchema>[] = [];
  for (const text of fresh.slice(0, TASK_MAX - existing.length)) {
    const [row] =
      await db`insert into playbook_tasks(case_id,run_id,position,title,created_at,updated_at,updated_by_kind,updated_by_id)
   values(${id},${run},${existing.length + added.length + 1},${text},${ctx.now()},${ctx.now()},${actor.kind},${actor.kind === 'system' ? null : actor.id})
   returning *`;
    added.push(playbookTaskFromRow(row));
  }
  return { added, full: added.length < fresh.length };
}
const result = z.object({
  kind: z.string(),
  message: z.string(),
  outcome: z.enum(['done', 'skipped']),
});
const receipt = playbookRunSchema.extend({ context, steps: z.array(result) });
async function prior(db: TransactionSql, id: string) {
  const [row] = await db<{ id: string }[]>`
  select id from playbook_runs where case_id=${id} and mode<>'alert' and key='case_review' and version=${review().version}`;
  return row?.id;
}
type Origin = {
  mode: 'alert' | 'manual' | 'workflow';
  caseId: string;
  alertId: string | null;
  at: Date;
};
async function run(ctx: HandlerCtx, book: Book, source: Origin, severity: Severity) {
  const { db, actor } = ctx;
  const { caseId, alertId, mode } = source;
  const id = randomUUID(),
    now = ctx.now();
  const totals = await gather(db, caseId, now);
  const steps: z.infer<typeof result>[] = [];
  for (const instruction of book.steps) {
    const { kind } = instruction;
    let message = 'Counted case records and related activity.';
    let skipped = false;
    switch (kind) {
      case 'gather':
        break;
      case 'checklist': {
        const { added, full } = await addTasks(ctx, caseId, instruction.tasks, id);
        skipped = full;
        message = full
          ? 'The case reached its task limit.'
          : added.length
            ? 'Added ' + added.length + (added.length === 1 ? ' task.' : ' tasks.')
            : 'These tasks were already recorded.';
        break;
      }
      case 'analysis':
        message = (await enqueueCase(db, caseId, severity, source.at, now))
          ? 'Queued case analysis.'
          : 'Analysis already queued, in progress or complete.';
        break;
      case 'due': {
        const days = instruction.days;
        const updated = await db`insert into workflow_ticket_meta as m(kind,id,due_days)
      select 'case',id,${days}::int from workflow_tickets where kind='case' and id=${caseId} and active
       and (due_at is null or due_at>opened_at+interval '24 hours'*${days}::int)
      on conflict(kind,id) do update set due_days=excluded.due_days
       where m.due_days is null or m.due_days>excluded.due_days returning id`;
        message = updated.length
          ? 'Due within ' + days + ' days of opening.'
          : 'Kept the earlier deadline.';
        break;
      }
      case 'notify':
        await db`select inbox_notify('playbook','case',${caseId}::uuid,${id}::uuid,${severity},${now})`;
        message = 'Requested a case notification.';
        break;
    }
    steps.push({ kind, message, outcome: skipped ? 'skipped' : 'done' });
  }
  await db`insert into playbook_runs(id,mode,case_id,alert_id,key,title,version,actor_kind,actor_id,created_at,context,steps)
  values(${id},${mode},${caseId},${alertId},${book.key},${book.title},${book.version},${actor.kind},
   ${actor.kind === 'system' ? null : actor.id},${now},${db.json(totals)},${db.json(steps)})`;
  return id;
}
const trigger = z.object({
  case_id: z.guid(),
  alert_id: z.guid(),
  severity: z.enum(SEVERITIES),
  at: z.date(),
  key: z.string(),
});
export async function processPlaybooks(db: Sql, now: Date) {
  const failures: string[] = [];
  let error: unknown;
  const books = readPlaybooks().filter((b) => b.trigger === 'alert');
  for (const mode of ['alert', 'workflow'] as const) {
    for (let i = 0; i < 10; i++) {
      let selected: string | null = null;
      try {
        const handled = await db.begin(async (tx) => {
          await tx`select set_config('statement_timeout','5000',true)`;
          const [candidate] =
            mode === 'alert'
              ? await tx`
      select c.id case_id,a.id alert_id,c.severity,a.at,d.key from cases c
       join alerts a on a.case_id=c.id join detections d on d.id=a.detection_id
       where d.builtin and c.status='open' and a.state<>'closed' and d.key=any(${books.map((b) => b.key)}::text[])
        and c.id<>all(${failures}::uuid[]) and not exists(select 1 from playbook_runs r where r.mode='alert' and r.alert_id=a.id)
       order by a.at,a.id limit 1 for update of c,a skip locked`
              : await tx`
      select c.id case_id,a.id alert_id,c.severity,w.applied_at at,w.playbook as key
       from workflow_applications w join alerts a on a.id=w.subject_id join cases c on c.id=a.case_id
       where c.status='open' and a.state<>'closed' and w.kind='alert' and w.playbook='case_review'
       and c.id<>all(${failures}::uuid[]) and not exists(select 1 from playbook_runs r where r.mode<>'alert'
        and r.key=w.playbook and r.case_id=c.id and r.version=${review().version})
       order by w.applied_at,w.id limit 1 for update of c,a skip locked`;
          if (!candidate) return false;
          const row = trigger.parse(candidate);
          selected = row.case_id;
          if (
            mode === 'workflow'
              ? await prior(tx, row.case_id)
              : (
                  await tx`select id from playbook_runs where mode='alert' and alert_id=${row.alert_id}`
                ).length
          )
            return true;
          const book = mode === 'workflow' ? review() : books.find((b) => b.key === row.key);
          if (!book) throw new Error('Unknown incident checklist.');
          const actor = { kind: 'system' } as const;
          const runId = await run(
            { db: tx, actor, now: () => now, track: () => undefined },
            book,
            { mode, caseId: row.case_id, alertId: row.alert_id, at: row.at },
            row.severity
          );
          await writeAudit(tx, {
            actor,
            capability: 'playbooks.run',
            args: {
              input: {
                mode,
                key: book.key,
                version: book.version,
                case_id: row.case_id,
                alert_id: row.alert_id,
                run_id: runId,
              },
            },
            outcome: 'ok',
            errorCode: null,
          });
          return true;
        });
        if (!handled) break;
      } catch (caught) {
        if (!selected) throw caught;
        if (!failures.length) error = caught;
        failures.push(selected);
      }
    }
  }
  if (failures.length) throw error;
}
const list = defineCapability({
  name: 'playbooks.list',
  title: 'Read incident checklists',
  description:
    'Lists installed playbooks, versions, task text and the status of matching alert rules.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: z.object({
    items: z.array(
      bookSchema.omit({ steps: true }).extend({
        detection_enabled: z.boolean().nullable(),
        steps: z.array(z.string()),
        tasks: z.array(z.string()),
      })
    ),
  }),
  async handler({ db }) {
    const rows = await db<
      { key: string; enabled: boolean }[]
    >`select key,enabled from detections where builtin`;
    return {
      items: readPlaybooks().map((b) => ({
        ...b,
        detection_enabled: rows.find((r) => r.key === b.key)?.enabled ?? null,
        steps: b.steps.map((s) => s.kind),
        tasks: b.steps.flatMap((s) => (s.kind === 'checklist' ? s.tasks : [])),
      })),
    };
  },
});
const runs = defineCapability({
  name: 'playbooks.runs',
  title: 'Read incident review history',
  description:
    'Shows recorded runs in reverse chronological order. Include a case ID to read its ordered task list.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    case_id: z.guid().optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, z.guid()])).optional(),
  }),
  output: pageSchema(receipt).extend({
    tasks: z.array(playbookTaskSchema),
    case_status: z.enum(CASE_STATUSES).nullable(),
    can_start: z.boolean(),
  }),
  async handler({ db }, { case_id: id, limit, cursor }) {
    let status = null;
    let tasks: z.output<typeof playbookTaskSchema>[] = [];
    if (id) {
      const [row] = await db<
        { status: 'open' | 'closed' }[]
      >`select status from cases where id=${id}`;
      if (!row) throw new PanoptesError('not_found', 'No such case.');
      status = row.status;
      tasks = (await db`select * from playbook_tasks where case_id=${id} order by position`).map(
        playbookTaskFromRow
      );
    }
    const rows =
      await db`select *,to_char(created_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) stamp from playbook_runs where true
    ${id ? db`and case_id=${id}` : db``}
    ${cursor ? db`and (created_at,id)<(${cursor[0]}::timestamptz,${cursor[1]}::uuid)` : db``}
    order by created_at desc,id desc limit ${limit + 1}`;
    const entries = rows.map((row) => receipt.extend({ stamp: z.string() }).parse(row));
    return {
      ...pageFrom(
        entries,
        limit,
        (r) => r,
        (r) => [r.stamp, r.id]
      ),
      tasks,
      case_status: status,
      can_start:
        id !== undefined && status === 'open' && tasks.length < TASK_MAX && !(await prior(db, id)),
    };
  },
});
const reviewRun = defineCapability({
  name: 'playbooks.run',
  title: 'Start an incident checklist',
  description:
    'Collects local counts and adds review tasks to an open case once per version. Returns the same ID on retry.',
  scope: 'triage',
  write: true,
  input: z.strictObject({ case_id: z.guid(), key: z.literal('case_review') }),
  output: z.object({ id: z.guid() }),
  async handler(ctx, { case_id }) {
    const severity = await openCase(ctx.db, case_id);
    const id =
      (await prior(ctx.db, case_id)) ??
      (await run(
        ctx,
        review(),
        { caseId: case_id, alertId: null, mode: 'manual', at: ctx.now() },
        severity
      ));
    return { id };
  },
});
const add = defineCapability({
  name: 'playbooks.task_add',
  title: 'Add a case task',
  description: 'Adds a new checklist task up to 240 characters. Each open case can hold 200 tasks.',
  scope: 'triage',
  write: true,
  input: z.strictObject({ case_id: z.guid(), title }),
  output: playbookTaskSchema,
  async handler(ctx, input) {
    await openCase(ctx.db, input.case_id);
    const { added, full } = await addTasks(ctx, input.case_id, [input.title], null);
    if (!added[0])
      throw new PanoptesError(
        'conflict',
        full ? 'The task limit was reached.' : 'This task already exists.'
      );
    return added[0];
  },
});
const update = defineCapability({
  name: 'playbooks.task_update',
  title: 'Complete or reopen a case task',
  description:
    'Updates the task status only when the record is still current and its case is open.',
  scope: 'triage',
  write: true,
  input: z.strictObject({
    case_id: z.guid(),
    id: z.guid(),
    revision: z.int().positive().max(2147483646),
    done: z.boolean(),
  }),
  output: playbookTaskSchema,
  async handler(ctx, input) {
    const { db, actor } = ctx;
    await openCase(db, input.case_id);
    const [row] =
      await db`update playbook_tasks set done=${input.done},revision=revision+1,updated_at=${ctx.now()},
   updated_by_kind=${actor.kind},updated_by_id=${actor.kind === 'system' ? null : actor.id}
   where id=${input.id} and case_id=${input.case_id} and revision=${input.revision}
   and done<>${input.done} returning *`;
    if (!row) {
      const found =
        await db`select 1 from playbook_tasks where id=${input.id} and case_id=${input.case_id}`;
      if (!found.length) throw new PanoptesError('not_found', 'No such task.');
      throw new PanoptesError('conflict', 'Reload the latest task revision.');
    }
    return playbookTaskFromRow(row);
  },
});
export const playbooksCapabilities = [list, runs, reviewRun, add, update] as const;
