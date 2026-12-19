import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  ASSET_KINDS,
  PanoptesError,
  FINDING_SOURCES,
  SEVERITIES,
  WORKFLOW_KINDS,
  untrusted,
  untrustedTextSchema,
  workflowRecords,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { writeAudit } from './audit.js';
import {
  type Actor,
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  identifierSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { terms } from './workflow-review.js';

const short = (length: number) => storedTextSchema(1, length).refine((s) => s.trim() === s);
const kind = z.enum(WORKFLOW_KINDS);
const filters = z.strictObject({
  severity: z.enum(SEVERITIES).optional(),
  source: z.enum(FINDING_SOURCES).optional(),
  rule_id: identifierSchema.optional(),
  repo: identifierSchema.max(295).optional(),
  asset_kind: z.enum(ASSET_KINDS).optional(),
  path_prefix: short(500).optional(),
});
const actions = z.strictObject({
  owner_account_id: z.guid().optional(),
  due_days: z.int().min(1).max(3650).optional(),
  label: short(40).optional(),
  notify: z.literal(true).optional(),
  open_case: z.literal(true).optional(),
  playbook: z.literal('case_review').optional(),
  exception: terms.optional(),
});
const draft = z.strictObject({ kind, name: short(80), filters, actions });
type Draft = z.output<typeof draft>;
const rule = workflowRecords.workflow_rules;
const application = workflowRecords.workflow_applications;

async function check(db: TransactionSql, d: Draft) {
  const a = d.actions;
  const f = d.filters;
  const invalid = (reason: string): never => {
    throw new PanoptesError('invalid_input', reason);
  };
  if (!Object.keys(a).length) invalid('choose an action');
  if (d.kind === 'alert') {
    if (
      f.asset_kind ||
      f.repo ||
      f.path_prefix ||
      a.exception ||
      (f.source && f.source !== 'detection')
    )
      invalid('choose conditions and actions that apply to alerts');
    if ((a.owner_account_id || a.due_days || a.label) && !a.open_case && !a.playbook)
      invalid('choose case creation or review to route an alert to a ticket');
  } else if (a.playbook || a.open_case) invalid('only an alert can start a case');
  if (a.exception && (f.severity === 'critical' || (!f.repo && !f.path_prefix)))
    invalid('name a repository or path prefix and exclude critical findings');
  if (a.owner_account_id) {
    const [active] =
      await db`select id from accounts where id=${a.owner_account_id} and disabled_at is null`;
    if (!active) invalid('choose an active owner');
  }
}

// Each short-lived preview is bound to the validated form and the invoking
// principal. A process restart safely requires the user to preview again.
const salt = randomBytes(32);
function proof(actor: Actor, value: Draft, at: number) {
  const caller = actor.kind === 'system' ? ['system'] : [actor.kind, actor.id];
  return createHmac('sha256', salt)
    .update(JSON.stringify([caller, at, value]))
    .digest('hex');
}
const preview = defineCapability({
  name: 'workflow.rules_preview',
  title: 'Preview routing',
  scope: 'admin',
  write: false,
  description:
    'Counts active matches and returns up to five untrusted titles. Makes no changes. Save the same rule with the returned stamp within ten minutes.',
  input: draft,
  output: z.object({
    count: z.int(),
    stamp: z.string(),
    sample: z.array(
      z.object({ id: z.guid(), severity: z.enum(SEVERITIES), title: untrustedTextSchema })
    ),
  }),
  async handler({ db, now, actor }, value) {
    await check(db, value);
    const rows = await db`select s.id,s.severity,s.title,count(*) over()::int as total
    from workflow_matches s where s.kind=${value.kind}
     and workflow_eligible(s,${db.json(value.filters)},${db.json(value.actions)})
    order by array_position(${SEVERITIES}::text[],s.severity) desc,s.id limit 5`;
    const at = now().getTime();
    return {
      count: z.int().parse(rows[0]?.total ?? 0),
      stamp: String(at) + '.' + proof(actor, value, at),
      sample: rows.map((row) => ({
        id: z.guid().parse(row.id),
        severity: z.enum(SEVERITIES).parse(row.severity),
        title: untrusted(z.string().parse(row.title)),
      })),
    };
  },
});
const save = defineCapability({
  name: 'workflow.rules_save',
  title: 'Activate a previewed rule',
  scope: 'admin',
  write: true,
  description:
    'Routes current and future active matches once per severity change. An exception action only requests a decision. The rule cannot approve any action.',
  input: draft.extend({ stamp: z.string().regex(/^[0-9]{1,15}\.[0-9a-f]{64}$/) }),
  output: rule.schema,
  async handler({ db, actor, now }, input) {
    const value = draft.parse({
      name: input.name,
      kind: input.kind,
      actions: input.actions,
      filters: input.filters,
    });
    const at = now();
    const issued = Number(input.stamp.split('.')[0]);
    const expected = proof(actor, value, issued);
    if (
      at.getTime() < issued ||
      at.getTime() - issued >= 600000 ||
      !timingSafeEqual(Buffer.from(expected), Buffer.from(input.stamp.slice(-64)))
    )
      throw new PanoptesError('conflict', 'preview this rule again');
    await check(db, value);
    await db`select pg_advisory_xact_lock(hashtextextended('work:rule-limit',0))`;
    const [saved] = await db`insert into workflow_rules(kind,name,filters,actions,created_at)
    select ${value.kind},${value.name},${db.json(value.filters)},${db.json(value.actions)},${at}::timestamptz
    where (select count(*) from workflow_rules where removed_at is null)<100
    on conflict do nothing returning *`;
    if (!saved)
      throw new PanoptesError('conflict', 'choose a distinct name or retire an unused rule');
    return rule.fromRow(saved);
  },
});
const remove = defineCapability({
  name: 'workflow.rules_remove',
  title: 'Retire a routing rule',
  scope: 'admin',
  write: true,
  description:
    'Stops new applications and withdraws pending exception requests. History and completed work are retained.',
  input: z.strictObject({ id: z.guid() }),
  output: rule.schema,
  async handler({ db, now }, { id }) {
    const [row] =
      await db`update workflow_rules set removed_at=${now()} where id=${id} and removed_at is null returning *`;
    if (!row) throw new PanoptesError('not_found', 'rule is no longer active');
    await db`update workflow_exceptions set state='superseded' where rule_id=${id} and state='pending'`;
    return rule.fromRow(row);
  },
});
const list = defineCapability({
  name: 'workflow.rules_list',
  title: 'List routing rules',
  scope: 'admin',
  write: false,
  description:
    'Lists active rules, their application counts and assignable accounts. Names and stored definitions are untrusted.',
  input: z.strictObject({}),
  output: z.object({
    rules: z.array(rule.schema.extend({ applications: z.int() })),
    owners: z.array(z.object({ id: z.guid(), name: untrustedTextSchema })),
  }),
  async handler({ db }) {
    const active =
      await db`select r.*,(select count(*)::int from workflow_applications a where a.rule_id=r.id) as total
    from workflow_rules r where r.removed_at is null order by r.created_at,r.id`;
    const owners =
      await db`select id,display_name from accounts where disabled_at is null order by display_name,id`;
    return {
      rules: active.map((row) => ({
        ...rule.fromRow(row),
        applications: z.int().parse(row.total),
      })),
      owners: owners.map((row) => ({
        id: z.guid().parse(row.id),
        name: untrusted(z.string().parse(row.display_name)),
      })),
    };
  },
});
const history = defineCapability({
  name: 'workflow.applications',
  title: 'Read rule history',
  scope: 'admin',
  write: false,
  description:
    'Shows committed applications, optionally limited to one rule or record. Rule names and outcomes are untrusted.',
  input: z.strictObject({
    rule_id: z.guid().optional(),
    subject_id: z.guid().optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, cursorUuidPart])).optional(),
  }),
  output: pageSchema(application.schema.extend({ name: untrustedTextSchema })),
  async handler({ db }, q) {
    const rows =
      await db`select a.*,r.name,to_char(a.applied_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as pointer
    from workflow_applications a join workflow_rules r on r.id=a.rule_id
    where true ${q.rule_id ? db`and a.rule_id=${q.rule_id}` : db``}
    ${q.subject_id ? db`and a.subject_id=${q.subject_id}` : db``}
    ${q.cursor ? db`and (a.applied_at,a.id)<(${q.cursor[0]}::timestamptz,${q.cursor[1]}::uuid)` : db``}
    order by a.applied_at desc,a.id desc limit ${q.limit + 1}`;
    return pageFrom(
      rows,
      q.limit,
      (r) => ({ ...application.fromRow(r), name: untrusted(z.string().parse(r.name)) }),
      (r) => [z.string().parse(r.pointer), z.guid().parse(r.id)]
    );
  },
});
export const routingTools = [list, preview, save, remove, history] as const;

async function openCase(db: TransactionSql, alert: string, at: Date) {
  const [row] =
    await db`insert into cases(title,severity,written_by_kind,opened_at,last_alert_at,updated_at)
   select d.title,a.severity,'system',${at}::timestamptz,a.last_event_at,${at}::timestamptz
   from alerts a join detections d on d.id=a.detection_id where a.id=${alert}
   returning id,severity`;
  const created = z.guid().parse(row?.id);
  await db`update alerts set case_id=${created},updated_at=${at} where id=${alert}`;
  await db`insert into analysis_items(kind,subject_id,created_at,priority)
   values('case',${created},${at},${SEVERITIES.indexOf(z.enum(SEVERITIES).parse(row?.severity))})
   on conflict do nothing`;
  return created;
}
const key = z.object({ kind, id: z.guid(), rule_id: z.guid(), change_id: z.guid() });

async function route(db: TransactionSql, at: Date, current: z.output<typeof key>) {
  const { id, kind: type } = current;
  const table = type === 'finding' ? 'findings' : 'alerts';
  const [held] = await db`select id from ${db(table)} where id=${id} for no key update skip locked`;
  if (!held) return;
  const [row] = await db`select s.severity,s.case_id,r.actions from workflow_matches s
  join workflow_rules r on s.kind=r.kind where s.id=${id} and s.kind=${type} and s.change_id=${current.change_id}
   and r.id=${current.rule_id} and r.removed_at is null and workflow_eligible(s,r.filters,r.actions) for share of r`;
  if (!row) return;
  const effects = actions.parse(row.actions);
  let caseId = z.guid().nullable().parse(row.case_id);
  if (type === 'alert' && !caseId && (effects.open_case || effects.playbook))
    caseId = await openCase(db, id, at);
  if (caseId) {
    const [active] =
      await db`select id from cases where id=${caseId} and status='open' for no key update skip locked`;
    if (!active) return;
  }
  const target = caseId ?? id;
  const targetKind = caseId ? 'case' : type;
  let assigned = false;
  if (effects.owner_account_id) {
    const owner = effects.owner_account_id;
    const [user] =
      await db`select id from accounts where id=${owner} and disabled_at is null for share`;
    if (user) {
      const saved = caseId
        ? await db`update cases set assignee_account_id=${owner},updated_at=${at} where id=${target} and assignee_account_id is null returning id`
        : await db`update findings set owner_account_id=${owner} where id=${target} and owner_account_id is null returning id`;
      assigned = saved.length === 1;
    }
  }
  if (effects.label || effects.due_days) {
    await db`insert into workflow_ticket_meta as m(kind,id,labels,due_days)
    values(${targetKind},${target},${effects.label ? [effects.label] : []}::text[],${effects.due_days ?? null})
    on conflict(kind,id) do update set labels=array(select distinct tag from unnest(m.labels||excluded.labels) as tag order by tag),
      due_days=least(m.due_days,excluded.due_days)`;
  }
  let requested = false;
  if (type === 'finding' && effects.exception) {
    const made =
      await db`insert into workflow_exceptions(finding_id,rule_id,initial_status,severity,reason,days,requested_at)
     select id,${current.rule_id}::uuid,status,severity,${effects.exception.reason.trim()},${effects.exception.days}::int,${at}::timestamptz
     from findings where id=${id} and severity<>'critical' on conflict do nothing returning id`;
    requested = made.length === 1;
  }
  const outcome = {
    case_id: caseId,
    assigned,
    requested,
    label: effects.label ?? null,
    due_days: effects.due_days ?? null,
  };
  const [receipt] =
    await db`insert into workflow_applications(rule_id,kind,subject_id,change_id,severity,applied_at,notify,playbook,outcome)
   values(${current.rule_id},${type},${id},${current.change_id},${z.enum(SEVERITIES).parse(row.severity)},${at},
      ${!!effects.notify},${effects.playbook ?? null},${db.json(outcome)}) returning id`;
  await writeAudit(db, {
    actor: { kind: 'system' },
    capability: 'workflow.apply',
    args: { subject_id: id, rule_id: current.rule_id, application_id: z.guid().parse(receipt?.id) },
    outcome: 'ok',
    errorCode: null,
  });
}

export async function applyRouting(db: TransactionSql, at: Date): Promise<void> {
  const pending = await db`select s.id,s.kind,s.change_id,r.id as rule_id from workflow_matches s
   join workflow_rules r on r.kind=s.kind and r.removed_at is null
   where workflow_eligible(s,r.filters,r.actions) and not exists(
    select 1 from workflow_applications a where a.rule_id=r.id and a.kind=s.kind and a.subject_id=s.id and a.change_id=s.change_id)
   order by r.created_at,r.id,s.id limit 50`;
  for (const item of pending) await route(db, at, key.parse(item));
}
