import { randomUUID } from 'node:crypto';
import { PanoptesError, RESPONSE_ACTION_STATES, untrusted } from '@panoptes/core';
import { z } from 'zod';
import {
  type HandlerCtx,
  CURSOR_TIME_FORMAT,
  actorAllows,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import {
  actionSchema,
  available,
  currentState,
  decisionDeadline,
  digestSchema,
  expireResponses,
  fingerprint,
  handoffActions,
  limits,
  manualSources,
  noteSchema,
  outcomes,
  saved,
  sourceSchema,
  summary,
  targetSchema,
} from './response-domain.js';

export { expireResponses } from './response-domain.js';

export const responseCatalog = defineCapability({
  name: 'response.catalog',
  title: 'Manual handoff options',
  description:
    'Read available operator tasks, environments, time limits and possible outcomes. This service never performs an external action.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: z.object({
    sources: z.array(sourceSchema),
    actions: z.array(
      z.object({
        action: actionSchema,
        title: z.string(),
        target_kind: z.string(),
        guidance: z.string(),
      })
    ),
    outcomes: z.array(z.enum(outcomes)),
    proposal_minutes: z.int(),
    approval_minutes: z.int(),
  }),
  handler() {
    return Promise.resolve({
      sources: [...manualSources],
      actions: [...handoffActions],
      outcomes: [...outcomes],
      proposal_minutes: limits.proposal / 60_000,
      approval_minutes: limits.approval / 60_000,
    });
  },
});

const cursor = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));
const listEntry = saved.extend({ display_name: z.string().nullable(), sort_time: z.string() });
export const responseList = defineCapability({
  name: 'response.list',
  title: 'Operator handoffs',
  description:
    'Read proposed work, decisions and operator evidence, ordered by proposal time. Filter by handoff, case or status.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    id: z.guid().optional(),
    case_id: z.guid().optional(),
    state: z.enum(RESPONSE_ACTION_STATES).optional(),
    limit: pageLimitSchema,
    cursor: cursor.optional(),
  }),
  output: pageSchema(summary),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const rows =
      await db`select r.*, a.display_name, to_char(r.created_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as sort_time
      from response_actions r left join accounts a on a.id=r.proposed_by_id
      where true
      ${input.id ? db`and r.id=${input.id}` : db``}
      ${input.case_id ? db`and r.case_id=${input.case_id}` : db``}
      ${
        input.state
          ? db`and (case when (r.state='proposed' and r.expires_at<=${now})
        or (r.state='approved' and r.approved_at<=${new Date(now.getTime() - limits.approval)})
        then 'expired' else r.state end)=${input.state}`
          : db``
      }
      ${input.cursor ? db`and (r.created_at,r.id)<(${input.cursor[0]}::timestamptz,${input.cursor[1]}::uuid)` : db``}
      order by r.created_at desc,r.id desc limit ${input.limit + 1}`;
    return pageFrom(
      rows.map((row) => listEntry.parse(row)),
      input.limit,
      (row) =>
        summary.parse({
          ...row,
          state: currentState(row, now),
          reason: untrusted(row.reason),
          proposer: row.display_name === null ? null : untrusted(row.display_name),
          outcome_note: row.result === null ? null : untrusted(row.result.note),
          review_until: decisionDeadline(row),
          valid: available(row, now),
        }),
      (row) => [row.sort_time, row.id]
    );
  },
});

const proposal = z.strictObject({
  source: sourceSchema,
  action: actionSchema,
  target_id: targetSchema,
  reason: noteSchema,
  case_id: z.guid().optional(),
  alert_id: z.guid().optional(),
});
const decision = z.strictObject({ id: z.guid(), digest: digestSchema });
const receipt = z.object({ id: z.guid(), state: z.enum(RESPONSE_ACTION_STATES) });
const permission = { scope: 'admin', write: true, accountOnly: true, mcp: false } as const;

async function operator({ actor, db }: HandlerCtx) {
  if (actor.kind !== 'account' || !actorAllows(actor, 'admin'))
    throw new PanoptesError('forbidden', 'Sign in as an administrator.');
  const [active] =
    await db`select id from accounts where id=${actor.id} and role='admin' and disabled_at is null for share`;
  if (!active) throw new PanoptesError('forbidden', 'An active administrator is required.');
  return actor.id;
}
async function linkedCase({ db }: HandlerCtx, input: z.infer<typeof proposal>) {
  let id = input.case_id?.toLowerCase() ?? null;
  if (input.alert_id) {
    const [alert] = await db<
      { case_id: string | null }[]
    >`select case_id from alerts where id=${input.alert_id} for share`;
    if (!alert) throw new PanoptesError('not_found', 'The alert was not found.');
    if (id !== null && id !== alert.case_id)
      throw new PanoptesError('invalid_input', 'Select the case associated with this alert.');
    id = alert.case_id;
  }
  if (id !== null) {
    const [item] = await db`select id from cases where id=${id}`;
    if (!item) throw new PanoptesError('not_found', 'The case was not found.');
  }
  return id;
}

export const responsePropose = defineCapability({
  ...permission,
  name: 'response.propose',
  title: 'Propose a handoff',
  description:
    'Sign in as an administrator to propose one manual task for one target. An identical open request returns its existing ID.',
  input: proposal,
  output: receipt.extend({ created: z.boolean() }),
  async handler(ctx, input) {
    const actor = await operator(ctx);
    const linked = await linkedCase(ctx, input);
    const { db } = ctx;
    const operation = handoffActions.find((task) => task.action === input.action);
    if (!operation) throw new PanoptesError('invalid_input', 'Unknown handoff.');
    const key = JSON.stringify(['response', input.source, input.action, input.target_id]);
    await db`select pg_advisory_xact_lock(hashtextextended(${key},0))`;
    const now = ctx.now();
    await expireResponses(db, now, input);
    const [existing] = await db`select id,state from response_actions where source=${input.source}
      and action=${input.action} and target_id=${input.target_id} and state in ('proposed','approved')`;
    if (existing) return { ...receipt.parse(existing), created: false };
    const row = {
      id: randomUUID(),
      source: input.source,
      action: input.action,
      target_kind: operation.target_kind,
      target_id: input.target_id,
      reason: input.reason.trim(),
      case_id: linked,
      alert_id: input.alert_id?.toLowerCase() ?? null,
      proposed_by_kind: 'account' as const,
      proposed_by_id: actor,
      created_at: now,
      updated_at: now,
      expires_at: new Date(now.getTime() + limits.proposal),
    };
    await db`insert into response_actions ${db({ ...row, digest: fingerprint(row) })}`;
    return { id: row.id, state: 'proposed' as const, created: true };
  },
});

async function review(
  ctx: HandlerCtx,
  input: z.infer<typeof decision>,
  expected: 'proposed' | 'approved'
) {
  const actor = await operator(ctx);
  const [record] = await ctx.db`select * from response_actions where id=${input.id} for update`;
  if (!record) throw new PanoptesError('not_found', 'No such handoff.');
  const row = saved.parse(record);
  const now = ctx.now();
  if (row.state !== expected || !available(row, now) || row.digest !== input.digest)
    throw new PanoptesError(
      'conflict',
      'The handoff changed or expired. Refresh and review it again.'
    );
  return { actor, row, now };
}

export const responseApprove = defineCapability({
  ...permission,
  name: 'response.approve',
  title: 'Approve one handoff',
  description:
    'Approve exactly the reviewed task once, for ten minutes. Type the full production source when applicable.',
  input: decision.extend({ confirmation: sourceSchema.optional() }),
  output: receipt,
  async handler(ctx, input) {
    const { actor, row, now } = await review(ctx, input, 'proposed');
    if (row.source === 'manual-production' && input.confirmation !== row.source)
      throw new PanoptesError('invalid_input', 'Type the production source exactly.');
    await ctx.db`update response_actions set state='approved',approved_digest=${row.digest},approved_at=${now},
      approved_by_account_id=${actor},updated_at=${now} where id=${row.id}`;
    return { id: row.id, state: 'approved' as const };
  },
});

export const responseReject = defineCapability({
  ...permission,
  name: 'response.reject',
  title: 'Reject one handoff',
  description: 'Close a pending handoff without approving work.',
  input: decision,
  output: receipt,
  async handler(ctx, input) {
    const { actor, row, now } = await review(ctx, input, 'proposed');
    await ctx.db`update response_actions set state='rejected',rejected_by_account_id=${actor},
      finished_at=${now},updated_at=${now} where id=${row.id}`;
    return { id: row.id, state: 'rejected' as const };
  },
});

export const responseRecord = defineCapability({
  ...permission,
  name: 'response.record',
  title: 'Record an outcome',
  description:
    'Only the approving operator can record one observed outcome with evidence before the approval expires.',
  input: decision.extend({ outcome: z.enum(outcomes), note: noteSchema }),
  output: receipt,
  async handler(ctx, input) {
    const { actor, row, now } = await review(ctx, input, 'approved');
    if (row.approved_by_account_id !== actor)
      throw new PanoptesError('forbidden', 'Only the approving operator can record this result.');
    const updated =
      await ctx.db`update response_actions r set state=${input.outcome},started_at=${now},finished_at=${now},
        updated_at=${now},result=${ctx.db.json({ note: input.note.trim() })}
      where r.id=${row.id} and r.state='approved' and r.started_at is null and r.approved_by_account_id=${actor}
      and exists (select 1 from audit_log l where l.actor_kind='account' and l.actor_id=${actor}
        and l.capability='response.approve' and l.outcome='ok'
        and lower(l.args->'input'->>'id')=r.id::text and l.args->'input'->>'digest'=r.digest)
      returning id`;
    if (!updated.length) throw new PanoptesError('conflict', 'No matching approval was found.');
    return { id: row.id, state: input.outcome };
  },
});

export const responseCapabilities = [
  responseCatalog,
  responseList,
  responsePropose,
  responseApprove,
  responseReject,
  responseRecord,
] as const;
