import {
  PanoptesError,
  EXCEPTION_STATES,
  untrusted,
  untrustedTextSchema,
  workflowRecords,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { writeAudit } from './audit.js';
import { actingAccountId } from './call-events.js';
import {
  actorAllows,
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import { addComment, note } from './findings.js';

const record = workflowRecords.workflow_exceptions;
export const terms = z.strictObject({ reason: note, days: z.int().min(1).max(90) });
const reviewWindow = 7 * 86400000;
const ask = defineCapability({
  name: 'workflow.exceptions_request',
  title: 'Request a timed exception',
  scope: 'triage',
  write: true,
  description:
    'Propose a temporary risk acceptance for an active, noncritical finding. The finding stays open during review. Requests lapse after seven days.',
  input: z.strictObject({ ...terms.shape, finding_id: z.guid() }),
  output: z.object({ id: z.guid() }),
  async handler({ actor, db, now }, input) {
    const author = actingAccountId(actor);
    if (!author) throw new PanoptesError('forbidden', 'a named requester is required');
    const [available] =
      await db`select id from accounts where id=${author} and disabled_at is null for share`;
    if (!available) throw new PanoptesError('forbidden', 'the requester must be active');
    const [item] = await db`select id from findings where id=${input.finding_id}
   and severity<>'critical' and status in ('open','triaged','awaiting_promotion') for update`;
    if (!item) throw new PanoptesError('invalid_input', 'choose an active noncritical finding');
    const [row] =
      await db`insert into workflow_exceptions(finding_id,initial_status,severity,reason,days,requested_at,requested_by_account_id)
    select id,status,severity,${input.reason.trim()},${input.days}::int,${now()}::timestamptz,${author}::uuid
    from findings where id=${input.finding_id} on conflict do nothing returning id`;
    if (!row) throw new PanoptesError('conflict', 'an exception is already pending or approved');
    return { id: z.guid().parse(row.id) };
  },
});

const request = record.schema.extend({
  title: untrustedTextSchema,
  requester: untrustedTextSchema,
  reviewer: untrustedTextSchema.nullable(),
  decision_by: z.date(),
  can_approve: z.boolean(),
  can_decline: z.boolean(),
});
const history = defineCapability({
  name: 'workflow.exceptions_list',
  title: 'Review exception history',
  scope: 'read',
  write: false,
  description:
    'Lists your requests, or the team history for administrators. Request and decision text is untrusted.',
  input: z.strictObject({
    state: z.enum(EXCEPTION_STATES).optional(),
    finding_id: z.guid().optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, cursorUuidPart])).optional(),
  }),
  output: pageSchema(request),
  async handler({ actor, db, now }, q) {
    const team = actorAllows(actor, 'admin');
    const caller = actingAccountId(actor);
    const at = now();
    const rows = await db`select x.*,f.title,coalesce(a.display_name,r.name) as submitted,
    b.display_name as reviewed,p.require_review,
    to_char(x.requested_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as pointer
    from workflow_exceptions x cross join workflow_policy p join findings f on f.id=x.finding_id
    left join accounts a on a.id=x.requested_by_account_id left join workflow_rules r on r.id=x.rule_id
    left join accounts b on b.id=x.reviewed_by_account_id
    where true
     ${team ? db`` : db`and x.requested_by_account_id=${caller}::uuid`}
     ${q.state ? db`and x.state=${q.state}` : db``}
     ${q.finding_id ? db`and x.finding_id=${q.finding_id}` : db``}
     ${q.cursor ? db`and (x.requested_at,x.id)<(${q.cursor[0]}::timestamptz,${q.cursor[1]}::uuid)` : db``}
    order by x.requested_at desc,x.id desc limit ${q.limit + 1}`;
    return pageFrom(
      rows,
      q.limit,
      (row) => {
        const item = record.fromRow(row);
        const cutoff = new Date(item.requested_at.getTime() + reviewWindow);
        const open = team && actor.kind === 'account' && item.state === 'pending' && cutoff > at;
        return {
          ...item,
          title: untrusted(z.string().parse(row.title)),
          requester: untrusted(z.string().parse(row.submitted)),
          reviewer: row.reviewed === null ? null : untrusted(z.string().parse(row.reviewed)),
          decision_by: cutoff,
          can_decline: open,
          can_approve: open && (!row.require_review || caller !== item.requested_by_account_id),
        };
      },
      (r) => [z.string().parse(r.pointer), z.guid().parse(r.id)]
    );
  },
});

const decide = defineCapability({
  name: 'workflow.exceptions_decide',
  title: 'Decide a timed request',
  scope: 'admin',
  write: true,
  mcp: false,
  accountOnly: true,
  description:
    'A signed-in administrator can approve or decline an unchanged request with a decision note. Approval is limited to the requested duration and ends on a change of severity.',
  input: z.strictObject({ id: z.guid(), decision: z.enum(['approve', 'decline']), note }),
  output: record.schema,
  async handler({ actor, db, now }, { id, decision, note: message }) {
    if (actor.kind !== 'account')
      throw new PanoptesError('forbidden', 'a signed-in reviewer is required');
    const [policy] = await db`select require_review from workflow_policy for share`;
    const [reviewer] =
      await db`select id from accounts where id=${actor.id} and role='admin' and disabled_at is null for share`;
    if (!reviewer) throw new PanoptesError('forbidden', 'an active administrator is required');
    // The finding is locked first, matching the change trigger and expiry path.
    const [finding] =
      await db`select f.* from findings f join workflow_exceptions x on f.id=x.finding_id where x.id=${id} for update of f`;
    if (!finding) throw new PanoptesError('not_found', 'request unavailable');
    const [stored] = await db`select * from workflow_exceptions where id=${id} for update`;
    const item = record.row.parse(stored);
    const at = now();
    if (
      item.state !== 'pending' ||
      item.requested_at.getTime() + reviewWindow <= at.getTime() ||
      finding.severity !== item.severity ||
      finding.status !== item.initial_status
    )
      throw new PanoptesError('conflict', 'the finding changed or this request is no longer open');
    const accepted = decision === 'approve';
    if (accepted && policy?.require_review !== false && item.requested_by_account_id === actor.id)
      throw new PanoptesError('forbidden', 'a different reviewer must approve this request');
    const expires = accepted ? new Date(at.getTime() + item.days * 86400000) : null;
    const [saved] =
      await db`update workflow_exceptions set state=${accepted ? 'approved' : 'declined'},
    reviewed_by_account_id=${actor.id},review_note=${message.trim()},decided_at=${at},expires_at=${expires}
    where id=${id} returning *`;
    if (expires) {
      await db`update findings set status='accepted_risk',suppressed_reason=${item.reason},resolved_at=${at}
      where id=${item.finding_id}`;
      const [rule] = item.rule_id
        ? await db`select name from workflow_rules where id=${item.rule_id}`
        : [];
      const source = rule ? ' Requested by rule "' + z.string().parse(rule.name) + '".' : '';
      await addComment(
        db,
        item.finding_id,
        actor,
        'Exception approved until ' + expires.toISOString() + '.' + source,
        at
      );
    }
    return record.fromRow(saved);
  },
});
export const reviewTools = [ask, history, decide] as const;

export async function endReviews(db: TransactionSql, at: Date): Promise<void> {
  const cutoff = new Date(at.getTime() - reviewWindow);
  const rows = await db`select x.id from workflow_exceptions x join findings f on f.id=x.finding_id
  where (x.state='pending' and x.requested_at<=${cutoff}) or (x.state='approved' and x.expires_at<=${at})
  order by coalesce(x.expires_at,x.requested_at),x.id limit 100 for update of f skip locked`;
  const system = { kind: 'system' } as const;
  for (const row of rows) {
    const [changed] = await db`update workflow_exceptions set state='expired'
    where id=${z.guid().parse(row.id)} and ((state='pending' and requested_at<=${cutoff}) or (state='approved' and expires_at<=${at})) returning *`;
    if (!changed) continue;
    const item = record.row.parse(changed);
    if (item.expires_at !== null) {
      const restored =
        await db`update findings set status=${item.initial_status},resolved_at=null,suppressed_reason=null
      where id=${item.finding_id} and status='accepted_risk' and resolved_at=${item.decided_at}
        and severity=${item.severity} and suppressed_reason=${item.reason} returning id`;
      if (restored.length)
        await addComment(
          db,
          item.finding_id,
          system,
          'The timed exception ended. This finding is active again.',
          at
        );
    }
    await writeAudit(db, {
      actor: system,
      capability: 'workflow.expire',
      args: { finding_id: item.finding_id, request_id: item.id },
      outcome: 'ok',
      errorCode: null,
    });
  }
}
