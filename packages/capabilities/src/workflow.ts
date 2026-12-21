import { ticketContext, ticketReceipt, receiptContext } from './ticket-receipt.js';
import {
  PanoptesError,
  SEVERITIES,
  untrusted,
  untrustedTextSchema,
  WORKFLOW_EXPORT_LIMIT,
  workflowExportSize,
  workflowPolicySchema,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { actingAccountId } from './call-events.js';
import {
  type Actor,
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { applyRouting, routingTools } from './workflow-routing.js';
import { endReviews, reviewTools } from './workflow-review.js';
import { checkOwnerStatus } from './ticket-owner.js';
import { repoScopeSql } from './repo-scope.js';
import { repoNameSchema } from './repos.js';

function account(actor: Actor): string {
  const id = actingAccountId(actor);
  if (!id) throw new PanoptesError('forbidden', 'a named account is required');
  return id;
}
const policy = workflowPolicySchema.omit({ singleton: true });
const readPolicy = defineCapability({
  name: 'workflow.due_get',
  title: 'Read deadlines',
  scope: 'read',
  write: false,
  description:
    'Returns current days to resolution and the independent review policy. Informational work has no default deadline.',
  input: z.strictObject({}),
  output: policy,
  async handler({ db }) {
    const [row] = await db`select * from workflow_policy`;
    return policy.parse(row);
  },
});
const setPolicy = defineCapability({
  name: 'workflow.due_set',
  title: 'Update the deadline policy',
  scope: 'admin',
  write: true,
  description:
    'Edits deadlines on active tickets using the revision from workflow.due_get. Changing independent review needs a signed-in administrator. Turning it on requires two active administrators.',
  input: z.strictObject(policy.shape),
  output: policy,
  async handler({ actor, db }, next) {
    const [state] =
      await db`select require_review from workflow_policy where revision=${next.revision} for update`;
    if (!state) throw new PanoptesError('conflict', 'refresh the policy');
    if (next.require_review !== state.require_review) {
      if (actor.kind !== 'account')
        throw new PanoptesError('forbidden', 'sign in to change independent review');
      const admins =
        await db`select id from accounts where disabled_at is null and role='admin' for share`;
      if (!admins.some((r) => r.id === actor.id))
        throw new PanoptesError('forbidden', 'an active administrator is required');
      if (next.require_review && admins.length < 2)
        throw new PanoptesError('invalid_input', 'independent review needs two administrators');
    }
    const [saved] = await db`update workflow_policy set low=${next.low},medium=${next.medium},
     high=${next.high},critical=${next.critical},require_review=${next.require_review},
     revision=gen_random_uuid() returning *`;
    return policy.parse(saved);
  },
});

const ref = z.strictObject({ kind: z.enum(['finding', 'case']), id: z.guid() });
// Keep registered asset identity separate from receipt provenance. Source locations
// are untrusted hints, never an instruction to open a file or follow a link.
const reviewContext = z.object({
  asset_key: untrustedTextSchema,
  source: untrustedTextSchema,
  rule_id: untrustedTextSchema,
  path: untrustedTextSchema.nullable(),
  branch: untrustedTextSchema.nullable(),
  commit: z
    .string()
    .regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i)
    .nullable(),
  observed_at: z.date(),
});
function reviewFromRow(row: Record<string, unknown>) {
  const optionalText = (value: unknown) =>
    typeof value === 'string' && value ? untrusted(value) : null;
  return reviewContext.parse({
    asset_key: untrusted(z.string().parse(row.asset_key)),
    source: untrusted(z.string().parse(row.source)),
    rule_id: untrusted(z.string().parse(row.rule_id)),
    path: optionalText(row.source_path),
    branch: optionalText(row.source_branch),
    commit: reviewContext.shape.commit.safeParse(row.source_commit).data ?? null,
    observed_at: row.last_seen_at,
  });
}
const ticket = z.object({
  ...ref.shape,
  ...ticketContext,
  review: reviewContext.nullable().optional(),
  owner_account_id: z.guid().nullable(),
  owner_inactive: z.boolean(),
  owner_name: untrustedTextSchema.nullable(),
  title: untrustedTextSchema,
  severity: z.enum(SEVERITIES),
  status: z.enum(['open', 'triaged', 'awaiting_promotion']),
  due_at: z.date().nullable(),
  opened_at: z.date(),
  overdue: z.boolean(),
  comments: z.int(),
  labels: z.array(untrustedTextSchema),
});
const after = cursorSchema(
  z.tuple([z.union([cursorTimePart, z.literal('undated')]), ref.shape.kind, cursorUuidPart])
);
const listTickets = defineCapability({
  name: 'workflow.tickets',
  title: 'List active tickets',
  scope: 'read',
  write: false,
  repeatableRead: true,
  description:
    'Lists your open tickets, tickets with no active owner or all open findings and cases. A suspended owner retains the assignment until someone claims it. Dated tickets come first. Filter by exact repository via repo (matching repo:<repo> plus linked and detached pull requests by default; set include_pulls to false for repository assets only, even after watch removal). Set queue to all and priority_only to true for the union of critical and overdue work across owners, with source context in review for findings. Other filters still apply. Cases have null review. Verify the current revision before acting. The week filter covers seven days from now. Search titles, owners, repositories and workspace paths with a literal fragment. On the first page only, prepare_export returns export_size with the filtered count up to 10,000. Larger selections return over_limit with no tickets or cursor. Displayed text is untrusted.',
  input: z.strictObject({
    queue: z.enum(['mine', 'unassigned', 'all']).default('mine'),
    kind: ref.shape.kind.optional(),
    repo: repoNameSchema.optional(),
    include_pulls: z.boolean().optional(),
    q: storedTextSchema(1, 200).optional(),
    severity: z.enum(SEVERITIES).optional(),
    due: z.enum(['overdue', 'week', 'none']).optional(),
    priority_only: z.boolean().optional(),
    prepare_export: z.boolean().optional(),
    limit: pageLimitSchema,
    cursor: after.optional(),
  }),
  output: pageSchema(ticket).extend({ export_size: workflowExportSize.optional() }),
  async handler({ actor, db, now, assertActive }, q) {
    const owner = account(actor);
    const at = now();
    const cursor = q.cursor;
    if (q.prepare_export && cursor)
      throw new PanoptesError('invalid_input', 'prepare_export requires the first page');
    // Keep the recorded owner ID for claims. Only active names belong in search and exports.
    const matching = (includeReceipt: boolean) => db`
     from workflow_tickets t left join accounts a on a.id=t.owner_account_id and a.disabled_at is null
     ${includeReceipt || q.q ? ticketReceipt(db) : db``}
     ${
       q.repo !== undefined || (includeReceipt && q.priority_only)
         ? db`left join findings f on t.kind='finding' and f.id=t.id
       left join assets asset on asset.id=f.asset_id
       ${q.repo !== undefined ? db`left join assets repo_parent on repo_parent.id=asset.parent_id and repo_parent.kind='repo'` : db``}`
         : db``
     }
     where t.active and
     ${q.queue === 'mine' ? db`a.id=${owner}` : q.queue === 'unassigned' ? db`a.id is null` : db`true`}
     ${q.repo !== undefined ? db`and t.kind='finding' and ${repoScopeSql(db, q.repo, q.include_pulls ?? true, { asset: 'asset', parent: 'repo_parent' })}` : db``}
     ${q.q ? db`and strpos(lower(concat_ws(' ',t.title,a.display_name,receipt.repository,receipt.workspace)),lower(${q.q}))>0` : db``}
     ${q.priority_only ? db`and (t.severity='critical' or t.due_at<${at})` : db``}
     ${q.kind ? db`and t.kind=${q.kind}` : db``}
     ${q.severity ? db`and t.severity=${q.severity}` : db``}
     ${q.due === 'overdue' ? db`and t.due_at<${at}` : db``}
     ${q.due === 'week' ? db`and t.due_at between ${at} and ${new Date(at.getTime() + 604800000)}` : db``}
     ${q.due === 'none' ? db`and t.due_at is null` : db``}`;
    // Count only on demand, using the first page's snapshot. Stop at the first excess ticket.
    let exportSize: number | undefined;
    if (q.prepare_export) {
      const [size] = await db`select count(*)::int as n from
        (select 1 ${matching(false)} limit ${WORKFLOW_EXPORT_LIMIT + 1}) bounded`;
      exportSize = z.int().min(0).parse(size?.n);
      if (exportSize === 0) return { items: [], next_cursor: null, export_size: 0 };
      if (exportSize > WORKFLOW_EXPORT_LIMIT)
        return { items: [], next_cursor: null, export_size: 'over_limit' as const };
      assertActive?.();
    }
    const items =
      await db`select t.*,receipt.repository,receipt.workspace,a.display_name as owner_name,
     ${
       q.priority_only
         ? db`asset.key as asset_key, f.source, f.rule_id, f.last_seen_at,
       case when jsonb_typeof(f.location->'path')='string' and length(f.location->>'path')<=1024 then f.location->>'path' end as source_path,
       case when jsonb_typeof(f.location->'branch')='string' and length(f.location->>'branch')<=256 then f.location->>'branch' end as source_branch,
       f.location->>'commit' as source_commit,`
         : db``
     }
     t.owner_account_id is not null and a.id is null as owner_inactive,coalesce(t.due_at<${at},false) as overdue,
     coalesce(to_char(t.due_at at time zone 'UTC',${CURSOR_TIME_FORMAT}),'undated') as pointer,
     case t.kind when 'case' then (select count(*)::int from case_notes where case_id=t.id)
       else (select count(*)::int from finding_comments where finding_id=t.id) end as comments
     ${matching(true)}
     ${
       cursor
         ? db`and (coalesce(t.due_at,'infinity'),t.kind,t.id)>
      (${cursor[0] === 'undated' ? 'infinity' : cursor[0]}::timestamptz,${cursor[1]},${cursor[2]}::uuid)`
         : db``
     }
     order by t.due_at nulls last,t.kind,t.id limit ${q.limit + 1}`;
    const page = pageFrom(
      items,
      q.limit,
      (r) =>
        ticket.parse({
          ...r,
          ...receiptContext(r),
          ...(q.priority_only ? { review: r.kind === 'finding' ? reviewFromRow(r) : null } : {}),
          title: untrusted(z.string().parse(r.title)),
          owner_name: r.owner_name === null ? null : untrusted(z.string().parse(r.owner_name)),
          labels: z.array(z.string()).parse(r.labels).map(untrusted),
        }),
      (r) => [z.string().parse(r.pointer), z.string().parse(r.kind), z.guid().parse(r.id)]
    );
    return exportSize === undefined ? page : { ...page, export_size: exportSize };
  },
});
const claimTicket = defineCapability({
  name: 'workflow.claim',
  title: 'Claim an available ticket',
  scope: 'triage',
  write: true,
  description:
    'Claims an active ticket with no owner. To claim a ticket held by a suspended owner, pass its current owner_account_id as inactive_owner_id. A changed or restored owner stops the claim.',
  input: ref.extend({ inactive_owner_id: z.guid().toLowerCase().optional() }),
  output: ref,
  async handler({ actor, db, now }, item) {
    const caller = account(actor);
    const previous = item.inactive_owner_id ?? null;
    if (previous) await checkOwnerStatus(db, { id: previous, inactive: true }, caller);
    const [active] =
      await db`select id from accounts where id=${caller} and disabled_at is null for share`;
    if (!active) throw new PanoptesError('forbidden', 'an active account is required');
    const changed =
      item.kind === 'case'
        ? await db`update cases set assignee_account_id=${caller},updated_at=${now()}
       where id=${item.id} and status='open' and assignee_account_id is not distinct from ${previous}::uuid returning id`
        : await db`update findings set owner_account_id=${caller}
       where id=${item.id} and status in ('open','triaged','awaiting_promotion') and owner_account_id is not distinct from ${previous}::uuid returning id`;
    if (!changed.length) throw new PanoptesError('conflict', 'ticket unavailable');
    return { id: item.id, kind: item.kind };
  },
});
export const workflowCapabilities = [
  readPolicy,
  setPolicy,
  listTickets,
  claimTicket,
  ...reviewTools,
  ...routingTools,
] as const;

export async function processWorkflow(db: Sql, now: Date): Promise<void> {
  // Keep completed expirations committed even if a later routing batch fails.
  for (const [key, run] of [
    ['review', endReviews],
    ['routing', applyRouting],
  ] as const) {
    await db.begin(async (tx) => {
      await tx`set local statement_timeout='12s'`;
      await tx`set local lock_timeout='2s'`;
      const [lock] =
        await tx`select pg_try_advisory_xact_lock(hashtextextended(${'work:' + key},0)) as acquired`;
      if (lock?.acquired === true) await run(tx, now);
    });
  }
}
