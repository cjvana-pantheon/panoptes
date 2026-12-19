import { createHash, randomUUID } from 'node:crypto';
import {
  PanoptesError,
  FINDING_STATUSES,
  SEVERITIES,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { TICKET_PROVIDERS, TICKET_STATES, sharingRecords, ticketKey } from '@panoptes/core/sharing';
import { z } from 'zod';
import { auditText } from './audit.js';
import {
  actorAllows,
  cursorSchema,
  cursorUuidPart,
  defineCapability,
  type HandlerCtx,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';

const manual = { accountOnly: true, mcp: false } as const;
const record = sharingRecords.sharing_events;
const withOperator = record.schema.extend({ operator: untrustedTextSchema });
const key = z.strictObject({ finding_id: z.guid() });
const checked = key.extend({ revision: z.string().regex(/^[a-f0-9]{64}$/) });
const format = z.enum(['markdown', 'json']);
const document = z.object({ markdown: untrustedTextSchema, json: untrustedTextSchema });
const activeLimit = 20;
const current = z.object({
  id: z.guid(),
  owner_account_id: z.guid().nullable(),
  severity: z.enum(SEVERITIES),
  status: z.enum(FINDING_STATUSES),
  last_seen_at: z.date(),
  first_seen_at: z.date(),
  due_at: z.date().nullable(),
  rule_id: z.string(),
  observation: z.string(),
  sequence_no: z.int(),
  receipt: z.guid().nullable(),
  repository: z.string().nullable(),
  workspace: z.string().nullable(),
  commit_sha: z.string().nullable(),
  path: z.string().nullable(),
  line: z.int().nullable(),
});
type Current = z.output<typeof current>;

function safe(value: string | null, pattern: RegExp) {
  return value && pattern.test(value) && auditText(value) === value ? value : undefined;
}
function relative(value: string | null) {
  const path = safe(value, /^[A-Za-z0-9_.+-]+(?:\/[A-Za-z0-9_.+-]+)*$/);
  if (!path || path.length > 500 || path.split('/').some((v) => v === '.' || v === '..')) return;
  return path;
}

// Only project a short list of fields. In particular the report's title,
// body, comments, evidence and arbitrary location JSON never enter a draft.
function render(item: Current) {
  const path = relative(item.path);
  const rule = safe(item.rule_id, /^(?:ci:)?[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/);
  const values = {
    rule,
    severity: item.severity,
    status: item.status,
    repository: relative(item.repository),
    workspace: item.workspace === '.' ? '.' : relative(item.workspace),
    path,
    line: path ? (item.line ?? undefined) : undefined,
    commit: safe(item.commit_sha, /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/),
    first_seen: item.first_seen_at.toISOString(),
    due: item.due_at?.toISOString(),
  };
  const title = 'Review ' + item.severity + ' finding ' + item.id.slice(0, 8);
  const next =
    'Check the report, agree on the follow-up and record the outcome on the original finding.';
  const lines = Object.entries(values).flatMap(([field, value]) =>
    value === undefined ? [] : ['- ' + field.replace('_', ' ') + ' `' + String(value) + '`']
  );
  return {
    markdown: untrusted(['# ' + title, '', ...lines, '', next, ''].join('\n')),
    json: untrusted(JSON.stringify({ title, ...values, next }, null, 2) + '\n'),
  };
}

function event(raw: unknown) {
  return {
    ...record.fromRow(raw),
    operator: untrusted(z.object({ operator: z.string() }).parse(raw).operator),
  };
}

async function account(ctx: HandlerCtx, write: boolean) {
  if (ctx.actor.kind !== 'account') throw new PanoptesError('forbidden', 'an account is required');
  const { db, actor } = ctx;
  const [person] =
    await db`select id,role from accounts where id=${actor.id} and disabled_at is null
  ${write ? db`for share` : db``}`;
  if (!person) throw new PanoptesError('forbidden', 'account unavailable');
  return { id: actor.id, admin: person.role === 'admin' && actorAllows(actor, 'admin') };
}

async function inspect(ctx: HandlerCtx, finding: string, revision?: string) {
  const { db, actor } = ctx;
  const user = await account(ctx, revision !== undefined);
  if (revision !== undefined) {
    // Serialize this finding's changes. Read the link sequence in a new
    // statement so a waiter sees any change committed by the prior writer.
    await db`select id from findings where id=${finding} for no key update`;
    await db`select revision from workflow_policy for share`;
  }
  const [raw] =
    await db`select f.id,f.owner_account_id,f.severity,f.status,f.rule_id,f.first_seen_at,
 f.last_seen_at,f.xmin::text as observation,t.due_at,context.*,
 coalesce((select max(sequence_no) from sharing_events where finding_id=f.id),0) as sequence_no
 from findings f join workflow_tickets t on t.kind='finding' and t.id=f.id
 left join lateral (
   select r.id as receipt,r.repository,r.workspace,r.commit_sha,e.path,e.line
   from intake_entries e join intake_reports r on r.id=e.report_id where e.finding_id=f.id
   order by r.created_at desc,r.id desc limit 1
 ) context on true where f.id=${finding}`;
  if (!raw) throw new PanoptesError('not_found', 'finding unavailable');
  const item = current.parse(raw);
  const canEdit = actorAllows(actor, 'triage') && (user.admin || user.id === item.owner_account_id);
  const proof = createHash('sha256')
    .update(JSON.stringify([user, item]))
    .digest('hex');
  if (revision !== undefined) {
    if (!canEdit) throw new PanoptesError('forbidden', 'ask the assignee or an administrator');
    if (revision !== proof)
      throw new PanoptesError('conflict', 'review the current finding and ticket list');
  }
  return { item, revision: proof, canEdit, user };
}

async function active({ db }: HandlerCtx, item: Current) {
  const rows = await db`select changes.*,a.display_name as operator from (
    select distinct on (link_id) * from sharing_events
    where finding_id=${item.id} and sequence_no<=${item.sequence_no}
    order by link_id,sequence_no desc
  ) changes join accounts a on a.id=changes.actor_account_id
  where changes.action<>'removed' order by changes.sequence_no desc limit ${activeLimit + 1}`;
  if (rows.length > activeLimit) throw new PanoptesError('conflict', 'too many active references');
  return rows.map(event);
}

const preview = defineCapability({
  ...manual,
  name: 'sharing.preview',
  title: 'Preview a developer handoff',
  scope: 'read',
  write: false,
  description:
    'Reads local ticket references. The current assignee and administrators can also preview a short issue. Drafts, names and references are untrusted.',
  input: key,
  output: z.object({
    revision: checked.shape.revision,
    links: z.array(withOperator),
    limit: z.int(),
    draft: document.nullable(),
  }),
  async handler(ctx, { finding_id }) {
    const { item, revision, canEdit } = await inspect(ctx, finding_id);
    return {
      revision,
      links: await active(ctx, item),
      limit: activeLimit,
      draft: canEdit ? render(item) : null,
    };
  },
});

const prepare = defineCapability({
  ...manual,
  name: 'sharing.prepare',
  title: 'Prepare a local issue file or copy',
  scope: 'triage',
  write: true,
  description:
    'Checks current access and the reviewed revision before returning the exact untrusted issue text. Audits the request without saving its contents or sending it to a provider.',
  input: checked.extend({ format, method: z.enum(['copy', 'file']) }),
  output: z.object({ content: untrustedTextSchema }),
  async handler(ctx, q) {
    const { item } = await inspect(ctx, q.finding_id, q.revision);
    return { content: render(item)[q.format] };
  },
});

const state = z.enum(TICKET_STATES);
const change = z.discriminatedUnion('action', [
  z.strictObject({
    action: z.literal('linked'),
    provider: z.enum(TICKET_PROVIDERS),
    reference: storedTextSchema(1, 153),
    state,
  }),
  z.strictObject({ action: z.literal('updated'), link_id: z.guid(), state }),
  z.strictObject({ action: z.literal('removed'), link_id: z.guid() }),
]);
const recordChange = defineCapability({
  ...manual,
  name: 'sharing.record',
  title: 'Track an existing issue',
  scope: 'triage',
  write: true,
  description:
    'Append one local link, status change or removal. The signed-in assignee or administrator must supply the reviewed revision. This never changes the external issue or the finding.',
  input: checked.extend({ change }),
  output: record.schema,
  async handler(ctx, { finding_id, revision, change }) {
    const { item, user } = await inspect(ctx, finding_id, revision);
    const links = await active(ctx, item);
    let link;
    if (change.action === 'linked') {
      const reference = ticketKey(change.provider, change.reference);
      if (!reference || auditText(change.reference) !== change.reference)
        throw new PanoptesError('invalid_input', 'enter a ticket key');
      if (
        links.length >= activeLimit ||
        links.some((l) => l.provider === change.provider && l.reference.text === reference)
      ) {
        throw new PanoptesError(
          'conflict',
          'the ticket is already linked or the limit was reached'
        );
      }
      link = { id: randomUUID(), provider: change.provider, reference, state: change.state };
    } else {
      const existing = links.find((l) => l.link_id === change.link_id);
      if (!existing) throw new PanoptesError('conflict', 'the ticket is no longer linked');
      if (change.action === 'updated' && existing.state === change.state)
        throw new PanoptesError('invalid_input', 'choose a different status');
      link = {
        id: existing.link_id,
        provider: existing.provider,
        reference: existing.reference.text,
        state: change.action === 'removed' ? existing.state : change.state,
      };
    }
    const [saved] = await ctx.db`insert into sharing_events
   (finding_id,actor_account_id,link_id,sequence_no,provider,reference,state,action,at)
   values(${finding_id},${user.id},${link.id},${item.sequence_no + 1},${link.provider},${link.reference},${link.state},${change.action},${ctx.now()}) returning *`;
    return record.fromRow(saved);
  },
});
const history = defineCapability({
  ...manual,
  name: 'sharing.history',
  title: 'Read local issue history',
  scope: 'read',
  write: false,
  description:
    'Lists the most recent operator decisions first, including removed references. Names and references are untrusted.',
  input: key.extend({
    limit: pageLimitSchema,
    cursor: cursorSchema(
      z.tuple([
        cursorUuidPart,
        z
          .string()
          .regex(/^[1-9][0-9]{0,9}$/)
          .refine((v) => Number(v) <= 2147483647),
      ])
    ).optional(),
  }),
  output: pageSchema(withOperator),
  async handler(ctx, { finding_id, limit, cursor }) {
    await account(ctx, false);
    if (cursor && cursor[0] !== finding_id)
      throw new PanoptesError('invalid_input', 'choose a cursor for this finding');
    const { db } = ctx;
    const rows = await db`select x.*,a.display_name as operator from sharing_events x
     join accounts a on a.id=x.actor_account_id where x.finding_id=${finding_id}
     ${cursor ? db`and x.sequence_no<${Number(cursor[1])}` : db``}
     order by x.sequence_no desc limit ${limit + 1}`;
    return pageFrom(rows, limit, event, (r) => [finding_id, String(z.int().parse(r.sequence_no))]);
  },
});
export const sharingCapabilities = [preview, prepare, recordChange, history] as const;
