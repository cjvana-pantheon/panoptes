import { PanoptesError, untrusted, untrustedJson } from '@panoptes/core';
import {
  encodeSavedViewDefinition,
  savedDefinitionSchema,
  viewDetailSchema,
  viewKindSchema,
  viewNameSchema,
  viewSummarySchema,
  viewsRecords,
} from '@panoptes/core/views';
import { z } from 'zod';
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
  storedTextSchema,
  type HandlerCtx,
} from './define.js';
import { isAddressOrBlock } from './detect/net.js';

const session = { accountOnly: true, mcp: false } as const;
const read = { ...session, scope: 'read', write: false } as const;
const write = { ...session, scope: 'triage', write: true } as const;
const key = z.strictObject({ id: z.guid(), revision: z.int().positive() });
const row = viewsRecords.saved_event_views.row;
const listing = row
  .pick({ id: true, name: true, updated_at: true, shared: true, revision: true })
  .extend({
    owner: z.string(),
    kind: viewKindSchema,
    mine: z.boolean(),
    stamp: z.string(),
  });

// Writes always lock the account first. Disabling or demoting an owner uses
// the same order and withdraws its shares in the account transaction.
async function operator({ db, actor }: HandlerCtx, lock: boolean) {
  if (actor.kind !== 'account' || !actorAllows(actor, 'read'))
    throw new PanoptesError('forbidden', 'Sign in to use views.');
  const [account] = await db<{ id: string; role: string; display_name: string }[]>`
    select id,role,display_name from accounts where id=${actor.id} and disabled_at is null
    ${lock ? db`for update` : db``}`;
  if (!account) throw new PanoptesError('forbidden', 'An active account is required.');
  return account;
}
type Operator = Awaited<ReturnType<typeof operator>>;

function detail(raw: unknown, account: Operator, owner: string) {
  const r = row.parse(raw);
  return viewDetailSchema.parse({
    ...r,
    name: untrusted(r.name),
    definition: untrustedJson(r.definition),
    owner: untrusted(owner),
    kind: r.definition.kind,
    mine: r.owner_account_id === account.id,
  });
}

async function current(
  { db }: HandlerCtx,
  account: Operator,
  input: z.infer<typeof key>,
  edit: boolean
) {
  const [raw] = await db`
    select v.*,a.display_name as owner from saved_event_views v
    join accounts a on a.id=v.owner_account_id and a.disabled_at is null
    join accounts reader on reader.id=${account.id} and reader.disabled_at is null
    where v.id=${input.id} and (v.owner_account_id=${account.id} or (v.shared and a.role='admin'))
    ${edit ? db`for update of v` : db``}`;
  if (!raw) throw new PanoptesError('not_found', 'The view is unavailable.');
  const selected = row.extend({ owner: z.string() }).parse(raw);
  if (edit && selected.owner_account_id !== account.id)
    throw new PanoptesError('forbidden', 'Only the owner can edit this view.');
  if (selected.revision !== input.revision)
    throw new PanoptesError('conflict', 'Open the updated view before continuing.');
  return selected;
}

// All names and definitions use the existing redacted brief envelope. Audit
// rows retain the caller, action, view reference when known, and outcome.
const list = defineCapability({
  ...read,
  name: 'views.list',
  title: 'List saved event views',
  description:
    'Page through personal and shared views by type and optional name fragment. Filter values are omitted.',
  input: z.strictObject({
    kind: viewKindSchema,
    brief: z.strictObject({ query: storedTextSchema(0, 80) }).optional(),
    cursor: cursorSchema(z.tuple([cursorTimePart, cursorUuidPart])).optional(),
    limit: pageLimitSchema,
  }),
  output: pageSchema(viewSummarySchema),
  async handler(ctx, { kind, brief, cursor, limit }) {
    const { db } = ctx;
    const account = await operator(ctx, false);
    const q = brief?.query.trim() ?? '';
    const results = await db`
      select v.id,v.name,v.shared,v.updated_at,v.revision,
        coalesce(nullif(v.definition->>'surface',''),v.definition->>'kind') as kind,
        a.display_name as owner,v.owner_account_id=${account.id} as mine,
        to_char(v.updated_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as stamp
      from saved_event_views v join accounts a on a.id=v.owner_account_id and a.disabled_at is null
      join accounts reader on reader.id=${account.id} and reader.disabled_at is null
      where (v.owner_account_id=${account.id} or (v.shared and a.role='admin'))
        and coalesce(nullif(v.definition->>'surface',''),v.definition->>'kind')=${kind}
        ${q ? db`and strpos(lower(v.name),lower(${q}))>0` : db``}
        ${cursor ? db`and (v.updated_at,v.id)<(${cursor[0]}::timestamptz,${cursor[1]}::uuid)` : db``}
      order by v.updated_at desc,v.id desc limit ${limit + 1}`;
    return pageFrom(
      results.map((r) => listing.parse(r)),
      limit,
      (r) =>
        viewSummarySchema.parse({
          ...r,
          name: untrusted(r.name),
          owner: untrusted(r.owner),
        }),
      (r) => [r.stamp, r.id]
    );
  },
});
const get = defineCapability({
  ...read,
  name: 'views.get',
  title: 'Preview event view',
  description: 'Read one current view for local editing without executing its filters.',
  input: key,
  output: viewDetailSchema,
  async handler(ctx, input) {
    const account = await operator(ctx, false);
    const selected = await current(ctx, account, input, false);
    return detail(selected, account, selected.owner);
  },
});
async function uniqueName(
  { db }: HandlerCtx,
  account: Operator,
  name: string,
  kind: string,
  except?: string
) {
  const storageKind = kind === 'findings' ? 'search' : kind;
  const duplicate = await db`select 1 from saved_event_views where owner_account_id=${account.id}
    and definition->>'kind'=${storageKind} and lower(name)=lower(${name})
    ${except ? db`and id<>${except}` : db``} limit 1`;
  if (duplicate.length) throw new PanoptesError('conflict', 'Choose another view name.');
}
const save = defineCapability({
  ...write,
  name: 'views.save',
  title: 'Save view',
  description:
    'Save a private, fixed set of event search, hunt, or findings filter fields. No query is executed.',
  input: z.strictObject({
    brief: z.strictObject({ name: viewNameSchema, definition: savedDefinitionSchema }),
  }),
  output: viewDetailSchema,
  async handler(ctx, { brief: { name, definition } }) {
    const account = await operator(ctx, true);
    if (definition.kind === 'search' && definition.address && !isAddressOrBlock(definition.address))
      throw new PanoptesError('invalid_input', 'Use a valid address or block.');
    const stored = encodeSavedViewDefinition(definition);
    if (JSON.stringify(stored).length > 4096)
      throw new PanoptesError('invalid_input', 'View definition exceeds maximum size.');
    await uniqueName(ctx, account, name, definition.kind);
    const at = ctx.now();
    const [created] =
      await ctx.db`insert into saved_event_views(owner_account_id,name,definition,created_at,updated_at)
      values(${account.id},${name},${ctx.db.json(stored)},${at},${at}) returning *`;
    return detail(created, account, account.display_name);
  },
});
const rename = defineCapability({
  ...write,
  name: 'views.rename',
  title: 'Rename event view',
  description: 'Change the name of a view you own if the revision is current.',
  input: key.extend({ brief: z.strictObject({ name: viewNameSchema }) }),
  output: viewDetailSchema,
  async handler(ctx, input) {
    const account = await operator(ctx, true);
    const existing = await current(ctx, account, input, true);
    await uniqueName(ctx, account, input.brief.name, existing.definition.kind, existing.id);
    const [updated] =
      await ctx.db`update saved_event_views set name=${input.brief.name},updated_at=${ctx.now()},revision=revision+1
      where id=${input.id} and owner_account_id=${account.id} and revision=${input.revision} returning *`;
    if (!updated) throw new PanoptesError('conflict', 'The view changed.');
    return detail(updated, account, account.display_name);
  },
});
const share = defineCapability({
  ...write,
  name: 'views.share',
  title: 'Change team visibility',
  description:
    'An administrator who owns a view can grant read-only team visibility. An owner can withdraw it.',
  input: key.extend({ shared: z.boolean() }),
  output: viewDetailSchema,
  async handler(ctx, input) {
    const account = await operator(ctx, true);
    if (input.shared && (account.role !== 'admin' || !actorAllows(ctx.actor, 'admin')))
      throw new PanoptesError('forbidden', 'An administrator must own a shared view.');
    await current(ctx, account, input, true);
    const [updated] =
      await ctx.db`update saved_event_views set shared=${input.shared},updated_at=${ctx.now()},revision=revision+1
      where id=${input.id} and owner_account_id=${account.id} and revision=${input.revision} returning *`;
    if (!updated) throw new PanoptesError('conflict', 'The view changed.');
    return detail(updated, account, account.display_name);
  },
});
const remove = defineCapability({
  ...write,
  name: 'views.delete',
  title: 'Delete event view',
  description: 'Remove a view you own and its team access. Event records remain unchanged.',
  input: key,
  output: z.object({ deleted: z.literal(true) }),
  async handler(ctx, input) {
    const account = await operator(ctx, true);
    await current(ctx, account, input, true);
    const changed = await ctx.db`delete from saved_event_views
      where id=${input.id} and owner_account_id=${account.id} and revision=${input.revision}`;
    if (changed.count !== 1) throw new PanoptesError('conflict', 'The view changed.');
    return { deleted: true as const };
  },
});
export const viewsCapabilities = [list, get, save, rename, share, remove] as const;
