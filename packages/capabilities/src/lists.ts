import {
  ACTOR_KINDS,
  PanoptesError,
  LIST_VALUE_TYPES,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import {
  type HandlerCtx,
  cursorSchema,
  defineCapability,
  encodeCursor,
  pageLimitSchema,
  storedTextSchema,
} from './define.js';
import { isoTimeSchema } from './events.js';
import { LIST_NAME_PATTERN, normaliseValue, TEAM_ADMINS } from './detect/lists.js';

const name = z.string().regex(LIST_NAME_PATTERN);
const entry = storedTextSchema(1, 300);
const record = z.object({
  id: z.guid(),
  name,
  value_type: z.enum(LIST_VALUE_TYPES),
  description: z.string().nullable(),
  updated_at: z.date(),
});
const info = record.omit({ id: true }).extend({
  derived: z.boolean(),
  updated_at: z.date().nullable(),
  description: untrustedTextSchema.nullable(),
});
const item = z.object({
  value: untrustedTextSchema,
  reason: untrustedTextSchema.nullable(),
  added_by_kind: z.enum(ACTOR_KINDS),
  added_at: z.date().nullable(),
  expires_at: z.date().nullable(),
  expired: z.boolean(),
});
const builtIn = {
  name: TEAM_ADMINS,
  value_type: 'identity',
  derived: true,
  updated_at: null,
  description: untrusted('Identities marked as team administrators in the current metadata.'),
} as const;
function label(row: z.infer<typeof record>) {
  return {
    name: row.name,
    value_type: row.value_type,
    updated_at: row.updated_at,
    derived: false,
    description: row.description ? untrusted(row.description) : null,
  };
}
function guard(key: string) {
  if (key === TEAM_ADMINS)
    throw new PanoptesError('conflict', 'Team membership is maintained from identity metadata.');
}
async function getList(ctx: HandlerCtx, key: string, lock = false) {
  if (lock) guard(key);
  const db = ctx.db;
  const [row] =
    await db`select * from reference_lists where name=${key} ${lock ? db`for update` : db``}`;
  if (!row) throw new PanoptesError('not_found', 'No list with that name.');
  return record.parse(row);
}
export const listsList = defineCapability({
  name: 'lists.list',
  title: 'List references',
  description:
    'Shows custom reference lists and the read-only team administrator list. Expired entries remain visible but do not match.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: z.object({ items: z.array(info.extend({ entries: z.int(), active: z.int() })) }),
  async handler(ctx) {
    const [team] = await ctx.db<
      { total: number }[]
    >`select count(*)::int total from identities where team_admin`;
    const rows = await ctx.db`select l.*,count(e.id)::int entries,
     count(e.id) filter(where e.expires_at is null or e.expires_at>${ctx.now()})::int active
     from reference_lists l left join reference_list_entries e on e.list_id=l.id group by l.id order by l.name`;
    return {
      items: [
        { ...builtIn, entries: team?.total ?? 0, active: team?.total ?? 0 },
        ...rows.map((r) => ({
          ...label(record.parse(r)),
          ...z.object({ entries: z.int(), active: z.int() }).parse(r),
        })),
      ],
    };
  },
});
export const listsGet = defineCapability({
  name: 'lists.get',
  title: 'Read reference entries',
  description:
    'Returns one page of reference entries and their recorded reason, actor and expiration state.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    name,
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([name, z.guid()])).optional(),
  }),
  output: info.extend({ entries: z.array(item), next_cursor: z.string().nullable() }),
  async handler(ctx, input) {
    const { db } = ctx;
    if (input.cursor && input.cursor[0] !== input.name)
      throw new PanoptesError('invalid_input', 'Wrong list page.');
    const after = input.cursor?.[1] ?? null;
    const derived = input.name === TEAM_ADMINS;
    const meta = derived ? builtIn : label(await getList(ctx, input.name));
    const rows = derived
      ? await db`
     select id,kind||':'||external_id as value,null as reason,null::timestamptz as expires_at,
      null::timestamptz as added_at,'system' as added_by_kind from identities where team_admin
      and (${after}::uuid is null or id>${after}) order by id limit ${input.limit + 1}`
      : await db`select e.* from reference_list_entries e join reference_lists l on l.id=e.list_id
     where l.name=${input.name} and (${after}::uuid is null or e.id>${after}) order by e.id limit ${input.limit + 1}`;
    const now = ctx.now();
    const page = rows.slice(0, input.limit).map((r) =>
      z
        .object({
          id: z.guid(),
          value: z.string(),
          reason: z.string().nullable(),
          added_at: z.date().nullable(),
          expires_at: z.date().nullable(),
          added_by_kind: z.enum(ACTOR_KINDS),
        })
        .parse(r)
    );
    const tail = page.at(-1);
    return {
      ...meta,
      entries: page.map((r) => ({
        ...r,
        value: untrusted(r.value),
        reason: r.reason ? untrusted(r.reason) : null,
        expired: r.expires_at !== null && r.expires_at <= now,
      })),
      next_cursor: tail && rows.length > input.limit ? encodeCursor([input.name, tail.id]) : null,
    };
  },
});
export const listsSave = defineCapability({
  name: 'lists.save',
  title: 'Save a reference list',
  description: 'Create a named list or edit the description. A list keeps its original value type.',
  scope: 'admin',
  write: true,
  input: z.strictObject({
    name,
    value_type: z.enum(LIST_VALUE_TYPES),
    description: storedTextSchema(0, 2000).optional(),
    create_only: z.boolean().optional(),
  }),
  output: z.object({ name, created: z.boolean() }),
  async handler(ctx, input) {
    guard(input.name);
    const { db, actor } = ctx;
    const created =
      await db`insert into reference_lists(name,value_type,description,created_by_kind,created_by_id,created_at,updated_at)
    values(${input.name},${input.value_type},${input.description?.trim() || null},${actor.kind},${actor.kind === 'system' ? null : actor.id},${ctx.now()},${ctx.now()})
    on conflict(name) do nothing returning id`;
    if (!created.length) {
      if (input.create_only) throw new PanoptesError('conflict', 'A list with this name exists.');
      const row = await getList(ctx, input.name, true);
      if (row.value_type !== input.value_type)
        throw new PanoptesError('conflict', 'A list already uses that name with another type.');
      if (input.description !== undefined)
        await db`update reference_lists set description=${input.description.trim() || null},updated_at=${ctx.now()} where id=${row.id}`;
    }
    return { name: input.name, created: created.length > 0 };
  },
});
function normalized(row: z.infer<typeof record>, raw: string) {
  const value = normaliseValue(row.value_type, raw);
  if (!value) throw new PanoptesError('invalid_input', 'Invalid entry for this list type.');
  return value;
}
export const listsAddEntries = defineCapability({
  name: 'lists.add_entries',
  title: 'Update reference entries',
  description:
    'Adds or renews up to 100 values. Each reason and optional future expiration applies only to its entry.',
  scope: 'admin',
  write: true,
  input: z.strictObject({
    name,
    entries: z
      .array(
        z.strictObject({
          value: entry,
          reason: storedTextSchema(0, 1000).optional(),
          expires_at: isoTimeSchema.optional(),
        })
      )
      .min(1)
      .max(100),
  }),
  output: z.object({ added: z.int(), updated: z.int() }),
  async handler(ctx, input) {
    const { db, actor } = ctx;
    const list = await getList(ctx, input.name, true);
    const names = new Set<string>();
    const now = ctx.now();
    let added = 0;
    for (const e of input.entries) {
      const value = normalized(list, e.value);
      if (names.has(value) || (e.expires_at && e.expires_at <= now))
        throw new PanoptesError('invalid_input', 'Use unique values and future dates.');
      names.add(value);
      const who = actor.kind === 'system' ? null : actor.id;
      const [saved] =
        await db`insert into reference_list_entries(list_id,value,reason,added_by_kind,added_by_id,added_at,expires_at)
    values(${list.id},${value},${e.reason?.trim() || null},${actor.kind},${who},${now},${e.expires_at ?? null})
    on conflict(list_id,value) do nothing returning id`;
      if (saved) added++;
      else
        await db`update reference_list_entries set reason=${e.reason?.trim() || null},expires_at=${e.expires_at ?? null},
    added_by_kind=${actor.kind},added_by_id=${who},added_at=${now} where list_id=${list.id} and value=${value}`;
    }
    await db`update reference_lists set updated_at=${now} where id=${list.id}`;
    return { added, updated: names.size - added };
  },
});
export const listsRemoveEntries = defineCapability({
  name: 'lists.remove_entries',
  title: 'Remove reference entries',
  description:
    'Removes the selected entries from a stored list. Returns the number actually removed.',
  scope: 'admin',
  write: true,
  input: z.strictObject({ name, values: z.array(entry).min(1).max(100) }),
  output: z.object({ removed: z.int() }),
  async handler(ctx, input) {
    const list = await getList(ctx, input.name, true);
    const values = input.values.map((raw) => normalized(list, raw));
    const rows = await ctx.db`delete from reference_list_entries where list_id=${list.id}
     and value=any(${values}::text[]) returning id`;
    if (rows.length)
      await ctx.db`update reference_lists set updated_at=${ctx.now()} where id=${list.id}`;
    return { removed: rows.length };
  },
});
export const listsCapabilities = [
  listsList,
  listsGet,
  listsSave,
  listsAddEntries,
  listsRemoveEntries,
] as const;
