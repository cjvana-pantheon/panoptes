import { ASSET_KINDS, PanoptesError, untrusted, untrustedTextSchema } from '@panoptes/core';
import { z } from 'zod';
import {
  cursorSchema,
  defineCapability,
  identifierSchema,
  jsonObjectSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';

const asset = z.object({
  id: z.guid(),
  parent_id: z.guid().nullable(),
  key: identifierSchema,
  kind: z.enum(ASSET_KINDS),
  name: untrustedTextSchema,
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});
const assetRow = asset.extend({ name: z.string() });
function present(raw: unknown) {
  const row = assetRow.parse(raw);
  return { ...row, name: untrusted(row.name) };
}

export const assetsList = defineCapability({
  name: 'assets.list',
  title: 'List declared assets',
  description:
    'Lists active records entered by a user or a report, in key order. Filter by kind or parent. Names are untrusted text.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    kind: z.enum(ASSET_KINDS).optional(),
    parent_key: identifierSchema.optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([identifierSchema])).optional(),
  }),
  output: pageSchema(asset),
  async handler({ db }, q) {
    const rows = await db`select a.* from assets a left join assets p on a.parent_id=p.id
   where a.retired_at is null
   ${q.kind ? db`and a.kind=${q.kind}` : db``}
   ${q.parent_key ? db`and p.key=${q.parent_key}` : db``}
   ${q.cursor ? db`and a.key>${q.cursor[0]}` : db``}
   order by a.key limit ${q.limit + 1}`;
    return pageFrom(
      rows.map(present),
      q.limit,
      (r) => r,
      (r) => [r.key]
    );
  },
});

export const assetsUpsert = defineCapability({
  name: 'assets.upsert',
  title: 'Declare an asset',
  description:
    'Stores a local asset or updates its name and optional metadata. Existing records keep their kind and parent. Use a repo: prefix for repository keys.',
  scope: 'run',
  write: true,
  input: z.strictObject({
    kind: z.enum(ASSET_KINDS),
    key: identifierSchema,
    name: storedTextSchema(1, 300),
    parent_key: identifierSchema.optional(),
    attrs: jsonObjectSchema.optional(),
  }),
  output: z.object({ id: z.guid(), key: identifierSchema }),
  async handler({ db, now }, input) {
    const { key, kind, parent_key: parent } = input;
    if (
      !input.name.trim() ||
      key === parent ||
      (kind === 'repo' && (!key.startsWith('repo:') || key.length <= 5 || parent))
    ) {
      throw new PanoptesError('invalid_input', 'give the asset a name and a valid key');
    }
    let parentId: string | null = null;
    if (parent) {
      const [root] =
        await db`select id from assets where key=${parent} and parent_id is null and retired_at is null for share`;
      if (!root) throw new PanoptesError('invalid_input', 'choose an existing top-level asset');
      parentId = z.guid().parse(root.id);
    }
    const at = now();
    const [row] =
      await db`insert into assets as a(key,kind,name,parent_id,first_seen_at,last_seen_at,attrs)
   values(${key},${kind},${input.name.trim()},${parentId},${at},${at},${db.json(input.attrs ?? {})})
   on conflict(key) do update set
     last_seen_at=greatest(a.last_seen_at,excluded.last_seen_at),name=excluded.name,
     attrs=${input.attrs ? db`excluded.attrs` : db`a.attrs`}
   where a.retired_at is null and a.kind=excluded.kind and a.parent_id is not distinct from excluded.parent_id
   returning a.id`;
    if (!row)
      throw new PanoptesError('conflict', 'the asset is retired or has a different kind or parent');
    return { id: z.guid().parse(row.id), key };
  },
});
export const assetsCapabilities = [assetsList, assetsUpsert] as const;
