// inventory.search: what the watched repositories' branches hold, as their last sync recorded it.

import {
  INVENTORY_ECOSYSTEMS,
  INVENTORY_KINDS,
  inventoryItemFromRow,
  inventoryItemSchema,
} from '@panoptes/core';
import { z } from 'zod';
import {
  cursorSchema,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { branchSchema, repoNameSchema } from './repos.js';

const ITEM_COLUMNS = Object.keys(inventoryItemSchema.shape).map((column) => `i.${column}`);

/** How many leading characters of a package name the list orders by (and its cursor holds). */
const SORT_PREFIX = 40;

// Items are listed by the first 40 characters of the package name, then id, so a cursor stays
// short whatever a repository names a package. A cursor's text part is held to what the list
// writes: at most 40 characters (80 UTF-16 code units), storable in a text column.
const inventoryCursorSchema = cursorSchema(
  z.tuple([storedTextSchema(0, SORT_PREFIX * 2), cursorUuidPart])
);

const listedItemSchema = inventoryItemSchema.extend({ repo: repoNameSchema });

const extrasSchema = z.object({ repo: repoNameSchema, sort_key: z.string() });

export const inventorySearch = defineCapability({
  name: 'inventory.search',
  title: 'Search the inventory',
  description:
    'Lists the packages, overrides, patches, action pins, container images and runtime versions ' +
    'the watched branches hold, as each branch was last synced, by package name. Filters by ' +
    'repository, branch, ecosystem, kind, an exact package name, or a search string found in the ' +
    'package name, ignoring letter case. Each item names its repository, branch, commit and the ' +
    'file it was read from.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    branch: branchSchema.optional(),
    ecosystem: z.enum(INVENTORY_ECOSYSTEMS).optional(),
    kind: z.enum(INVENTORY_KINDS).optional(),
    package: storedTextSchema(1, 500).optional(),
    q: storedTextSchema(1, 200).optional(),
    limit: pageLimitSchema,
    cursor: inventoryCursorSchema.optional(),
  }),
  output: pageSchema(listedItemSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const { q, cursor } = input;
    const rows = await db`
      select ${db(ITEM_COLUMNS)}, r.name as repo, left(i.package, ${SORT_PREFIX}) as sort_key
      from inventory_items i
      join repos r on r.id = i.repo_id
      where true
        ${input.repo === undefined ? db`` : db`and r.name = ${input.repo}`}
        ${input.branch === undefined ? db`` : db`and i.branch = ${input.branch}`}
        ${input.ecosystem === undefined ? db`` : db`and i.ecosystem = ${input.ecosystem}`}
        ${input.kind === undefined ? db`` : db`and i.kind = ${input.kind}`}
        ${input.package === undefined ? db`` : db`and i.package = ${input.package}`}
        ${q === undefined ? db`` : db`and strpos(lower(i.package), lower(${q}::text)) > 0`}
        ${
          cursor === undefined
            ? db``
            : db`and (left(i.package, ${SORT_PREFIX}) collate "C", i.id)
                     > (${cursor[0]}::text collate "C", ${cursor[1]}::uuid)`
        }
      order by left(i.package, ${SORT_PREFIX}) collate "C", i.id
      limit ${input.limit + 1}`;
    const items = rows.map((row) => {
      const extras = extrasSchema.parse(row);
      return {
        item: { ...inventoryItemFromRow(row), repo: extras.repo },
        sortKey: extras.sort_key,
      };
    });
    return pageFrom(
      items,
      input.limit,
      (entry) => entry.item,
      (entry) => [entry.sortKey, entry.item.id]
    );
  },
});
