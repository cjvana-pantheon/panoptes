// supply.list: cached package registry metadata from the supply chain watch (npm, crates.io and
// PyPI). All registry and publisher strings are returned as untrusted text.

import {
  REGISTRY_ECOSYSTEMS,
  REGISTRY_OUTCOMES,
  registryVersionFromRow,
  registryVersionSchema,
} from '@panoptes/core';
import { z } from 'zod';
import {
  cursorSchema,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { repoNameSchema } from './repos.js';

const COLUMNS = Object.keys(registryVersionSchema.shape).map((column) => `v.${column}`);

/** Leading characters of package and version carried in the cursor, paired with a SHA-256 tie-breaker. */
const SUPPLY_SORT_PREFIX = 24;
const supplyCursorSchema = cursorSchema(
  z.tuple([
    z.enum(REGISTRY_ECOSYSTEMS),
    storedTextSchema(1, SUPPLY_SORT_PREFIX * 2),
    storedTextSchema(1, SUPPLY_SORT_PREFIX * 2),
    z.string().regex(/^[0-9a-f]{64}$/),
  ])
);

export const supplyList = defineCapability({
  name: 'supply.list',
  title: 'List registry metadata',
  description:
    'Lists cached package registry metadata read by the supply chain watch (npm, crates.io and ' +
    'PyPI), ordered by ecosystem, package and version. Filters by watched repository, ecosystem, ' +
    'exact package name, read outcome, or flagged_only (deprecated, yanked or removed versions). ' +
    'All registry and publisher fields are untrusted text.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    ecosystem: z.enum(REGISTRY_ECOSYSTEMS).optional(),
    package: storedTextSchema(1, 500).optional(),
    outcome: z.enum(REGISTRY_OUTCOMES).optional(),
    flagged_only: z.boolean().default(false),
    limit: pageLimitSchema,
    cursor: supplyCursorSchema.optional(),
  }),
  output: pageSchema(registryVersionSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const { cursor } = input;
    const rows = await db`
      select ${db(COLUMNS)},
             left(v.package, ${SUPPLY_SORT_PREFIX}) as pkg_key,
             left(v.version, ${SUPPLY_SORT_PREFIX}) as ver_key,
             encode(sha256(convert_to(v.package, 'UTF8') || decode('00', 'hex') || convert_to(v.version, 'UTF8')), 'hex')
               as entry_hash
      from registry_versions v
      where true
        ${
          input.repo === undefined
            ? db``
            : db`and exists (
                select 1 from inventory_items i join repos r on r.id = i.repo_id
                where r.name = ${input.repo} and i.kind = 'dependency'
                  and i.ecosystem = v.ecosystem and i.package = v.package and i.version = v.version)`
        }
        ${input.ecosystem === undefined ? db`` : db`and v.ecosystem = ${input.ecosystem}`}
        ${input.package === undefined ? db`` : db`and v.package = ${input.package}`}
        ${input.outcome === undefined ? db`` : db`and v.outcome = ${input.outcome}`}
        ${
          input.flagged_only
            ? db`and (v.deprecated is not null or v.yanked or v.removed is not null)`
            : db``
        }
        ${
          cursor === undefined
            ? db``
            : db`and (v.ecosystem, left(v.package, ${SUPPLY_SORT_PREFIX}) collate "C",
                      left(v.version, ${SUPPLY_SORT_PREFIX}) collate "C",
                      encode(sha256(convert_to(v.package, 'UTF8') || decode('00', 'hex') || convert_to(v.version, 'UTF8')), 'hex'))
                     > (${cursor[0]}, ${cursor[1]}::text collate "C", ${cursor[2]}::text collate "C", ${cursor[3]}::text)`
        }
      order by v.ecosystem, left(v.package, ${SUPPLY_SORT_PREFIX}) collate "C",
               left(v.version, ${SUPPLY_SORT_PREFIX}) collate "C",
               encode(sha256(convert_to(v.package, 'UTF8') || decode('00', 'hex') || convert_to(v.version, 'UTF8')), 'hex')
      limit ${input.limit + 1}`;
    const entries = rows.map((raw) => {
      const sort = z
        .object({ pkg_key: z.string(), ver_key: z.string(), entry_hash: z.string() })
        .parse(raw);
      return {
        item: registryVersionFromRow(raw),
        pkgKey: sort.pkg_key,
        verKey: sort.ver_key,
        entryHash: sort.entry_hash,
      };
    });
    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.item,
      (entry) => [entry.item.ecosystem, entry.pkgKey, entry.verKey, entry.entryHash]
    );
  },
});

export const supplyCapabilities = [supplyList] as const;
