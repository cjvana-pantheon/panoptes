// DSPM capabilities: inspect sensitive data class tags and allow a signed-in
// administrator to record manual overrides and ownership metadata.

import {
  DSPM_DATA_CLASSES,
  DSPM_ENCRYPTIONS,
  DSPM_EXPOSURES,
  DSPM_RESOURCE_KINDS,
  PanoptesError,
  dataClassificationFromRow,
  dataClassificationSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { auditText } from './audit.js';
import {
  CURSOR_TIME_FORMAT,
  type HandlerCtx,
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
import { repoNameSchema } from './repos.js';

const dspmView = dataClassificationSchema.extend({
  repo: repoNameSchema.nullable(),
  asset_key: identifierSchema.nullable(),
});

const dspmCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

function parseClassification(row: Record<string, unknown>) {
  const base = dataClassificationFromRow(row);
  const repo =
    row.repo_name === null || row.repo_name === undefined
      ? null
      : repoNameSchema.parse(row.repo_name);
  const assetKey =
    row.asset_key === null || row.asset_key === undefined
      ? null
      : identifierSchema.parse(row.asset_key);
  return dspmView.parse({ ...base, repo, asset_key: assetKey });
}

async function requireActiveAdmin(ctx: HandlerCtx): Promise<string> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  return account.id;
}

const classCountSchema = z.object({
  data_class: z.enum(DSPM_DATA_CLASSES),
  total: z.int().min(0),
  exposed_public: z.int().min(0),
});

export const dspmList = defineCapability({
  name: 'dspm.list',
  title: 'List DSPM data classifications',
  description:
    'Lists sensitive data classifications across tables, columns, storage buckets, edge functions and assets, newest first, along with totals per data class. Repository-derived keys and reasons are returned as untrusted text.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    resource_kind: z.enum(DSPM_RESOURCE_KINDS).optional(),
    data_class: z.enum(DSPM_DATA_CLASSES).optional(),
    exposure: z.enum(DSPM_EXPOSURES).optional(),
    encryption: z.enum(DSPM_ENCRYPTIONS).optional(),
    manual_override: z.boolean().optional(),
    q: storedTextSchema(1, 200).optional(),
    limit: pageLimitSchema,
    cursor: dspmCursorSchema.optional(),
  }),
  output: pageSchema(dspmView).extend({
    counts: z.array(classCountSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const search = input.q?.trim();
    const repoFilter = input.repo === undefined ? db`` : db`and r.name = ${input.repo}`;
    const rows = await db`
      select c.*, r.name as repo_name, a.key as asset_key,
             to_char(c.updated_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as updated_cursor
      from data_classifications c
      left join repos r on r.id = c.repo_id
      left join assets a on a.id = c.asset_id
      where true
        ${repoFilter}
        ${input.resource_kind === undefined ? db`` : db`and c.resource_kind = ${input.resource_kind}`}
        ${input.data_class === undefined ? db`` : db`and c.data_class = ${input.data_class}`}
        ${input.exposure === undefined ? db`` : db`and c.exposure = ${input.exposure}`}
        ${input.encryption === undefined ? db`` : db`and c.encryption = ${input.encryption}`}
        ${input.manual_override === undefined ? db`` : db`and c.manual_override = ${input.manual_override}`}
        ${
          search === undefined || search === ''
            ? db``
            : db`and (
                strpos(lower(c.resource_key), lower(${search})) > 0
                or strpos(lower(coalesce(c.source_path, '')), lower(${search})) > 0
                or strpos(lower(coalesce(c.reason, '')), lower(${search})) > 0
              )`
        }
        ${
          input.cursor === undefined
            ? db``
            : db`and (c.updated_at, c.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by c.updated_at desc, c.id desc
      limit ${input.limit + 1}`;
    const countRows = await db<{ data_class: string; total: number; exposed_public: number }[]>`
      select c.data_class,
             count(*)::int as total,
             count(*) filter (where c.exposure = 'public')::int as exposed_public
      from data_classifications c
      left join repos r on r.id = c.repo_id
      where true ${repoFilter}
      group by c.data_class`;
    const byClass = new Map(countRows.map((row) => [row.data_class, row]));
    const counts = DSPM_DATA_CLASSES.map((dataClass) => ({
      data_class: dataClass,
      total: byClass.get(dataClass)?.total ?? 0,
      exposed_public: byClass.get(dataClass)?.exposed_public ?? 0,
    }));
    const paged = pageFrom(
      rows.map((row) => ({
        item: parseClassification(row),
        updatedCursor: z.object({ updated_cursor: z.string() }).parse(row).updated_cursor,
      })),
      input.limit,
      (row) => row.item,
      (row) => [row.updatedCursor, row.item.id]
    );
    return { ...paged, counts };
  },
});

export const dspmClassify = defineCapability({
  name: 'dspm.classify',
  title: 'Classify a data resource',
  description:
    'Creates or updates a DSPM data classification for a table, column, bucket, edge function or asset. Sets a manual override by default so automated rescans preserve the administrator decision.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    resource_kind: z.enum(DSPM_RESOURCE_KINDS),
    resource_key: storedTextSchema(1, 400).refine((value) => value.trim().length > 0),
    data_class: z.enum(DSPM_DATA_CLASSES),
    exposure: z.enum(DSPM_EXPOSURES).default('private'),
    encryption: z.enum(DSPM_ENCRYPTIONS).default('unknown'),
    repo: repoNameSchema.optional(),
    asset_key: identifierSchema.optional(),
    owner_account_id: z.guid().nullable().optional(),
    reason: storedTextSchema(1, 500).refine(
      (value) => value.trim().length > 0 && auditText(value) === value
    ),
    manual_override: z.boolean().default(true),
  }),
  output: dspmView,
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const { db } = ctx;
    const now = ctx.now();
    let repoId: string | null = null;
    if (input.repo !== undefined) {
      const [repo] = await db<{ id: string }[]>`select id from repos where name = ${input.repo}`;
      if (!repo) throw new PanoptesError('not_found', 'No watched repository has this name.');
      repoId = repo.id;
    }
    let assetId: string | null = null;
    if (input.asset_key !== undefined) {
      const [asset] = await db<{ id: string }[]>`
        select id from assets where key = ${input.asset_key} and retired_at is null`;
      if (!asset) throw new PanoptesError('not_found', 'No active asset has this key.');
      assetId = asset.id;
    }
    if (input.owner_account_id !== undefined && input.owner_account_id !== null) {
      const [owner] = await db<{ id: string }[]>`
        select id from accounts where id = ${input.owner_account_id} and disabled_at is null for share`;
      if (!owner) throw new PanoptesError('invalid_input', 'Choose an active owner account.');
    }
    const resourceKey = input.resource_key.trim();
    const reason = input.reason.trim();
    const [saved] = await db`
      with saved as (
        insert into data_classifications
          (asset_id, repo_id, resource_kind, resource_key, data_class, exposure, encryption,
           owner_account_id, source, manual_override, reason, classified_at, updated_at)
        values
          (${assetId}, ${repoId}, ${input.resource_kind}, ${resourceKey}, ${input.data_class},
           ${input.exposure}, ${input.encryption}, ${input.owner_account_id ?? null}, 'manual',
           ${input.manual_override}, ${reason}, ${now}, ${now})
        on conflict (resource_kind, resource_key) do update set
          asset_id = coalesce(excluded.asset_id, data_classifications.asset_id),
          repo_id = coalesce(excluded.repo_id, data_classifications.repo_id),
          data_class = excluded.data_class,
          exposure = excluded.exposure,
          encryption = excluded.encryption,
          owner_account_id = ${input.owner_account_id === undefined ? db`data_classifications.owner_account_id` : db`${input.owner_account_id}`},
          source = 'manual',
          manual_override = excluded.manual_override,
          reason = excluded.reason,
          updated_at = excluded.updated_at
        returning *
      )
      select s.*, r.name as repo_name, a.key as asset_key
      from saved s
      left join repos r on r.id = s.repo_id
      left join assets a on a.id = s.asset_id`;
    if (!saved) throw new PanoptesError('internal', 'Failed to store classification.');
    return parseClassification(saved);
  },
});

export const dspmCapabilities = [dspmList, dspmClassify] as const;
