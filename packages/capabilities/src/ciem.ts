// CIEM read capabilities: query stored who-can-reach-what access entries and
// high-risk privilege summaries produced by the opt-in ciem.scan engine.

import {
  CIEM_PRINCIPAL_KINDS,
  CIEM_PRIVILEGES,
  CIEM_RESOURCE_KINDS,
  ciemAccessEntryFromRow,
  ciemAccessEntrySchema,
} from '@panoptes/core';
import { z } from 'zod';
import {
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
import { repoNameSchema } from './repos.js';

const ciemEntryView = ciemAccessEntrySchema.extend({
  repo: repoNameSchema.nullable(),
});

const ciemCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

function parseEntry(row: Record<string, unknown>) {
  const base = ciemAccessEntryFromRow(row);
  const repo =
    row.repo_name === null || row.repo_name === undefined
      ? null
      : repoNameSchema.parse(row.repo_name);
  return ciemEntryView.parse({ ...base, repo });
}

export const ciemList = defineCapability({
  name: 'ciem.list',
  title: 'List CIEM access entries',
  description:
    'Lists who-can-reach-what access graph entries recorded by the opt-in CIEM scanner, newest first. Filter by repository, principal, kind, privilege, overly permissive flag or search text. Repository-derived names and reasons are returned as untrusted text.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    principal: storedTextSchema(1, 200).optional(),
    principal_kind: z.enum(CIEM_PRINCIPAL_KINDS).optional(),
    resource_kind: z.enum(CIEM_RESOURCE_KINDS).optional(),
    privilege: z.enum(CIEM_PRIVILEGES).optional(),
    overly_permissive: z.boolean().optional(),
    q: storedTextSchema(1, 200).optional(),
    limit: pageLimitSchema,
    cursor: ciemCursorSchema.optional(),
  }),
  output: pageSchema(ciemEntryView),
  async handler(ctx, input) {
    const { db } = ctx;
    const search = input.q?.trim();
    const principal = input.principal?.trim();
    const rows = await db`
      select e.*, r.name as repo_name,
             to_char(e.observed_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as observed_cursor
      from ciem_access_entries e
      left join repos r on r.id = e.repo_id
      where true
        ${input.repo === undefined ? db`` : db`and r.name = ${input.repo}`}
        ${principal === undefined || principal === '' ? db`` : db`and lower(e.principal) = lower(${principal})`}
        ${input.principal_kind === undefined ? db`` : db`and e.principal_kind = ${input.principal_kind}`}
        ${input.resource_kind === undefined ? db`` : db`and e.resource_kind = ${input.resource_kind}`}
        ${input.privilege === undefined ? db`` : db`and e.privilege = ${input.privilege}`}
        ${input.overly_permissive === undefined ? db`` : db`and e.overly_permissive = ${input.overly_permissive}`}
        ${
          search === undefined || search === ''
            ? db``
            : db`and (
                strpos(lower(e.principal), lower(${search})) > 0
                or strpos(lower(e.resource_name), lower(${search})) > 0
                or strpos(lower(coalesce(e.risk_reason, '')), lower(${search})) > 0
                or strpos(lower(coalesce(e.source_path, '')), lower(${search})) > 0
              )`
        }
        ${
          input.cursor === undefined
            ? db``
            : db`and (e.observed_at, e.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by e.observed_at desc, e.id desc
      limit ${input.limit + 1}`;
    return pageFrom(
      rows.map((row) => ({
        entry: parseEntry(row),
        observedCursor: z.object({ observed_cursor: z.string() }).parse(row).observed_cursor,
      })),
      input.limit,
      (row) => row.entry,
      (row) => [row.observedCursor, row.entry.id]
    );
  },
});

const breakdownSchema = z.object({
  key: z.string(),
  total: z.int().min(0),
  overly_permissive: z.int().min(0),
});

export const ciemSummary = defineCapability({
  name: 'ciem.summary',
  title: 'Summarize CIEM exposure',
  description:
    'Summarizes stored CIEM access graph counts by principal kind, resource kind and privilege level, along with the latest snapshot timestamp and up to 25 high-risk overly permissive paths. Repository-derived fields are returned as untrusted text.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
  }),
  output: z.object({
    total_entries: z.int().min(0),
    overly_permissive_count: z.int().min(0),
    latest_snapshot_at: z.date().nullable(),
    by_principal_kind: z.array(breakdownSchema),
    by_resource_kind: z.array(breakdownSchema),
    by_privilege: z.array(breakdownSchema),
    top_risks: z.array(ciemEntryView),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const repoFilter = input.repo === undefined ? db`` : db`and r.name = ${input.repo}`;
    const [totals] = await db<{ total: number; risky: number }[]>`
      select count(*)::int as total,
             count(*) filter (where e.overly_permissive)::int as risky
      from ciem_access_entries e
      left join repos r on r.id = e.repo_id
      where true ${repoFilter}`;
    const [latest] = await db<{ created_at: Date }[]>`
      select s.created_at
      from ciem_snapshots s
      left join repos r on r.id = s.repo_id
      where true ${repoFilter}
      order by s.created_at desc, s.id desc
      limit 1`;
    const byPrincipal = await db<{ key: string; total: number; overly_permissive: number }[]>`
      select e.principal_kind as key,
             count(*)::int as total,
             count(*) filter (where e.overly_permissive)::int as overly_permissive
      from ciem_access_entries e
      left join repos r on r.id = e.repo_id
      where true ${repoFilter}
      group by e.principal_kind
      order by e.principal_kind`;
    const byResource = await db<{ key: string; total: number; overly_permissive: number }[]>`
      select e.resource_kind as key,
             count(*)::int as total,
             count(*) filter (where e.overly_permissive)::int as overly_permissive
      from ciem_access_entries e
      left join repos r on r.id = e.repo_id
      where true ${repoFilter}
      group by e.resource_kind
      order by e.resource_kind`;
    const byPrivilege = await db<{ key: string; total: number; overly_permissive: number }[]>`
      select e.privilege as key,
             count(*)::int as total,
             count(*) filter (where e.overly_permissive)::int as overly_permissive
      from ciem_access_entries e
      left join repos r on r.id = e.repo_id
      where true ${repoFilter}
      group by e.privilege
      order by e.privilege`;
    const topRows = await db`
      select e.*, r.name as repo_name
      from ciem_access_entries e
      left join repos r on r.id = e.repo_id
      where e.overly_permissive ${repoFilter}
      order by
        array_position(array['bypass_rls','admin','public_access','write','execute','read']::text[], e.privilege),
        e.observed_at desc,
        e.id desc
      limit 25`;
    return {
      total_entries: totals?.total ?? 0,
      overly_permissive_count: totals?.risky ?? 0,
      latest_snapshot_at: latest?.created_at ?? null,
      by_principal_kind: byPrincipal.map((row) => breakdownSchema.parse(row)),
      by_resource_kind: byResource.map((row) => breakdownSchema.parse(row)),
      by_privilege: byPrivilege.map((row) => breakdownSchema.parse(row)),
      top_risks: topRows.map(parseEntry),
    };
  },
});

export const ciemCapabilities = [ciemList, ciemSummary] as const;
