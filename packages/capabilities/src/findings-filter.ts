import {
  FINDING_FAMILIES,
  FINDING_SOURCES,
  FINDING_STATUSES,
  SEVERITIES,
  findingFamilyPattern,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { identifierSchema, storedTextSchema } from './define.js';
import { repoScopeSql } from './repo-scope.js';

const level = z.enum(SEVERITIES);
const status = z.enum(FINDING_STATUSES);
export const groupingKey = z.string().regex(/^[0-9a-f]{32}$/);
export const groupFilter = z.strictObject({
  source: z.enum(FINDING_SOURCES).optional(),
  family: z.enum(FINDING_FAMILIES).optional(),
  severity: z.union([level, z.array(level).min(1).max(5)]).optional(),
  asset_key: identifierSchema.optional(),
  repo: identifierSchema.max(295).optional(),
  branch: storedTextSchema(1, 256).optional(),
  include_pulls: z.boolean().optional(),
  workspace: storedTextSchema(1, 300).optional(),
  q: storedTextSchema(1, 200).optional(),
  overdue: z.boolean().optional(),
});
export const searchFilter = groupFilter.extend({
  group: groupingKey.optional(),
  status: z.union([status, z.array(status).min(1).max(FINDING_STATUSES.length)]).optional(),
});
export function groupExpression(db: TransactionSql) {
  return db`md5(jsonb_build_array(f.asset_id,f.source,f.rule_id)::text)`;
}

// Use the same SQL predicate when opening a group and committing a bulk
// change. A literal title fragment never expands to a pattern.
export function members(
  db: TransactionSql,
  q: z.output<typeof searchFilter>,
  at: Date,
  activeOnly: boolean,
  extraJoin = db``
) {
  const levels = q.severity === undefined ? null : [q.severity].flat();
  const states = q.status === undefined ? null : [q.status].flat();
  // On a fresh import, a selective predicate can make PostgreSQL expect one finding
  // and rescan every active ticket per match. A finding has one ticket. Keep its
  // lookup keyed by ID for filtered reads and let broad lists use a single join.
  const filtered =
    q.source ||
    q.family ||
    levels ||
    states ||
    q.asset_key ||
    q.repo ||
    q.branch ||
    q.workspace ||
    q.group ||
    q.q;
  const tickets = filtered
    ? db`join lateral (
        select active,due_at from workflow_tickets where kind='finding' and id=f.id limit 1
      ) t on true`
    : db`join workflow_tickets t on t.kind='finding' and t.id=f.id`;
  return db`from findings f join assets a on a.id=f.asset_id
  left join assets parent on parent.id=a.parent_id and parent.kind='repo'
  ${tickets}
  ${extraJoin}
  where true
   ${activeOnly ? db`and t.active` : db``}
   ${q.source ? db`and f.source=${q.source}` : db``}
   ${q.family ? db`and f.rule_id ~* ${findingFamilyPattern(q.family)}` : db``}
   ${levels ? db`and f.severity=any(${levels}::text[])` : db``}
   ${states ? db`and f.status=any(${states}::text[])` : db``}
   ${q.asset_key ? db`and a.key=${q.asset_key}` : db``}
   ${q.repo ? db`and ${repoScopeSql(db, q.repo, q.include_pulls ?? true)}` : db``}
   ${
     q.branch
       ? db`and (
           f.location->>'branch'=${q.branch}
           or coalesce(f.seen_on,'{}'::jsonb) ? ${q.branch}
           or exists (select 1 from intake_entries ie join intake_reports ir on ir.id=ie.report_id
             where ie.finding_id=f.id and ir.branch=${q.branch})
         )`
       : db``
   }
   ${
     q.workspace
       ? db`and (
           f.location->>'workspace'=${q.workspace}
           or exists (select 1 from intake_entries ie join intake_reports ir on ir.id=ie.report_id
             where ie.finding_id=f.id and ir.workspace=${q.workspace} ${q.repo ? db`and ir.repository=${q.repo}` : db``})
         )`
       : db``
   }
   ${q.group ? db`and ${groupExpression(db)}=${q.group}` : db``}
   ${q.overdue === undefined ? db`` : db`and coalesce(t.due_at<${at},false)=${q.overdue}`}
   ${q.q ? db`and (strpos(lower(f.title),lower(${q.q}))>0 or strpos(lower(f.rule_id),lower(${q.q}))>0)` : db``}`;
}
