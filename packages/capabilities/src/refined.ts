import {
  PanoptesError,
  FINDING_SOURCES,
  SEVERITIES,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { actingAccountId } from './call-events.js';
import {
  cursorSchema,
  defineCapability,
  identifierSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import { groupExpression, groupFilter, groupingKey, members } from './findings-filter.js';
import {
  addNotes,
  comment,
  DEPENDABOT_RULE,
  note,
  setOwner,
  setStatus,
  transition,
} from './findings.js';

const maxMembers = 500;
const group = z.object({
  key: groupingKey,
  revision: groupingKey,
  count: z.int(),
  overdue: z.int(),
  due_at: z.date().nullable(),
  rule_id: identifierSchema,
  asset_key: identifierSchema,
  source: z.enum(FINDING_SOURCES),
  title: untrustedTextSchema,
  severity: z.enum(SEVERITIES),
  can_apply: z.boolean(),
});
const row = group.omit({ can_apply: true }).extend({ title: z.string() });

// Equal keys describe the same rule and asset, while the revision describes
// the exact records seen in that group. It is a concurrency check only.
function revision(db: TransactionSql) {
  return db`md5(string_agg(jsonb_build_array(f.id,f.owner_account_id,f.status,f.severity,
    extract(epoch from f.last_seen_at))::text,',' order by f.id))`;
}
export const findingsGroups = defineCapability({
  name: 'findings.groups',
  title: 'Group active report items',
  scope: 'read',
  write: false,
  description:
    'Groups matching open records by asset, source and rule, and returns exact total_groups and total_findings across the full matching filter set alongside severity-first pagination. Provides an opaque key and revision for scoped changes. Titles are untrusted.',
  input: groupFilter.extend({
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([z.enum(SEVERITIES), groupingKey])).optional(),
  }),
  output: pageSchema(group).extend({
    total_groups: z.int().nonnegative(),
    total_findings: z.int().nonnegative(),
  }),
  async handler({ db, now }, q) {
    const at = now();
    const combined = await db`with grouped as materialized (
    select ${groupExpression(db)} as key,${revision(db)} as revision,
     f.source,f.rule_id,a.key as asset_key,min(f.title) as title,
     count(*)::int as count,count(*) filter(where t.due_at<${at})::int as overdue,
     min(t.due_at) as due_at,max(array_position(${SEVERITIES}::text[],f.severity)) as priority
    ${members(db, q, at, true)}
    group by f.asset_id,f.source,f.rule_id,a.key
   ), totals as (
    select count(*)::int as total_groups,coalesce(sum(count),0)::int as total_findings
    from grouped
   ), page as (
    select g.*,(${SEVERITIES}::text[])[priority] as severity from grouped g
    ${q.cursor ? db`where (priority,key)<(${SEVERITIES.indexOf(q.cursor[0]) + 1}::int,${q.cursor[1]})` : db``}
    order by priority desc,key desc limit ${q.limit + 1}
   )
   select t.total_groups,t.total_findings,p.*
   from totals t left join page p on true
   order by p.priority desc nulls last,p.key desc nulls last`;
    const first = combined[0];
    const parsedTotals =
      first === undefined
        ? { total_groups: 0, total_findings: 0 }
        : z
            .object({
              total_groups: z.int().nonnegative(),
              total_findings: z.int().nonnegative(),
            })
            .parse(first);
    const results = combined.filter((item) => item.key !== null && item.key !== undefined);
    const paged = pageFrom(
      results.map((item) => row.parse(item)),
      q.limit,
      (item) => {
        // The highest severity belongs to the group, not a specific alert.
        const title =
          item.rule_id === DEPENDABOT_RULE && item.count > 1
            ? 'Dependabot alerts \u00b7 ' + item.asset_key.replace(/^repo:/, '')
            : item.title;
        return { ...item, title: untrusted(title), can_apply: item.count <= maxMembers };
      },
      (item) => [item.severity, item.key]
    );
    return { ...paged, ...parsedTotals };
  },
});

const change = z.discriminatedUnion('action', [
  z.strictObject({ action: z.literal('comment'), body: comment }),
  z.strictObject({ action: z.literal('status'), status: transition, reason: note }),
  z.strictObject({ action: z.literal('assign') }),
  z.strictObject({ action: z.literal('clear') }),
]);
export const findingsGroupAction = defineCapability({
  name: 'findings.group_action',
  title: 'Change one filtered group',
  scope: 'triage',
  write: true,
  description:
    'Applies a comment, status, assignment to yourself or owner removal to the active group you reviewed. Supply the same filters, key and revision. The limit is 500 matching records per change.',
  input: z.strictObject({ key: groupingKey, revision: groupingKey, filters: groupFilter, change }),
  output: z.object({ count: z.int() }),
  async handler({ actor, db, now }, input) {
    const at = now();
    const [snapshot] = await db`with selected as (
    select f.id,f.status,f.owner_account_id,f.severity,f.last_seen_at
    ${members(db, { ...input.filters, group: input.key }, at, true)}
    order by f.id limit ${maxMembers + 1} for no key update of f
   ) select array_agg(f.id) as ids,${revision(db)} as revision from selected f`;
    if (snapshot?.revision !== input.revision)
      throw new PanoptesError('conflict', 'reload the group before applying changes');
    const ids = z.array(z.guid()).parse(snapshot.ids);
    if (ids.length > maxMembers)
      throw new PanoptesError('invalid_input', 'narrow the group filters');
    const edit = input.change;
    if (edit.action === 'status')
      await setStatus(db, ids, edit.status, edit.reason.trim(), actor, at);
    else if (edit.action === 'comment') await addNotes(db, ids, actor, edit.body.trim(), at);
    else {
      const owner = edit.action === 'assign' ? actingAccountId(actor) : null;
      if (!owner && edit.action === 'assign')
        throw new PanoptesError('forbidden', 'choose an active assignee');
      await setOwner(db, ids, owner);
    }
    return { count: ids.length };
  },
});
export const refinedCapabilities = [findingsGroups, findingsGroupAction] as const;
