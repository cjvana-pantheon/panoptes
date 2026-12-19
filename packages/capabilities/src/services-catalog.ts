import { ACCOUNT_ROLES, PanoptesError, untrusted } from '@panoptes/core';
import {
  SERVICE_FILTERS,
  serviceEntry,
  serviceOwnerPage,
  servicePage,
  serviceWorkspace,
  serviceWorkspacePage,
} from '@panoptes/core/services';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  cursorSchema,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  storedTextSchema,
} from './define.js';

const browse = {
  q: storedTextSchema(0, 420).default(''),
  limit: pageLimitSchema,
  cursor: cursorSchema(z.tuple([cursorUuidPart])).optional(),
};
const text = z.string();
const account = z.object({ id: z.guid(), name: text, role: z.enum(ACCOUNT_ROLES) });

// Use all observations to identify distinct current tickets. A missing result
// in a newer receipt does not close a finding. A component-only receipt also
// cannot refresh the date of the most recent issue report.
function inventory(db: TransactionSql, now: Date) {
  return db`latest as (
   select distinct on(repository,workspace) repository,workspace,id as report_id,branch,commit_sha,format,created_at as reported_at
   from intake_reports order by repository,workspace,created_at desc,id desc
 ), issue_reports as (
   select distinct on(repository,workspace) repository,workspace,created_at,count,skipped
   from intake_reports where format in ('issues','sarif','opengrep')
   order by repository,workspace,created_at desc,id desc
 ), inventory as (
   select l.*,m.service_id,i.created_at as issues_at,
     case when i.created_at is null then 'missing'
          when i.skipped>0 then 'partial'
          when i.count=0 then 'empty'
          when i.created_at<${now}::timestamptz-interval '7 days' then 'stale'
          else 'recent' end as evidence
   from latest l left join issue_reports i using(repository,workspace)
    left join service_workspaces m on m.repository=l.repository and m.workspace=l.workspace and m.removed_at is null
 ), observed as (
   select distinct r.repository,r.workspace,e.finding_id
    from intake_reports r join intake_entries e on r.id=e.report_id
    where e.finding_id is not null
 ), tickets as (
   select o.*,t.severity in ('critical','high') as urgent,t.due_at<${now} as overdue,
     a.id is null as unassigned
   from observed o join workflow_tickets t on t.kind='finding' and t.id=o.finding_id and t.active
    left join accounts a on a.id=t.owner_account_id and a.disabled_at is null
 )`;
}

const serviceRow = serviceEntry.omit({ owner: true }).extend({
  name: text,
  owner_account_id: z.guid(),
  owner_name: text,
  owner_role: z.enum(ACCOUNT_ROLES),
  archived_at: z.date().nullable(),
  last_report_at: z.date().nullable(),
});
const totals = servicePage.pick({
  registered: true,
  attention: true,
  workspaces: true,
  available: true,
});

export const servicesList = defineCapability({
  name: 'services.list',
  title: 'Browse services',
  description:
    'Review service owners, declared business context, workspace coverage and distinct active findings. The attention filter includes inactive owners, incomplete declarations and evidence or assignment gaps.',
  scope: 'read',
  write: false,
  input: z.strictObject({ ...browse, filter: z.enum(SERVICE_FILTERS).default('active') }),
  output: servicePage,
  async handler({ db, now }, input) {
    const search = input.q.trim();
    const { filter, cursor, limit } = input;
    const rows = await db`with ${inventory(db, now())},
   counts as (
    select service_id,count(*)::int as workspace_count,
      count(*) filter(where evidence<>'recent')::int as coverage_gaps
    from inventory where service_id is not null group by service_id
   ), newest as (
    select distinct on(service_id) service_id,report_id as last_report_id,reported_at as last_report_at
    from inventory where service_id is not null order by service_id,reported_at desc,report_id desc
   ), work as (
    select service_id,count(distinct finding_id)::int as active,
      count(distinct finding_id) filter(where urgent)::int as urgent,
      count(distinct finding_id) filter(where overdue)::int as overdue,
      count(distinct finding_id) filter(where unassigned)::int as unassigned
    from inventory join tickets using(repository,workspace)
    where service_id is not null group by service_id
   ), catalog as (
    select s.id,s.name,s.revision,s.owner_account_id,s.criticality,s.sensitivity,s.archived_at,
      a.display_name as owner_name,a.role as owner_role,a.disabled_at is null as owner_active,
      coalesce(c.workspace_count,0) as workspace_count,coalesce(c.coverage_gaps,0) as coverage_gaps,
      coalesce(w.active,0) as active,coalesce(w.urgent,0) as urgent,
      coalesce(w.overdue,0) as overdue,coalesce(w.unassigned,0) as unassigned,
      n.last_report_id,n.last_report_at,
      s.archived_at is null and (a.disabled_at is not null or c.service_id is null or
        coalesce(c.coverage_gaps,0)>0 or coalesce(w.unassigned,0)>0 or
        s.criticality='unassessed' or s.sensitivity='unassessed') as needs_review
    from services s join accounts a on a.id=s.owner_account_id
    left join counts c on c.service_id=s.id left join newest n on n.service_id=s.id left join work w on w.service_id=s.id
   ), totals as (
    select count(*) filter(where archived_at is null)::int as registered,
      count(*) filter(where needs_review)::int as attention,
      (select count(*)::int from inventory) as workspaces,
      (select count(*)::int from inventory where service_id is null) as available
    from catalog
   )
   select totals.*,p.* from totals left join lateral (
    select * from catalog c where ${filter === 'archived' ? db`archived_at is not null` : db`archived_at is null`}
    ${filter === 'attention' ? db`and needs_review` : filter === 'urgent' ? db`and urgent>0` : filter === 'overdue' ? db`and overdue>0` : filter === 'assignable' ? db`and owner_active` : db``}
    ${
      search
        ? db`and (strpos(lower(name||' '||owner_name),lower(${search}))>0 or exists(
      select 1 from inventory i where i.service_id=c.id and strpos(lower(i.repository||' '||i.workspace),lower(${search}))>0
    ))`
        : db``
    }
    ${cursor ? db`and (lower(name),id)>(select lower(s.name),s.id from services s where s.id=${cursor[0]})` : db``}
    order by lower(name),id limit ${limit + 1}
   ) p on true order by lower(p.name),p.id`;
    const values = rows.filter((r) => r.id !== null).map((r) => serviceRow.parse(r));
    return {
      ...totals.parse(rows[0]),
      ...pageFrom(
        values,
        limit,
        (row) =>
          serviceEntry.parse({
            ...row,
            name: untrusted(row.name),
            owner: {
              id: row.owner_account_id,
              name: untrusted(row.owner_name),
              role: row.owner_role,
            },
            archived_at: row.archived_at?.toISOString() ?? null,
            last_report_at: row.last_report_at?.toISOString() ?? null,
          }),
        (row) => [row.id]
      ),
    };
  },
});

const workspaceRow = serviceWorkspace.extend({
  repository: text,
  workspace: text,
  branch: text,
  commit_sha: text,
  issues_at: z.date().nullable(),
  reported_at: z.date(),
});
export const servicesWorkspaces = defineCapability({
  name: 'services.workspaces',
  title: 'Review service workspaces',
  description:
    'Without a service ID, show only unassigned imports. Reports are grouped by the exact repository and folder across branches. Coverage refers to the latest Issues, OpenGrep or SARIF receipt.',
  scope: 'read',
  write: false,
  input: z.strictObject({ ...browse, service_id: z.guid().optional() }),
  output: serviceWorkspacePage,
  async handler({ db, now }, input) {
    const { service_id: id, cursor, limit } = input;
    const search = input.q.trim();
    const rows = await db`with ${inventory(db, now())}, selected as (
     select * from inventory where ${id ? db`service_id=${id}` : db`service_id is null`}
     ${search ? db`and strpos(lower(repository||' '||workspace),lower(${search}))>0` : db``}
     ${cursor ? db`and (repository,workspace)>(select r.repository,r.workspace from intake_reports r where r.id=${cursor[0]})` : db``}
     order by repository,workspace limit ${limit + 1}
    ), counts as (
     select repository,workspace,count(*)::int as active,count(*) filter(where urgent)::int as urgent,
       count(*) filter(where overdue)::int as overdue,count(*) filter(where unassigned)::int as unassigned
     from selected join tickets using(repository,workspace) group by repository,workspace
    )
    select s.*,coalesce(c.active,0) as active,coalesce(c.urgent,0) as urgent,
     coalesce(c.overdue,0) as overdue,coalesce(c.unassigned,0) as unassigned
    from selected s left join counts c using(repository,workspace) order by s.repository,s.workspace`;
    return pageFrom(
      rows.map((r) => workspaceRow.parse(r)),
      limit,
      (row) => ({
        ...row,
        repository: untrusted(row.repository),
        workspace: untrusted(row.workspace),
        branch: untrusted(row.branch),
        commit_sha: untrusted(row.commit_sha),
        issues_at: row.issues_at?.toISOString() ?? null,
        reported_at: row.reported_at.toISOString(),
      }),
      (row) => [row.report_id]
    );
  },
});

export const servicesOwners = defineCapability({
  name: 'services.owners',
  title: 'Select a service owner',
  description:
    'Find active team members by display name or local account ID for an ownership assignment.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: false,
  input: z.strictObject(browse),
  output: serviceOwnerPage,
  async handler({ actor, db }, input) {
    if (actor.kind !== 'account') throw new PanoptesError('forbidden', 'Sign in as administrator');
    const [active] =
      await db`select id from accounts where id=${actor.id} and role='admin' and disabled_at is null`;
    if (!active) throw new PanoptesError('forbidden', 'An active administrator is required');
    const { cursor, limit } = input;
    const rows =
      await db`select id,display_name as name,role from accounts where disabled_at is null
     and strpos(lower(display_name||' '||id::text),lower(${input.q.trim()}))>0
     ${cursor ? db`and (lower(display_name),id)>(select lower(a.display_name),a.id from accounts a where a.id=${cursor[0]})` : db``}
     order by lower(display_name),id limit ${limit + 1}`;
    return pageFrom(
      rows.map((r) => account.parse(r)),
      limit,
      (v) => ({ ...v, name: untrusted(v.name) }),
      (v) => [v.id]
    );
  },
});
