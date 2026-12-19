import { z } from 'zod';
import { SERVICE_CRITICALITY } from '@panoptes/core/services';
import { untrusted, untrustedTextSchema } from '@panoptes/core';
import {
  defineCapability,
  storedTextSchema,
  cursorSchema,
  cursorUuidPart,
  encodeCursor,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import { reportInput } from './intake-document.js';

const search = storedTextSchema(0, 500).default('');
const scope = reportInput.pick({ repository: true, workspace: true });
const serviceInfo = z.object({
  name: z.string(),
  owner: z.string(),
  active: z.boolean(),
  criticality: z.enum(SERVICE_CRITICALITY),
});
const componentReceipt = z.object({
  id: z.guid(),
  branch: z.string(),
  channel: z.string(),
  commit_sha: z.string(),
  received_at: z.coerce.date(),
  streams: z.int(),
  stale: z.int(),
});
const row = z.object({
  service: serviceInfo.nullable(),
  inventory: componentReceipt.nullable(),
  key: z.guid(),
  repository: z.string(),
  workspace: z.string(),
  reports: z.int(),
  branches: z.int(),
  components: z.int(),
  latest: z.date(),
  commit_sha: z.string(),
  branch: z.string(),
  format: z.string(),
  matches: z.int(),
  active: z.int(),
  late: z.int(),
  urgent: z.int(),
  unassigned: z.int(),
  owners: z.array(z.string()),
  stale: z.boolean(),
});
const projected = row.omit({ key: true }).extend({
  service: serviceInfo.extend({ name: untrustedTextSchema, owner: untrustedTextSchema }).nullable(),
  inventory: componentReceipt
    .extend({ branch: untrustedTextSchema, channel: untrustedTextSchema, received_at: z.date() })
    .nullable(),
  repository: untrustedTextSchema,
  workspace: untrustedTextSchema,
  branch: untrustedTextSchema,
  owners: z.array(untrustedTextSchema),
});
const cursor = cursorSchema(z.tuple([cursorUuidPart])).optional();
// A report that omits a prior issue does not resolve the finding. Components,
// on the other hand, are point-in-time inventories, one per branch and channel.
export const workspaceList = defineCapability({
  name: 'workspaces.list',
  title: 'Explore monorepo workspaces',
  description:
    'Groups report receipts by repository and workspace. Searches current component inventories and counts distinct active findings across all imports. A matching deployment commit is a correlation only.',
  input: z.strictObject({
    search,
    component: search,
    exact: z.boolean().default(false),
    filter: z.enum(['all', 'late', 'unassigned', 'stale']).default('all'),
    limit: pageLimitSchema,
    cursor,
  }),
  scope: 'read',
  write: false,
  output: pageSchema(projected),
  async handler({ db, now }, input) {
    const at = now();
    const rows = await db`with reports as (
 select id,repository,workspace,branch,format,commit_sha,created_at,channel
 from intake_reports where strpos(lower(repository||' '||workspace),lower(${input.search.trim()}))>0
 ), latest as (
 select distinct on (repository,workspace) repository,workspace,created_at as latest,branch,commit_sha,format
 from reports order by repository,workspace,created_at desc,id desc
 ), scopes as (
 select repository,workspace,(array_agg(id order by created_at,id))[1] as key,
 count(*)::int as reports,count(distinct branch)::int as branches from reports group by repository,workspace
 ), snapshot as (
 select distinct on (repository,workspace,branch,channel) id,repository,workspace,branch,channel,created_at,commit_sha
 from reports where format='cyclonedx' order by repository,workspace,branch,channel,created_at desc,id desc
 ), matching as (
 select distinct on (s.repository,s.workspace) s.*,
   (count(*) over by_workspace)::int as streams,
   (count(*) filter(where s.created_at<${at}::timestamptz-interval '7 days') over by_workspace)::int as stale
 from snapshot s where ${input.exact && !!input.component.trim()}::boolean and
   exists(select 1 from intake_entries e where e.report_id=s.id and e.name=${input.component.trim()})
 window by_workspace as (partition by s.repository,s.workspace)
 order by s.repository,s.workspace,s.created_at desc,s.id desc
 ), inventories as (
 select s.repository,s.workspace,count(distinct e.name)::int as components,
 bool_or(case when ${input.exact}::boolean then e.name=${input.component.trim()} else strpos(lower(e.name),lower(${input.component.trim()}))>0 end) as matched
 from snapshot s join intake_entries e on s.id=e.report_id group by s.repository,s.workspace
 ), findings as (
 select distinct r.repository,r.workspace,e.finding_id from reports r join intake_entries e on r.id=e.report_id where e.finding_id is not null
 ), workload as (
 select f.repository,f.workspace,count(*)::int as active,count(*) filter(where t.due_at<${at})::int as late,
 count(*) filter(where t.severity in ('critical','high'))::int as urgent,count(*) filter(where a.id is null)::int as unassigned,
 (array_agg(distinct a.display_name order by a.display_name) filter(where a.id is not null))[1:10] as owners
 from findings f join workflow_tickets t on t.kind='finding' and t.id=f.finding_id and t.active
 left join accounts a on a.id=t.owner_account_id and a.disabled_at is null group by f.repository,f.workspace
 ), combined as (
 select s.*,l.latest,l.branch,l.commit_sha,l.format,
 case when service.id is not null then jsonb_build_object(
   'name',service.name,'owner',owner.display_name,'active',owner.disabled_at is null,'criticality',service.criticality
 ) end as service,
 case when matched.id is not null then jsonb_build_object(
   'id',matched.id,'channel',matched.channel,'branch',matched.branch,'commit_sha',matched.commit_sha,
   'streams',matched.streams,'stale',matched.stale,'received_at',matched.created_at
 ) end as inventory,
 (select count(*)::int from provider_feeds p where p.current_scope and p.configured and p.commit_sha=l.commit_sha and p.deployment_at is not null) as matches,
 coalesce(i.components,0) as components,coalesce(w.active,0) as active,coalesce(w.late,0) as late,coalesce(w.urgent,0) as urgent,
 coalesce(w.unassigned,0) as unassigned,coalesce(w.owners,array[]::text[]) as owners,
 l.latest<${at}::timestamptz-interval '7 days' as stale from scopes s join latest l using(repository,workspace)
 left join inventories i using(repository,workspace) left join workload w using(repository,workspace)
 left join matching matched using(repository,workspace)
 left join service_workspaces m on m.repository=s.repository and m.workspace=s.workspace and m.removed_at is null
 left join services service on service.id=m.service_id and service.archived_at is null
 left join accounts owner on owner.id=service.owner_account_id
 where (${!input.component.trim()}::boolean or i.matched)
 )
 select * from combined where true
 ${input.filter === 'late' ? db`and late>0` : input.filter === 'unassigned' ? db`and unassigned>0` : input.filter === 'stale' ? db`and stale` : db``}
 ${input.cursor ? db`and key>${input.cursor[0]}` : db``} order by key limit ${input.limit + 1}`;
    const page = rows.slice(0, input.limit).map((r) => row.parse(r));
    const last = page.at(-1);
    return {
      items: page.map((r) =>
        projected.parse({
          ...r,
          service: r.service
            ? { ...r.service, name: untrusted(r.service.name), owner: untrusted(r.service.owner) }
            : null,
          inventory: r.inventory
            ? {
                ...r.inventory,
                channel: untrusted(r.inventory.channel),
                branch: untrusted(r.inventory.branch),
              }
            : null,
          repository: untrusted(r.repository),
          workspace: untrusted(r.workspace),
          branch: untrusted(r.branch),
          owners: r.owners.map((o) => untrusted(o)),
        })
      ),
      next_cursor: last && rows.length > input.limit ? encodeCursor([last.key]) : null,
    };
  },
});
const component = z.object({ name: untrustedTextSchema, streams: z.int(), workspaces: z.int() });
const part = z.object({ key: z.guid(), name: z.string(), streams: z.int(), workspaces: z.int() });
export const workspaceComponents = defineCapability({
  name: 'workspaces.components',
  title: 'Browse current components',
  scope: 'read',
  write: false,
  description:
    'Returns components from the most recent inventory per branch and channel. Linked workspace counts include the current workspace and match the exact reported component name and version.',
  input: scope.extend({ search, limit: pageLimitSchema, cursor }),
  output: pageSchema(component),
  async handler({ db }, input) {
    const rows = await db`with snapshot as (
 select distinct on (repository,workspace,branch,channel) id,repository,workspace
 from intake_reports where format='cyclonedx' order by repository,workspace,branch,channel,created_at desc,id desc
 ), parts as (
 select s.repository,s.workspace,e.name,e.asset_id,s.id from snapshot s join intake_entries e on e.report_id=s.id
 where strpos(lower(e.name),lower(${input.search.trim()}))>0
 ), grouped as (
 select name,(array_agg(asset_id order by asset_id))[1] as key,count(distinct id)::int as streams
 from parts where repository=${input.repository} and workspace=${input.workspace} group by name
 )
 select g.*, (select count(distinct(repository,workspace))::int from parts p where p.name=g.name) as workspaces
 from grouped g ${input.cursor ? db`where key>${input.cursor[0]}` : db``} order by key limit ${input.limit + 1}`;
    const data = rows.slice(0, input.limit).map((r) => part.parse(r));
    const last = data.at(-1);
    return {
      items: data.map((r) => ({
        name: untrusted(r.name),
        streams: r.streams,
        workspaces: r.workspaces,
      })),
      next_cursor: last && rows.length > input.limit ? encodeCursor([last.key]) : null,
    };
  },
});

// Group only the latest submission in each inventory stream. Never infer
// deployment, direct dependency edges, or ownership from a package's name.
const packageView = z.object({
  name: untrustedTextSchema,
  workspaces: z.int(),
  services: z.int(),
  missing_owner: z.int(),
  streams: z.int(),
  stale: z.int(),
  latest: z.date(),
});
const packageRow = packageView.extend({ name: z.string(), key: z.guid() });
const packageCursor = cursorSchema(
  z.tuple([
    z.literal('component'),
    z
      .string()
      .regex(/^[1-9]\d{0,9}$/)
      .refine((s) => Number(s) <= 2147483647),
    cursorUuidPart,
  ])
).optional();
export const workspacePackages = defineCapability({
  name: 'workspaces.packages',
  title: 'Find components across workspaces',
  description:
    'List the exact package and container labels in the latest CycloneDX receipt per repository, folder, branch and channel. Sort by distinct workspaces. Missing ownership counts workspaces without an active service owner. Stale counts inventories older than seven days.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    search,
    filter: z.enum(['all', 'shared', 'unowned', 'stale']).default('all'),
    limit: pageLimitSchema,
    cursor: packageCursor,
  }),
  output: pageSchema(packageView),
  async handler({ db, now }, input) {
    const rows = await db`with snapshot as (
      select distinct on (repository,workspace,branch,channel) id,repository,workspace,created_at
      from intake_reports where format='cyclonedx'
      order by repository,workspace,branch,channel,created_at desc,id desc
    ), ownership as (
      select r.*,s.id as service,a.id as owner from snapshot r
      left join service_workspaces m on m.repository=r.repository and m.workspace=r.workspace and m.removed_at is null
      left join services s on s.id=m.service_id and s.archived_at is null
      left join accounts a on a.id=s.owner_account_id and a.disabled_at is null
    ), usage as (
      select e.name,min(e.asset_id::text)::uuid as key,
        count(distinct (o.repository,o.workspace))::int as workspaces,
        count(distinct o.service)::int as services,
        count(distinct (o.repository,o.workspace)) filter(where o.owner is null)::int as missing_owner,
        count(distinct o.id)::int as streams,
        count(distinct o.id) filter(where o.created_at<${now()}::timestamptz-interval '7 days')::int as stale,
        max(o.created_at) as latest
      from ownership o join intake_entries e on e.report_id=o.id
      where strpos(lower(e.name),lower(${input.search.trim()}))>0 group by e.name
    )
    select * from usage where true
      ${input.filter === 'shared' ? db`and workspaces>1` : input.filter === 'unowned' ? db`and missing_owner>0` : input.filter === 'stale' ? db`and stale>0` : db``}
      ${input.cursor ? db`and (-workspaces,key)>(-${Number(input.cursor[1])}::int,${input.cursor[2]}::uuid)` : db``}
      order by workspaces desc,key limit ${input.limit + 1}`;
    const results = rows.slice(0, input.limit).map((r) => packageRow.parse(r));
    const last = results.at(-1);
    return {
      items: results.map((r) => packageView.parse({ ...r, name: untrusted(r.name) })),
      next_cursor:
        last && rows.length > input.limit
          ? encodeCursor(['component', String(last.workspaces), last.key])
          : null,
    };
  },
});
