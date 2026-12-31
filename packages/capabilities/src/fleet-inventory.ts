// Persistent cloud compute patch inventory: which resources a CVE, package or OS build affects,
// patch status rollups, maintenance-window simulation and rescan requests. Writing the inventory
// lives in fleet-ingest.ts, its administrator settings in fleet-admin.ts.
import {
  type AffectedResource,
  BINDING_PATCH_STATUSES,
  type BindingPatchStatus,
  CLOUD_ENVIRONMENTS,
  CLOUD_EXPOSURES,
  CLOUD_RESOURCE_KINDS,
  type CloudEnvironment,
  type CloudExposure,
  type CloudResourceKind,
  FLEET_PATCH_STATUSES,
  type FleetPatchStatus,
  type InventoryCoverage,
  OS_BUILD_LAYERS,
  type OsBuildSource,
  RESCAN_REQUEST_STATUSES,
  RESCAN_TRIGGER_SOURCES,
  RESOURCE_SOFTWARE_LAYERS,
  ROLLOUT_IMPACT_SCOPES,
  ROLLOUT_UPDATE_MECHANISMS,
  type ResourceSoftwareLayer,
  SEVERITIES,
  TRUST_LEVELS,
  type TrustLevel,
  PanoptesError,
  VULN_ID_PATTERN,
  compareToFixedBuilds,
  inventoryCoverageSchema,
  parseOsBuild,
  rescanRequestFromRow,
  rescanRequestSchema,
  rolloutProfileFromRow,
  rolloutProfileSchema,
  simulateMaintenanceWindows,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  cursorSchema,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  storedTextSchema,
} from './define.js';
import { fleetAdminCapabilities } from './fleet-admin.js';
import { inventoryFleetIngest } from './fleet-ingest.js';
import { assertActiveAdmin, isLive, sameVulnerability, trimmedText } from './fleet-shared.js';

/**
 * Every live resource with a package that at least one account says `vulnId` affects, one row per
 * resource, package and path. Excluded and sandbox rows come back flagged, so a caller that leaves
 * them out can say so. An empty list means nothing without `inventoryCoverage`.
 */
export async function affectedResources(
  db: TransactionSql,
  vulnId: string
): Promise<AffectedResource[]> {
  if (!VULN_ID_PATTERN.test(vulnId)) {
    throw new PanoptesError('invalid_input', 'expected a canonical CVE or GHSA identifier');
  }
  return db<AffectedResource[]>`
    with claims as (
      select software_id,
             (${[...SEVERITIES]}::text[])[max(array_position(${[...SEVERITIES]}::text[], severity))]
               as severity,
             coalesce(
               array_agg(distinct fixed_version) filter (where fixed_version is not null),
               '{}'::text[]
             ) as fixed_versions,
             min(first_seen_at) as first_seen_at
      from software_cves
      where vuln_id = ${vulnId} and withdrawn_at is null
      group by software_id
    )
    select cr.id as cloud_resource_id,
           cr.cloud_account_id,
           cr.resource_kind,
           cr.resource_uid,
           cr.name as resource_name,
           m.resource_group,
           coalesce(m.cloud_project, ca.account_key) as cloud_project,
           m.owner_team,
           coalesce(m.environment, ca.environment) as environment,
           m.trust_level,
           cr.exposure,
           coalesce(m.excluded, false) as excluded,
           m.os_name,
           m.os_build_id,
           m.os_build_source,
           m.os_build_observed_at,
           sc.id as software_id,
           sc.package_name,
           sc.version as package_version,
           crs.source_layer,
           crs.location_path,
           crs.excluded_by_path,
           claims.severity,
           claims.fixed_versions,
           array(
             select distinct build
             from software_cves c cross join lateral unnest(c.fixed_os_builds) as build
             where c.software_id = claims.software_id
               and c.vuln_id = ${vulnId}
               and c.withdrawn_at is null
             order by build
           ) as fixed_os_builds,
           greatest(crs.first_seen_at, claims.first_seen_at) as first_detected_at
    from claims
    join software_catalog sc on sc.id = claims.software_id
    join cloud_resource_software crs on crs.software_id = sc.id and crs.removed_at is null
    join cloud_resources cr on cr.id = crs.cloud_resource_id
    join cloud_accounts ca on ca.id = cr.cloud_account_id
    left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
    where ${isLive(db)}
    order by cr.resource_uid collate "C", sc.package_name collate "C",
             crs.location_path collate "C", crs.id`;
}

// Any kind missing here counts toward coverage, so a new kind can't make it look complete.
const KINDS_WITHOUT_SOFTWARE: readonly CloudResourceKind[] = [
  'storage_bucket',
  'iam_role',
  'iam_user',
  'iam_policy',
  'security_group',
  'k8s_namespace',
  'k8s_rbac',
  'artifact_repository',
];
const HOST_KINDS: readonly CloudResourceKind[] = ['vm_instance', 'host_os'];
const STALE_AFTER_MS = 3 * 24 * 60 * 60 * 1000;
const staleBefore = (now: Date) => new Date(now.getTime() - STALE_AFTER_MS);

export async function inventoryCoverage(db: TransactionSql, now: Date): Promise<InventoryCoverage> {
  const stale = staleBefore(now);
  // Only a collector's own listing, or a complete list an export sent for an account no collector
  // lists, shows that nothing is missing. An `ok` status alone can come from a scan of stored rows.
  const [counts] = await db<Omit<InventoryCoverage, 'status'>[]>`
    select count(*)::int as resources_total,
           count(*) filter (where m.software_snapshot_at is not null)::int
             as resources_with_software,
           count(*) filter (where m.software_snapshot_at < ${stale})::int as stale_resources,
           count(*) filter (where m.software_snapshot_at is not null
                              and (m.claims_at >= ${stale}) is not true)::int as unchecked_resources,
           count(*) filter (where m.excluded or exists (
             select 1 from cloud_resource_software crs
             where crs.cloud_resource_id = cr.id and crs.removed_at is null and crs.excluded_by_path
           ))::int as excluded_resources,
           count(*) filter (where coalesce(m.environment, ca.environment) = 'sandbox')::int
             as sandbox_resources,
           count(*) filter (where m.trust_level is null)::int as unclassified_resources,
           (
             select count(*)::int from cloud_accounts
             where enabled and (case
               when collection_sections <> '{}'::jsonb
               then last_status = 'ok' and last_scanned_at >= ${stale}
               else resources_snapshot_at >= ${stale}
             end) is not true
           ) as unlisted_accounts
    from cloud_resources cr
    join cloud_accounts ca on ca.id = cr.cloud_account_id
    left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
    where ${isLive(db)}
      and (cr.resource_kind <> all(${[...KINDS_WITHOUT_SOFTWARE]}::text[])
           or m.software_snapshot_at is not null)`;
  if (!counts) throw new PanoptesError('internal', 'could not count the inventory');
  const builds = await db<{ os_build_id: string | null; os_name: string | null; hosts: number }[]>`
    select m.os_build_id, m.os_name, count(*)::int as hosts
    from cloud_resources cr
    left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
    where ${isLive(db)} and cr.resource_kind = any(${[...HOST_KINDS]}::text[])
    group by m.os_build_id, m.os_name`;

  const complete =
    counts.resources_with_software === counts.resources_total &&
    counts.stale_resources === 0 &&
    counts.unchecked_resources === 0 &&
    counts.unlisted_accounts === 0;
  return {
    ...counts,
    status: counts.resources_with_software === 0 ? 'no_data' : complete ? 'complete' : 'partial',
    unknown_build_resources: builds
      .filter((row) => row.os_build_id === null || !parseOsBuild(row.os_build_id, row.os_name))
      .reduce((total, row) => total + row.hosts, 0),
  };
}

const countSchema = z.int().min(0);
const bindingStatusCountsSchema = z.partialRecord(z.enum(BINDING_PATCH_STATUSES), countSchema);

const blastRadiusRowSchema = z.object({
  cloud_resource_id: z.guid(),
  resource_kind: z.enum(CLOUD_RESOURCE_KINDS),
  resource_uid: untrustedTextSchema,
  resource_name: untrustedTextSchema,
  cloud_project: untrustedTextSchema,
  trust_level: z.enum(TRUST_LEVELS).nullable(),
  owner_team: untrustedTextSchema.nullable(),
  resource_group: untrustedTextSchema.nullable(),
  environment: z.enum(CLOUD_ENVIRONMENTS),
  exposure: z.enum(CLOUD_EXPOSURES),
  os_build_id: untrustedTextSchema.nullable(),
  package_name: untrustedTextSchema.nullable(),
  package_version: untrustedTextSchema.nullable(),
  source_layer: z.enum(RESOURCE_SOFTWARE_LAYERS).nullable(),
  location_path: untrustedTextSchema.nullable(),
  affected_bindings_count: countSchema,
});

interface BlastRadiusRow {
  mapping_id: string;
  resource_id: string;
  resource_kind: CloudResourceKind;
  resource_uid: string;
  resource_name: string;
  cloud_project: string;
  trust_level: TrustLevel | null;
  owner_team: string | null;
  resource_group: string | null;
  environment: CloudEnvironment;
  exposure: CloudExposure;
  os_build_id: string | null;
  package_name: string | null;
  package_version: string | null;
  source_layer: ResourceSoftwareLayer | null;
  location_path: string | null;
  affected_bindings: number;
}

const NO_MAPPING = '00000000-0000-0000-0000-000000000000';
const MAX_OWNER_TEAMS = 200;
const blastRadiusCursor = cursorSchema(z.tuple([cursorUuidPart, cursorUuidPart]));

const mark = (text: string | null) => (text === null ? null : untrusted(text));

export const inventoryCveBlastRadius = defineCapability({
  name: 'inventory.cve_blast_radius',
  title: 'Query fleet blast radius for a CVE, package, or OS build',
  description:
    'Lists the resources in the stored inventory that have a package claimed to be affected by a ' +
    'CVE, a package by name, or an older OS build, with one row per resource, package and path. ' +
    'cve_id also finds claims under the other ids stored advisories give the same vulnerability, ' +
    'and vulnerability_ids names every id searched. ' +
    'Totals count every affected resource once, whatever the page size. An empty result ' +
    'means no host was affected at its last check, and only when coverage.status is complete. fixed_os_builds takes the fixed build of each ' +
    'OS milestone and lists hosts on an older build of the same family and milestone. ' +
    'max_os_build_id is the same for a single build. With a CVE or package, builds clear only ' +
    'packages of the OS itself, never a copy in an image, library or runtime. ' +
    'unknown_build_resources counts the matching hosts that build data can neither list nor ' +
    'clear. hidden_resources counts affected resources left ' +
    'out because they are sandbox, excluded, or only match on an excluded path. include_sandbox and ' +
    'include_excluded_paths, which also covers excluded resources, bring them back. ' +
    'total_affected_bindings leaves out bindings marked current and those on another image. ' +
    'bindings_by_status counts all of them on that image, because a current binding can still sit ' +
    'on a host with an unpatched OS. unlinked_bindings have no live host, so they are in neither.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    cve_id: z.string().regex(VULN_ID_PATTERN).optional(),
    package_name: storedTextSchema(1, 200).optional(),
    max_os_build_id: storedTextSchema(1, 120).optional(),
    fixed_os_builds: z.array(storedTextSchema(1, 120)).min(1).max(32).optional(),
    include_sandbox: z.boolean().default(false),
    include_excluded_paths: z.boolean().default(false),
    limit: z.int().min(1).max(500).default(200),
    cursor: blastRadiusCursor.optional(),
  }),
  output: z.object({
    as_of: z.date(),
    vulnerability_ids: z.array(z.string()),
    total_affected_resources: countSchema,
    hidden_resources: countSchema,
    total_affected_bindings: countSchema,
    bindings_by_status: bindingStatusCountsSchema,
    unlinked_bindings: countSchema,
    by_trust_level: z.partialRecord(z.enum([...TRUST_LEVELS, 'unclassified']), countSchema),
    /** Largest first, at most 200. `owner_teams_total` says how many there are. */
    by_owner_team: z.array(
      z.object({ owner_team: untrustedTextSchema.nullable(), resources: countSchema })
    ),
    owner_teams_total: countSchema,
    unknown_build_resources: countSchema,
    coverage: inventoryCoverageSchema,
    items: z.array(blastRadiusRowSchema),
    /** Null on the last page. */
    next_cursor: z.string().nullable(),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const fixedBuilds = [
      ...(input.fixed_os_builds ?? []),
      ...(input.max_os_build_id === undefined ? [] : [input.max_os_build_id]),
    ];
    if (!input.cve_id && !input.package_name && fixedBuilds.length === 0) {
      throw new PanoptesError(
        'invalid_input',
        'specify at least one of cve_id, package_name, fixed_os_builds, or max_os_build_id'
      );
    }
    if (fixedBuilds.some((build) => parseOsBuild(build) === null)) {
      throw new PanoptesError(
        'invalid_input',
        'a fixed build must name a milestone and a build, for example 125.19216.104.126'
      );
    }
    const now = ctx.now();
    const vulnerabilityIds =
      input.cve_id === undefined ? [] : await sameVulnerability(db, input.cve_id);
    const bySoftware = input.cve_id !== undefined || input.package_name !== undefined;
    const verdicts =
      fixedBuilds.length === 0 ? undefined : await buildVerdicts(db, fixedBuilds, bySoftware);

    const byBuild = db`case
      when ${bySoftware ? db`crs.source_layer = any(${[...OS_BUILD_LAYERS]}::text[])` : db`true`}
      then coalesce(v.verdict, 'unknown') else 'vulnerable'
    end`;
    const matched = db`
      select ${bySoftware ? db`crs.id` : db`${NO_MAPPING}::uuid`} as mapping_id,
             cr.id as resource_id,
             cr.resource_kind,
             cr.resource_uid,
             cr.name as resource_name,
             coalesce(m.cloud_project, ca.account_key) as cloud_project,
             m.trust_level,
             m.owner_team,
             m.resource_group,
             coalesce(m.environment, ca.environment) as environment,
             cr.exposure,
             m.os_build_id,
             ${
               bySoftware
                 ? db`sc.package_name, sc.version as package_version, crs.source_layer,
                      crs.location_path, crs.image_digest,`
                 : db`null::text as package_name, null::text as package_version,
                      null::text as source_layer, null::text as location_path,
                      null::text as image_digest,`
             }
             ${verdicts === undefined ? db`'vulnerable'` : byBuild} as verdict,
             (${input.include_sandbox}::boolean
               or coalesce(m.environment, ca.environment) <> 'sandbox')
             and (${input.include_excluded_paths}::boolean
               or not (coalesce(m.excluded, false)
                       ${bySoftware ? db`or crs.excluded_by_path` : db``})) as visible
      from cloud_resources cr
      join cloud_accounts ca on ca.id = cr.cloud_account_id
      left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
      ${
        bySoftware
          ? db`join cloud_resource_software crs
                 on crs.cloud_resource_id = cr.id and crs.removed_at is null
               join software_catalog sc on sc.id = crs.software_id`
          : db``
      }
      ${
        verdicts === undefined
          ? db``
          : db`left join jsonb_to_recordset(${db.json(verdicts)}::jsonb) as v(
                 os_build_id text, os_name text, os_build_source text, verdict text
               ) on v.os_build_id is not distinct from m.os_build_id
                and v.os_name is not distinct from m.os_name
                and v.os_build_source is not distinct from m.os_build_source`
      }
      where ${isLive(db)}
        ${bySoftware ? db`` : db`and cr.resource_kind = any(${[...HOST_KINDS]}::text[])`}
        ${
          input.cve_id === undefined
            ? db``
            : db`and crs.software_id in (
                select software_id from software_cves
                where vuln_id = any(${vulnerabilityIds}::text[]) and withdrawn_at is null
              )`
        }
        ${
          input.package_name === undefined
            ? db``
            : db`and (lower(sc.package_name) = lower(${input.package_name})
                       or sc.aliases @> array[${input.package_name.toLowerCase()}]::text[])`
        }`;

    const [totals] = await db<
      { affected: number; everywhere: number; unknown_builds: number; unlinked: number }[]
    >`
      with matched as materialized (${matched}),
      judged as (
        select bool_or(visible and verdict = 'vulnerable') as listed,
               bool_or(verdict = 'vulnerable') as affected,
               bool_or(visible and verdict = 'unknown') as unknown
        from matched group by resource_id
      )
      select count(*) filter (where listed)::int as affected,
             count(*) filter (where affected)::int as everywhere,
             count(*) filter (where unknown and not listed)::int as unknown_builds,
             (
               select count(*)::int from workload_bindings b
               left join cloud_resources cr on cr.id = b.cloud_resource_id
               where b.removed_at is null and (cr.id is null or not (${isLive(db)}))
             ) as unlinked
      from judged`;
    if (!totals) throw new PanoptesError('internal', 'could not count the affected resources');

    const groups = await db<
      { by: 'trust' | 'owner'; label: string | null; resources: number; total: number }[]
    >`
      with matched as materialized (${matched}),
      affected as (
        select distinct resource_id, trust_level, owner_team from matched
        where visible and verdict = 'vulnerable'
      ),
      owners as (
        select owner_team, count(*)::int as resources, (count(*) over ())::int as total
        from affected group by owner_team
        order by count(*) desc, owner_team collate "C" nulls last
        limit ${MAX_OWNER_TEAMS}
      )
      select 'trust' as by, trust_level as label, count(*)::int as resources, 0 as total
      from affected group by trust_level
      union all
      select 'owner', owner_team, resources, total from owners`;
    const bindings = await db<{ patch_status: BindingPatchStatus; bindings: number }[]>`
      with matched as materialized (${matched}),
      hosts as (
        select distinct resource_id, image_digest from matched
        where visible and verdict = 'vulnerable'
      )
      select b.patch_status, count(distinct b.id)::int as bindings
      from hosts h
      join workload_bindings b on b.cloud_resource_id = h.resource_id and b.removed_at is null
        and (h.image_digest is null or b.image_digest is null or b.image_digest = h.image_digest)
      group by b.patch_status`;

    // Nothing in this order can change between two pages, so no row moves past the cursor.
    const [from] =
      input.cursor === undefined
        ? []
        : await db<{ resource_uid: string }[]>`
            select resource_uid from cloud_resources where id = ${input.cursor[0]}`;
    if (input.cursor !== undefined && from === undefined) {
      throw new PanoptesError('invalid_input', 'this cursor points to no stored resource');
    }
    const rows = await db<BlastRadiusRow[]>`
      with matched as materialized (${matched})
      select r.*,
             (
               select count(*)::int from workload_bindings b
               where b.cloud_resource_id = r.resource_id and b.removed_at is null
                 and b.patch_status <> 'current'
                 and (r.image_digest is null or b.image_digest is null
                      or b.image_digest = r.image_digest)
             ) as affected_bindings
      from matched r
      where r.visible and r.verdict = 'vulnerable'
        ${
          input.cursor === undefined || from === undefined
            ? db``
            : db`and (r.resource_uid collate "C", r.resource_id, r.mapping_id)
                       > (${from.resource_uid}, ${input.cursor[0]}::uuid, ${input.cursor[1]}::uuid)`
        }
      order by r.resource_uid collate "C", r.resource_id, r.mapping_id
      limit ${input.limit + 1}`;

    const owners = groups.filter((group) => group.by === 'owner');
    return {
      as_of: now,
      vulnerability_ids: vulnerabilityIds,
      total_affected_resources: totals.affected,
      hidden_resources: totals.everywhere - totals.affected,
      total_affected_bindings: bindings
        .filter((row) => row.patch_status !== 'current')
        .reduce((total, row) => total + row.bindings, 0),
      bindings_by_status: Object.fromEntries(
        bindings.map((row) => [row.patch_status, row.bindings])
      ),
      unlinked_bindings: totals.unlinked,
      by_trust_level: Object.fromEntries(
        groups
          .filter((group) => group.by === 'trust')
          .map((group) => [group.label ?? 'unclassified', group.resources])
      ),
      by_owner_team: owners.map((group) => ({
        owner_team: mark(group.label),
        resources: group.resources,
      })),
      owner_teams_total: owners[0]?.total ?? 0,
      unknown_build_resources: totals.unknown_builds,
      coverage: await inventoryCoverage(db, now),
      ...pageFrom(
        rows,
        input.limit,
        (row) => ({
          cloud_resource_id: row.resource_id,
          resource_kind: row.resource_kind,
          resource_uid: untrusted(row.resource_uid),
          resource_name: untrusted(row.resource_name),
          cloud_project: untrusted(row.cloud_project),
          trust_level: row.trust_level,
          owner_team: mark(row.owner_team),
          resource_group: mark(row.resource_group),
          environment: row.environment,
          exposure: row.exposure,
          os_build_id: mark(row.os_build_id),
          package_name: mark(row.package_name),
          package_version: mark(row.package_version),
          source_layer: row.source_layer,
          location_path: mark(row.location_path),
          affected_bindings_count: row.affected_bindings,
        }),
        (row) => [row.resource_id, row.mapping_id]
      ),
    };
  },
});

/** Judges each distinct build once, so a fleet of any size costs one row per build it runs. */
async function buildVerdicts(
  db: TransactionSql,
  fixedBuilds: readonly string[],
  everyKind: boolean
) {
  const builds = await db<
    { os_build_id: string | null; os_name: string | null; os_build_source: OsBuildSource | null }[]
  >`
    select distinct m.os_build_id, m.os_name, m.os_build_source
    from cloud_resources cr
    left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
    where ${isLive(db)}
      ${everyKind ? db`` : db`and cr.resource_kind = any(${[...HOST_KINDS]}::text[])`}`;
  return builds.map((row) => ({
    ...row,
    verdict: compareToFixedBuilds(
      { build: row.os_build_id, osName: row.os_name, source: row.os_build_source },
      fixedBuilds
    ),
  }));
}

/** What `inventory.fleet_patch_status` counts unless a kind is named. A node pool's nodes are VMs. */
const COMPUTE_KINDS: readonly CloudResourceKind[] = [
  'vm_instance',
  'host_os',
  'docker_daemon',
  'k8s_workload',
  'cloud_run_service',
];

export const inventoryFleetPatchStatus = defineCapability({
  name: 'inventory.fleet_patch_status',
  title: 'Summarize cloud compute and binding patch status',
  description:
    'Counts live compute resources (VMs, hosts, container daemons, Kubernetes workloads and Cloud ' +
    'Run services) and workload bindings by patch status. Set resource_kind to count another kind, ' +
    'such as databases or node pools. tenant_id narrows resources to those the tenant has a ' +
    'binding on. The status comes from inventory.fleet_ingest only: a resource nobody reported on ' +
    'is unknown, never current, and so is one last reported current over three days ago. ' +
    'stale_status_resources counts every status that old. coverage says how much of the fleet the ' +
    'package lists cover.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    cloud_project: storedTextSchema(1, 128).optional(),
    trust_level: z.enum(TRUST_LEVELS).optional(),
    owner_team: storedTextSchema(1, 120).optional(),
    environment: z.enum(CLOUD_ENVIRONMENTS).optional(),
    tenant_id: storedTextSchema(1, 120).optional(),
    resource_kind: z.enum(CLOUD_RESOURCE_KINDS).optional(),
  }),
  output: z.object({
    as_of: z.date(),
    resources_by_status: z.partialRecord(z.enum(FLEET_PATCH_STATUSES), countSchema),
    resources_by_kind: z.partialRecord(z.enum(CLOUD_RESOURCE_KINDS), countSchema),
    bindings_by_status: bindingStatusCountsSchema,
    /** Resources whose status was last reported over three days ago, whatever it was. */
    stale_status_resources: countSchema,
    runtime_userdata_resources: countSchema,
    /** Distinct live resources currently under an active unexpired forensic maintenance hold. */
    held_resources: countSchema,
    total_resources: countSchema,
    total_bindings: countSchema,
    /** Bindings with no live host. A resource filter leaves them out of the other counts. */
    unlinked_bindings: countSchema,
    coverage: inventoryCoverageSchema,
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const kinds = input.resource_kind === undefined ? COMPUTE_KINDS : [input.resource_kind];
    const tenant = input.tenant_id === undefined ? db`` : db`and wb.tenant_id = ${input.tenant_id}`;
    const resourceFilter = db`
      ${isLive(db)}
      ${
        input.cloud_project === undefined
          ? db``
          : db`and coalesce(m.cloud_project, ca.account_key) = ${input.cloud_project}`
      }
      ${input.trust_level === undefined ? db`` : db`and m.trust_level = ${input.trust_level}`}
      ${input.owner_team === undefined ? db`` : db`and m.owner_team = ${input.owner_team}`}
      ${
        input.environment === undefined
          ? db``
          : db`and coalesce(m.environment, ca.environment) = ${input.environment}`
      }`;
    const old = db`(m.patch_status_at >= ${staleBefore(now)}) is not true`;
    const status = db`case
      when m.patch_status is null or (m.patch_status = 'current' and ${old}) then 'unknown'
      else m.patch_status
    end`;
    const filtersResources =
      input.cloud_project !== undefined ||
      input.trust_level !== undefined ||
      input.owner_team !== undefined ||
      input.environment !== undefined ||
      input.resource_kind !== undefined;
    const resources = await db<
      {
        resource_kind: CloudResourceKind;
        patch_status: FleetPatchStatus;
        resources: number;
        stale: number;
        userdata: number;
        held: number;
      }[]
    >`
      select cr.resource_kind, ${status} as patch_status, count(*)::int as resources,
             count(*) filter (where m.patch_status <> 'unknown' and ${old})::int as stale,
             count(*) filter (where m.has_runtime_userdata)::int as userdata,
             count(*) filter (
               where exists (
                 select 1 from case_asset_holds h
                 where (
                     h.cloud_resource_id = cr.id
                     or (h.cloud_resource_id is null and h.resource_uid = cr.resource_uid)
                   )
                   and h.released_at is null
                   and (h.expires_at is null or h.expires_at > ${now})
               )
             )::int as held
      from cloud_resources cr
      join cloud_accounts ca on ca.id = cr.cloud_account_id
      left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
      where cr.resource_kind = any(${[...kinds]}::text[]) and ${resourceFilter}
        ${
          input.tenant_id === undefined
            ? db``
            : db`and exists (
                select 1 from workload_bindings wb
                where wb.cloud_resource_id = cr.id and wb.removed_at is null ${tenant}
              )`
        }
      group by 1, 2`;
    const bindings = await db<{ patch_status: BindingPatchStatus; bindings: number }[]>`
      select wb.patch_status, count(*)::int as bindings
      from workload_bindings wb
      ${
        filtersResources
          ? db`join cloud_resources cr on cr.id = wb.cloud_resource_id
               join cloud_accounts ca on ca.id = cr.cloud_account_id
               left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
               where cr.resource_kind = any(${[...kinds]}::text[]) and ${resourceFilter}
                 and wb.removed_at is null`
          : db`where wb.removed_at is null`
      } ${tenant}
      group by wb.patch_status`;
    const [unlinked] = await db<{ bindings: number }[]>`
      select count(*)::int as bindings from workload_bindings wb
      left join cloud_resources cr on cr.id = wb.cloud_resource_id
      where wb.removed_at is null and (cr.id is null or not (${isLive(db)})) ${tenant}`;

    const tally = <K extends string>(rows: readonly (readonly [K, number])[]) => {
      const counts: Partial<Record<K, number>> = {};
      for (const [key, count] of rows) counts[key] = (counts[key] ?? 0) + count;
      return counts;
    };
    return {
      as_of: now,
      resources_by_status: tally(resources.map((row) => [row.patch_status, row.resources])),
      resources_by_kind: tally(resources.map((row) => [row.resource_kind, row.resources])),
      bindings_by_status: tally(bindings.map((row) => [row.patch_status, row.bindings])),
      stale_status_resources: resources.reduce((total, row) => total + row.stale, 0),
      runtime_userdata_resources: resources.reduce((total, row) => total + row.userdata, 0),
      held_resources: resources.reduce((total, row) => total + row.held, 0),
      total_resources: resources.reduce((total, row) => total + row.resources, 0),
      total_bindings: bindings.reduce((total, row) => total + row.bindings, 0),
      unlinked_bindings: unlinked?.bindings ?? 0,
      coverage: await inventoryCoverage(db, now),
    };
  },
});

export const inventoryRolloutProfileUpsert = defineCapability({
  name: 'inventory.rollout_profile_upsert',
  title: 'Upsert service rollout profile for maintenance-window modeling',
  description:
    'Records update mechanism, batch parallelism, unit duration, dependencies, and open ' +
    'patchable CVE count for a resource group so maintenance window impact can be modeled. ' +
    'Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    group_key: trimmedText(1, 160),
    owner_team: trimmedText(1, 120).nullable().optional(),
    trust_level: z.enum(TRUST_LEVELS).default('tl3'),
    update_mechanism: z.enum(ROLLOUT_UPDATE_MECHANISMS),
    requires_maintenance_window: z.boolean().default(false),
    impact_scope: z.enum(ROLLOUT_IMPACT_SCOPES).default('none'),
    unit_count: z.int().min(1).max(100_000).default(1),
    parallelism_limit: z.int().min(1).max(10_000).default(1),
    unit_duration_minutes: z.int().min(1).max(10_000).default(10),
    prep_overhead_minutes: z.int().min(0).max(10_000).default(0),
    customer_notice_lead_days: z.int().min(0).max(365).default(0),
    upstream_dependencies: z.array(storedTextSchema(1, 160)).max(32).default([]),
    open_patchable_cves: z.int().min(0).max(1_000_000).default(0),
    active: z.boolean().default(true),
  }),
  output: rolloutProfileSchema,
  async handler(ctx, input) {
    await assertActiveAdmin(ctx.db, ctx.actor);
    const now = ctx.now();
    const [saved] = await ctx.db`
      insert into rollout_profiles (
        group_key, owner_team, trust_level, update_mechanism, requires_maintenance_window,
        impact_scope, unit_count, parallelism_limit, unit_duration_minutes, prep_overhead_minutes,
        customer_notice_lead_days, upstream_dependencies, open_patchable_cves, active, updated_at
      )
      values (
        ${input.group_key}, ${input.owner_team ?? null}, ${input.trust_level},
        ${input.update_mechanism}, ${input.requires_maintenance_window}, ${input.impact_scope},
        ${input.unit_count}, ${input.parallelism_limit}, ${input.unit_duration_minutes},
        ${input.prep_overhead_minutes}, ${input.customer_notice_lead_days},
        ${input.upstream_dependencies}, ${input.open_patchable_cves}, ${input.active}, ${now}
      )
      on conflict (group_key) do update set
        owner_team = excluded.owner_team,
        trust_level = excluded.trust_level,
        update_mechanism = excluded.update_mechanism,
        requires_maintenance_window = excluded.requires_maintenance_window,
        impact_scope = excluded.impact_scope,
        unit_count = excluded.unit_count,
        parallelism_limit = excluded.parallelism_limit,
        unit_duration_minutes = excluded.unit_duration_minutes,
        prep_overhead_minutes = excluded.prep_overhead_minutes,
        customer_notice_lead_days = excluded.customer_notice_lead_days,
        upstream_dependencies = excluded.upstream_dependencies,
        open_patchable_cves = excluded.open_patchable_cves,
        active = excluded.active,
        updated_at = excluded.updated_at
      returning *`;
    return rolloutProfileFromRow(saved);
  },
});

export const inventoryMaintenanceWindowSimulate = defineCapability({
  name: 'inventory.maintenance_window_simulate',
  title: 'Simulate maintenance window duration against rollout profiles',
  description:
    'Calculates what percentage of services, TL1/TL2 critical groups, and open patchable CVEs ' +
    'can be patched across candidate maintenance window lengths (in minutes). It works only from ' +
    'the rollout profiles an administrator typed in, including their CVE counts. A group fits ' +
    'whole or not at all, a group that needs no window always fits unless held, and dependencies ' +
    'are not modeled. Active forensic asset holds surface in held_resources_count, ' +
    'held_resource_uids, and held_groups, and held groups are withheld from fitting in scenarios ' +
    'and included in unpatched_groups. Both the group stored on a hold and the current inventory ' +
    'group of its host are held. owner_team never hides a hold on a group it selects. A ' +
    'percentage is null when there is nothing to measure.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    window_minutes: z
      .array(z.int().min(15).max(10_080))
      .min(1)
      .max(12)
      .default([60, 120, 240, 360]),
    owner_team: storedTextSchema(1, 120).optional(),
  }),
  output: z.object({
    as_of: z.date(),
    held_resources_count: countSchema,
    held_resource_uids: z.array(untrustedTextSchema),
    held_groups: z.array(untrustedTextSchema),
    scenarios: z.array(
      z.object({
        window_minutes: z.int().min(1),
        services_fit: z.int().min(0),
        total_services: z.int().min(0),
        service_coverage_pct: z.number().nullable(),
        critical_tier_fit: z.int().min(0),
        total_critical_tier: z.int().min(0),
        critical_tier_coverage_pct: z.number().nullable(),
        patchable_cves_cleared: z.int().min(0),
        total_patchable_cves: z.int().min(0),
        cve_coverage_pct: z.number().nullable(),
        unpatched_groups: z.array(z.string()),
      })
    ),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const rows = await ctx.db`
      select * from rollout_profiles
      where active = true
        and (${input.owner_team ?? null}::text is null or owner_team = ${input.owner_team ?? null})
      order by group_key asc`;
    const profiles = rows.map((row) => rolloutProfileFromRow(row));
    const groupKeys = profiles.map((p) => p.group_key);
    // The host may have moved, or its hold may name the group differently, so both groups are held.
    const heldRows = await ctx.db<
      { resource_uid: string; hold_group: string | null; live_group: string | null }[]
    >`
      select distinct h.resource_uid, h.resource_group as hold_group, m.resource_group as live_group
      from case_asset_holds h
      left join cloud_resources cr
        on (
          cr.id = h.cloud_resource_id
          or (h.cloud_resource_id is null and cr.resource_uid = h.resource_uid)
        )
        and ${isLive(ctx.db)}
      left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
      where h.released_at is null
        and (h.expires_at is null or h.expires_at > ${now})
        and (
          ${input.owner_team ?? null}::text is null
          or m.owner_team = ${input.owner_team ?? null}
          or h.resource_group = any(${groupKeys}::text[])
          or m.resource_group = any(${groupKeys}::text[])
        )
      order by h.resource_uid asc`;
    const heldUids = [...new Set(heldRows.map((r) => r.resource_uid))];
    const heldGroups = [
      ...new Set(
        heldRows
          .flatMap((r) => [r.hold_group, r.live_group])
          .filter((g): g is string => g !== null && g.trim() !== '')
      ),
    ].sort();
    const heldGroupSet = new Set(heldGroups);
    return {
      as_of: now,
      held_resources_count: heldUids.length,
      held_resource_uids: heldUids.slice(0, 200).map((u) => untrusted(u)),
      held_groups: heldGroups.slice(0, 200).map((g) => untrusted(g)),
      scenarios: simulateMaintenanceWindows(profiles, input.window_minutes, heldGroupSet).map(
        (s) => ({
          ...s,
          unpatched_groups: [...s.unpatched_groups],
        })
      ),
    };
  },
});

const MAX_QUEUED_RESCANS = 1000;
const MAX_ENDED_RESCANS = 5000;

export const inventoryRescanRequest = defineCapability({
  name: 'inventory.rescan_request',
  title: 'Ask for a rescan of a cloud project',
  description:
    'Asks the worker to list a Google Cloud project out of turn after a deployment, cloud API ' +
    'event, registry push, new CVE, or operator decision. cloud_project picks the project. Without ' +
    'it, the stored resources named by target_resource_uids do, or else those in resource_group. ' +
    'The whole project is listed, and packages and CVE claims still come only from ' +
    'inventory.fleet_ingest. A request fails with a reason when nothing stored matches or no Google ' +
    'Cloud collector is configured for the project. A project is listed on request at most every 5 ' +
    'minutes, and never while the provider asks to wait. Sending the same request again while it is ' +
    'queued returns the first one, unless a listing has begun since. At most 1,000 wait: a new one ends the oldest as failed. ' +
    'Requests stay queued while rescans_enabled is off in inventory.settings_set.',
  scope: 'run',
  write: true,
  mcp: false,
  input: z.strictObject({
    trigger_source: z.enum(RESCAN_TRIGGER_SOURCES),
    resource_group: trimmedText(1, 200),
    cloud_project: trimmedText(1, 128).nullable().optional(),
    target_resource_uids: z.array(trimmedText(1, 400)).max(200).default([]),
    event_ref: trimmedText(1, 240).nullable().optional(),
  }),
  output: rescanRequestSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    const actorId = ctx.actor.kind === 'system' ? null : ctx.actor.id;
    const targets = [...new Set(input.target_resource_uids)].sort();
    await ctx.db`select pg_advisory_xact_lock(hashtextextended('panoptes:rescan_requests', 0))`;
    // A listing that began before this request can answer the queued one, but not this one.
    const [same] = await ctx.db`
      select * from rescan_requests r
      where status = 'queued' and trigger_source = ${input.trigger_source}
        and resource_group = ${input.resource_group}
        and cloud_project is not distinct from ${input.cloud_project ?? null}
        and target_resource_uids = ${targets}::text[]
        and event_ref is not distinct from ${input.event_ref ?? null}
        and not exists (
          select 1 from provider_feeds f
          where f.provider = 'gcp' and (
            (f.inventory_lease_id is not null and f.inventory_next_at > ${now})
            or f.inventory_listed_at >= r.requested_at
          )
        )
      order by requested_at, id limit 1`;
    if (same !== undefined) return rescanRequestFromRow(same);
    const request = {
      trigger_source: input.trigger_source,
      resource_group: input.resource_group,
      cloud_project: input.cloud_project ?? null,
      target_resource_uids: targets,
      event_ref: input.event_ref ?? null,
      requested_by_kind: ctx.actor.kind,
      requested_by_id: actorId,
      requested_at: now,
    };
    await ctx.db`
      update rescan_requests
      set status = 'failed', completed_at = ${now},
          reason = ${`Dropped, because ${MAX_QUEUED_RESCANS} newer requests were waiting.`}
      where status = 'queued' and id in (
        select id from rescan_requests where status = 'queued'
        order by requested_at desc, id desc offset ${MAX_QUEUED_RESCANS - 1}
      )`;
    const [reused] = await ctx.db<{ id: string }[]>`
      select id from rescan_requests where status in ('completed', 'failed')
      order by requested_at desc, id desc offset ${MAX_ENDED_RESCANS - 1} limit 1`;
    const [saved] =
      reused === undefined
        ? await ctx.db`insert into rescan_requests ${ctx.db(request)} returning *`
        : await ctx.db`
            update rescan_requests set ${ctx.db(request)}, id = gen_random_uuid(),
              status = 'queued', sources = '{}', started_at = null, completed_at = null,
              reason = null
            where id = ${reused.id} returning *`;
    return rescanRequestFromRow(saved);
  },
});

export const inventoryRescanList = defineCapability({
  name: 'inventory.rescan_list',
  title: 'List rescan requests',
  description:
    'Lists rescan requests, newest first. running means a listing of one of its projects began. ' +
    'completed means every project was listed after the request, and a reason beside it names what ' +
    'could not be read and which target_resource_uids are not in the inventory. failed always has a reason. The newest 5,000 that ended are kept.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    status: z.enum(RESCAN_REQUEST_STATUSES).optional(),
    limit: z.int().min(1).max(200).default(50),
  }),
  output: z.object({
    as_of: z.date(),
    items: z.array(rescanRequestSchema),
  }),
  async handler(ctx, input) {
    const rows = await ctx.db`
      select * from rescan_requests
      where (${input.status ?? null}::text is null or status = ${input.status ?? null})
      order by requested_at desc, id desc
      limit ${input.limit}`;
    return {
      as_of: ctx.now(),
      items: rows.map((row) => rescanRequestFromRow(row)),
    };
  },
});

export const fleetInventoryCapabilities = [
  inventoryFleetIngest,
  inventoryCveBlastRadius,
  inventoryFleetPatchStatus,
  inventoryRolloutProfileUpsert,
  inventoryMaintenanceWindowSimulate,
  inventoryRescanRequest,
  inventoryRescanList,
  ...fleetAdminCapabilities,
] as const;
