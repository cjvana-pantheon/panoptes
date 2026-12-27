// Builds a ticketing policy's plan from the stored inventory. The preview capability and the worker
// both use it, so a preview shows what a live run would do with the same data.
import {
  type InventoryCoverage,
  type ItemEvidence,
  PanoptesError,
  type StoredTicketingItem,
  type StoredTicketingLink,
  type StoredTicketingPolicy,
  type TicketingFinding,
  type TicketingPlan,
  type TicketingWorkList,
  type TrackedItem,
  type TrackedLink,
  canLowerSeverity,
  mergeFindingCopies,
  planTicketing,
  planTicketingWork,
  readTicketingItem,
  readTicketingLink,
  readTicketingPolicy,
  skipReason,
  ticketingConfigHash,
  utcDate,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { type AffectedReview, reviewAffectedResources } from './exploitability.js';
import { readPurl } from './fleet-ingest.js';
import { inventoryCoverage } from './fleet-inventory.js';
import { RETIRED, inventorySettings, isLive } from './fleet-shared.js';

/** Findings one plan holds in memory. Past it, a plan over some of them would be wrong. */
export const TICKETING_FINDINGS_MAX = 200_000;

const jiraSinkTarget = z.object({
  site_url: z.string().regex(/^https:\/\/[^/?#@]+$/),
  email: z.string().optional(),
});
export type JiraSinkTarget = z.output<typeof jiraSinkTarget> & {
  readonly secret_fingerprint: string | null;
};

/** The Jira site and account of a policy's sink, or null when the sink is gone or not usable. */
export async function jiraSink(
  db: Sql | TransactionSql,
  sinkId: string | null
): Promise<JiraSinkTarget | null> {
  if (sinkId === null) return null;
  const [sink] = await db<{ target_config: unknown; secret_fingerprint: string | null }[]>`
    select s.target_config, k.secret_fingerprint
    from alert_sinks s left join alert_sink_secrets k on k.sink_id = s.id
    where s.id = ${sinkId} and s.kind = 'jira'
      and coalesce((s.target_config ->> 'deleted')::boolean, false) = false`;
  const target = jiraSinkTarget.safeParse(sink?.target_config);
  return target.success
    ? { ...target.data, secret_fingerprint: sink?.secret_fingerprint ?? null }
    : null;
}

export async function ticketingPolicy(
  db: Sql | TransactionSql,
  policyId: string
): Promise<StoredTicketingPolicy> {
  const [row] = await db`select * from ticketing_sync_policies where id = ${policyId}`;
  if (row === undefined) {
    throw new PanoptesError('not_found', 'ticketing sync policy not found');
  }
  return readTicketingPolicy(row);
}

/** Vulnerabilities some live package is claimed to have: CVE ids first, then GHSA ids. */
async function claimedVulnerabilities(db: TransactionSql): Promise<string[]> {
  const rows = await db<{ vuln_id: string }[]>`
    select c.vuln_id
    from software_cves c
    where c.withdrawn_at is null and exists (
      select 1 from cloud_resource_software crs
      join cloud_resources cr on cr.id = crs.cloud_resource_id
      where crs.software_id = c.software_id and crs.removed_at is null and ${isLive(db)}
    )
    group by c.vuln_id
    order by c.vuln_id like 'GHSA-%', c.vuln_id collate "C"`;
  return rows.map((row) => row.vuln_id);
}

interface VexStatement {
  readonly vuln_id: string;
  readonly product_id: string;
  readonly clears: boolean;
}

/** The live statements that clear a vulnerability or say the opposite, by vulnerability id. */
async function vexStatements(
  db: TransactionSql
): Promise<ReadonlyMap<string, readonly VexStatement[]>> {
  const rows = await db<VexStatement[]>`
    select upper(vuln_id) as vuln_id, product_id, status = 'not_affected' as clears
    from vex_statements
    where revoked_at is null and status in ('not_affected', 'affected', 'under_investigation')`;
  const byId = new Map<string, VexStatement[]>();
  for (const row of rows) {
    const same = byId.get(row.vuln_id);
    if (same === undefined) byId.set(row.vuln_id, [row]);
    else same.push(row);
  }
  return byId;
}

const purlQualifiers = (purl: string): string[] =>
  (/\?([^#]*)/.exec(purl)?.[1] ?? '').split('&').filter((pair) => pair !== '');
const purlSubpath = (purl: string): string => /#(.*)$/s.exec(purl)?.[1] ?? '';

/**
 * Whether a VEX product is this copy: its package URL, without a version or with the same one, or its
 * resource. Every qualifier and subpath the product gives has to match before it can clear the copy.
 */
function isVexProduct(
  { product_id: product, clears }: VexStatement,
  copy: { readonly purl: string; readonly resource_uid: string }
): boolean {
  if (product === copy.resource_uid) return true;
  if (!/^pkg:/i.test(product)) return false;
  const [named, own] = [readPurl(product), readPurl(copy.purl)];
  return (
    named.path.toLowerCase() === own.path.toLowerCase() &&
    (named.version === '' || named.version === own.version) &&
    (!clears ||
      (['', purlSubpath(copy.purl)].includes(purlSubpath(product)) &&
        purlQualifiers(product).every((pair) => purlQualifiers(copy.purl).includes(pair))))
  );
}

/** The ids that a statement about this copy clears, unless another one about it says the opposite. */
function clearedFor(
  ids: readonly string[],
  statements: ReadonlyMap<string, readonly VexStatement[]>,
  copy: { readonly purl: string; readonly resource_uid: string }
): ReadonlySet<string> {
  return new Set(
    ids
      .map((id) => id.toUpperCase())
      .filter((id) => {
        const about = (statements.get(id) ?? []).filter((entry) => isVexProduct(entry, copy));
        return about.length > 0 && about.every(({ clears }) => clears);
      })
  );
}

/** An advisory can cover several CVEs, so it is cleared only when all of them are. */
function isCleared(ids: readonly string[], cleared: ReadonlySet<string>): boolean {
  const has = (id: string) => cleared.has(id.toUpperCase());
  const cves = ids.filter((id) => id.startsWith('CVE-'));
  if (ids[0]!.startsWith('CVE-')) return ids.some(has);
  return has(ids[0]!) || (cves.length > 0 && cves.every(has));
}

function findingsOf(
  vulnId: string,
  review: AffectedReview,
  context: {
    readonly snapshots: ReadonlyMap<string, Date>;
    readonly statements: ReadonlyMap<string, readonly VexStatement[]>;
    /** By catalog id, for the vulnerabilities a statement names. */
    readonly purls: ReadonlyMap<string, string>;
    readonly advisoryCopies: Set<string>;
  }
): TicketingFinding[] {
  const ids = review.vulnerabilityIds;
  const copies: TicketingFinding[] = [];
  for (const { resource, claimedAs, rated } of review.reviews) {
    if (!claimedAs.includes(vulnId)) {
      // Claimed only through an advisory that may name several CVEs. The first one takes it.
      const key = JSON.stringify([
        resource.cloud_resource_id,
        resource.software_id,
        resource.location_path,
        claimedAs,
      ]);
      if (context.advisoryCopies.has(key)) continue;
      context.advisoryCopies.add(key);
    }
    const purl = context.purls.get(resource.software_id);
    copies.push({
      vuln_id: vulnId,
      vulnerability_ids: review.vulnerabilityIds,
      claimed_as: claimedAs,
      cloud_resource_id: resource.cloud_resource_id,
      resource_uid: resource.resource_uid,
      resource_name: resource.resource_name,
      resource_group: resource.resource_group,
      cloud_project: resource.cloud_project,
      owner_team: resource.owner_team,
      trust_level: resource.trust_level,
      exposure: resource.exposure,
      software_ids: [resource.software_id],
      package_name: resource.package_name,
      installed_versions: [resource.package_version],
      fixed_versions: resource.fixed_versions,
      fixed_os_builds: resource.fixed_os_builds,
      source_layer: resource.source_layer,
      location_path: resource.location_path,
      original_severity: rated.rawSeverity,
      effective_severity: rated.verdict.effectiveSeverity,
      lowers_to: rated.verdict.lowersTo,
      kev_state: review.kev,
      urgent_sla: rated.verdict.risk.urgentSla,
      risk_score: rated.verdict.risk.score,
      not_exploitable: canLowerSeverity(rated.verdict.rating),
      os_build_verdict: rated.verdict.osBuildVerdict,
      os_build_fix_aged: rated.verdict.osBuildFixAged,
      vex_not_affected:
        purl !== undefined &&
        isCleared(
          ids,
          clearedFor(ids, context.statements, { purl, resource_uid: resource.resource_uid })
        ),
      first_detected_at: resource.first_detected_at,
      snapshot_at: context.snapshots.get(resource.cloud_resource_id) ?? null,
    });
  }
  return mergeFindingCopies(copies);
}

interface EvidenceRow {
  readonly item_id: string;
  readonly retired: boolean;
  readonly snapshot_at: Date | null;
  readonly excluded: boolean;
  readonly sandbox: boolean;
  readonly software_id: string | null;
  readonly version: string | null;
  readonly checked: boolean | null;
  readonly excluded_by_path: boolean | null;
  readonly claimed: boolean | null;
}

/** What the inventory has now where each tracked finding was. An item with no row has no resource. */
async function itemEvidence(
  db: TransactionSql,
  items: readonly StoredTicketingItem[],
  aliases: ReadonlyMap<string, ReadonlySet<string>>
): Promise<ReadonlyMap<string, ItemEvidence>> {
  const asked = items
    .filter((item) => item.cloud_resource_id !== null)
    .map((item) => ({
      item_id: item.id,
      resource_id: item.cloud_resource_id,
      package_name: item.package_name,
      location_path: item.location_path,
      software_ids: item.software_ids,
      vuln_ids: [
        ...new Set([item.vuln_id, ...item.claimed_as, ...(aliases.get(item.vuln_id) ?? [])]),
      ],
    }));
  const evidence = new Map<string, ItemEvidence>();
  for (let start = 0; start < asked.length; start += 2_000) {
    const rows = await db<EvidenceRow[]>`
      select i.item_id,
             (cr.posture_attrs -> ${RETIRED}) is not distinct from 'true'::jsonb as retired,
             m.software_snapshot_at as snapshot_at,
             coalesce(m.excluded, false) as excluded,
             coalesce(m.environment, ca.environment) = 'sandbox' as sandbox,
             copy.software_id, copy.version, copy.checked, copy.excluded_by_path, copy.claimed
      from jsonb_to_recordset(${db.json(asked.slice(start, start + 2_000))}::jsonb) as i(
        item_id uuid, resource_id uuid, package_name text, location_path text,
        software_ids uuid[], vuln_ids text[]
      )
      join cloud_resources cr on cr.id = i.resource_id
      join cloud_accounts ca on ca.id = cr.cloud_account_id
      left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
      left join lateral (
        select crs.software_id, sc.version, crs.claims is not null as checked,
               crs.excluded_by_path,
               exists (
                 select 1 from software_cves c
                 where c.software_id = crs.software_id and c.withdrawn_at is null
                   and c.vuln_id = any(i.vuln_ids)
               ) as claimed
        from cloud_resource_software crs
        join software_catalog sc on sc.id = crs.software_id
        where crs.cloud_resource_id = cr.id and crs.removed_at is null
          and crs.location_path = i.location_path
          and (crs.software_id = any(i.software_ids)
               or lower(sc.package_name collate "C") = lower(i.package_name collate "C"))
      ) copy on true`;
    const byItem = new Map<string, EvidenceRow[]>();
    for (const row of rows) {
      const members = byItem.get(row.item_id);
      if (members === undefined) byItem.set(row.item_id, [row]);
      else members.push(row);
    }
    for (const [id, members] of byItem) {
      const first = members[0]!;
      evidence.set(id, {
        resource: first.retired ? 'retired' : 'live',
        snapshot_at: first.snapshot_at,
        hidden: first.excluded
          ? 'excluded_resource'
          : first.sandbox
            ? 'sandbox'
            : members.some((row) => row.claimed === true && row.excluded_by_path === true)
              ? 'excluded_path'
              : null,
        copies: members.flatMap((row) =>
          row.software_id === null
            ? []
            : [
                {
                  software_id: row.software_id,
                  version: row.version ?? '',
                  checked: row.checked === true,
                  claimed: row.claimed === true,
                },
              ]
        ),
      });
    }
  }
  return evidence;
}

const trackedItem = (item: StoredTicketingItem): TrackedItem => ({
  id: item.id,
  link_id: item.link_id,
  vuln_id: item.vuln_id,
  claimed_as: item.claimed_as,
  cloud_resource_id: item.cloud_resource_id,
  resource_uid: item.resource_uid,
  resource_name: item.resource_name,
  owner_team: item.owner_team,
  software_ids: item.software_ids,
  package_name: item.package_name,
  installed_versions: item.installed_versions,
  fixed_versions: item.fixed_versions,
  fixed_os_builds: item.fixed_os_builds,
  source_layer: item.source_layer,
  location_path: item.location_path,
  original_severity: item.original_severity,
  effective_severity: item.effective_severity,
  kev_state: item.kev_state,
  first_detected: utcDate(item.first_detected),
  affected_at: item.affected_at,
  state: item.state,
  state_reason: item.state_reason,
  state_changed_at: item.state_changed_at,
  listed: item.listed_at !== null,
});

export const isExcepted = (
  link: Pick<StoredTicketingLink, 'excepted_at' | 'exception_until'>,
  now: Date
): boolean =>
  link.excepted_at !== null && (link.exception_until === null || link.exception_until > now);

const trackedLink = (
  link: StoredTicketingLink,
  siteUrl: string | null,
  now: Date
): TrackedLink => ({
  id: link.id,
  group_key: link.group_key,
  group_label: link.group_label,
  part_index: link.part_index,
  marker: link.marker,
  state: link.state,
  external_issue_key: link.external_issue_key,
  original_severity: link.original_severity,
  synced_severity: link.synced_severity,
  kev_flagged: link.kev_flagged,
  manual_override_fields: link.manual_override_fields,
  content_hash: link.content_hash,
  attachment_hash: link.attachment_hash,
  excepted: isExcepted(link, now),
  elsewhere: siteUrl !== null && link.site_url !== siteUrl,
  closed_at: link.closed_at,
  refused_at: link.state === 'create_failed' && link.last_error !== null ? link.updated_at : null,
});

export interface TicketingDraft {
  readonly policy: StoredTicketingPolicy;
  readonly config_hash: string;
  readonly site_url: string | null;
  readonly coverage: InventoryCoverage;
  readonly plan: TicketingPlan;
  readonly work: TicketingWorkList;
  /**
   * Findings without a ticket, by reason. `sandbox`, `excluded_resource` and `excluded_path` also
   * count what the inventory rules leave out, once per vulnerability and resource.
   */
  readonly skipped: Readonly<Record<string, number>>;
  readonly finding_count: number;
}

/**
 * The plan of one policy for the inventory as it is now. Call it in a repeatable-read transaction:
 * two snapshots could show a finding as gone from one place and not yet in another.
 */
export async function draftTicketingPlan(
  db: TransactionSql,
  policyId: string,
  now: Date,
  options: { readonly deskUrl: string | null; readonly assertActive?: () => void }
): Promise<TicketingDraft> {
  const policy = await ticketingPolicy(db, policyId);
  const sink = await jiraSink(db, policy.alert_sink_id);
  const siteUrl = sink?.site_url ?? null;
  const links = (
    await db`select * from ticketing_sync_links where policy_id = ${policyId} order by created_at, id`
  ).map(readTicketingLink);
  const items = (
    await db`
      select * from ticketing_sync_items
      where policy_id = ${policyId} and superseded_at is null order by created_at, id`
  ).map(readTicketingItem);
  const coverage = await inventoryCoverage(db, now);
  const settings = await inventorySettings(db);
  const snapshots = new Map(
    (
      await db<{ id: string; at: Date }[]>`
        select cloud_resource_id as id, software_snapshot_at as at
        from cloud_resource_metadata where software_snapshot_at is not null`
    ).map((row) => [row.id, row.at])
  );
  const statements = policy.honor_vex_not_affected ? await vexStatements(db) : new Map();
  const advisoryCopies = new Set<string>();

  const trackedResources = new Set(items.map((item) => item.cloud_resource_id));
  const aliases = new Map<string, Set<string>>();
  const alias = (id: string, others: readonly string[]) =>
    aliases.set(id, new Set([...(aliases.get(id) ?? []), ...others]));
  const covered = new Set<string>();
  const skipped: Record<string, number> = {};
  const skip = (reason: string, count: number) => {
    if (count > 0) skipped[reason] = (skipped[reason] ?? 0) + count;
  };
  const kept: TicketingFinding[] = [];
  let findingCount = 0;
  for (const vulnId of await claimedVulnerabilities(db)) {
    options.assertActive?.();
    if (covered.has(vulnId)) continue;
    const review = await reviewAffectedResources(
      db,
      vulnId,
      now,
      {
        kev: false,
        scope_changed: false,
        container_hardened: false,
        environment_mitigation: null,
        include_sandbox: !policy.exclude_sandbox,
      },
      { coverage, settings }
    );
    alias(vulnId, review.vulnerabilityIds);
    for (const id of review.vulnerabilityIds) {
      covered.add(id);
      alias(id, [vulnId]);
    }
    skip('excluded_resource', review.leftOut.excluded_resources);
    skip('excluded_path', review.leftOut.excluded_path_resources);
    skip('sandbox', review.leftOut.sandbox_resources);
    const named = review.vulnerabilityIds.some((id) => statements.has(id.toUpperCase()));
    const purls = new Map(
      named
        ? (
            await db<{ id: string; purl: string }[]>`
              select id, purl from software_catalog
              where id = any(${[...new Set(review.reviews.map(({ resource }) => resource.software_id))]}::uuid[])`
          ).map((row) => [row.id, row.purl])
        : []
    );
    const context = { snapshots, statements, purls, advisoryCopies };
    for (const finding of findingsOf(vulnId, review, context)) {
      findingCount += 1;
      const reason = skipReason(finding, policy);
      if (reason !== null && !trackedResources.has(finding.cloud_resource_id)) skip(reason, 1);
      else kept.push(finding);
    }
    if (kept.length > TICKETING_FINDINGS_MAX) {
      throw new PanoptesError(
        'conflict',
        `the policy covers more than ${TICKETING_FINDINGS_MAX} findings; raise min_severity or exclude paths`
      );
    }
  }
  const plan = planTicketing({
    policy,
    links: links.map((link) => trackedLink(link, siteUrl, now)),
    items: items.map(trackedItem),
    findings: kept,
    evidence: await itemEvidence(db, items, aliases),
    now,
  });
  for (const [reason, count] of Object.entries(plan.skipped)) skip(reason, count);
  return {
    policy,
    config_hash: ticketingConfigHash(policy, sink),
    site_url: siteUrl,
    coverage,
    plan,
    work: planTicketingWork(plan, {
      policy_id: policy.id,
      labels: policy.labels,
      field_mapping: policy.field_mapping,
      max_description_chars: policy.max_description_chars,
      max_creates_per_run: policy.max_creates_per_run,
      desk_url: options.deskUrl,
    }),
    skipped,
    finding_count: findingCount,
  };
}
