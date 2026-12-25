// Stores what a cloud provider listed for one account: its resources, how each is classified, its
// posture checks, and which parts of the listing failed. Runs in the caller's transaction and
// issues a fixed number of statements, whatever the size of the account.
import {
  RETIRED,
  RETIRED_AT,
  type Classifier,
  cloudAccountLock,
  loadClassifier,
} from '@panoptes/capabilities';
import {
  type CloudEnvironment,
  type CloudResourceKind,
  type CloudScanStatus,
  type OsBuildSource,
  type ResourceManager,
  type TrustLevel,
  type TrustLevelSource,
  classifyResource,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import type { CloudAccountSnapshot, CloudResourceSnapshot } from './providers/cloud-types.js';

/** An unchanged check is stored again this often, as evidence that it still runs. */
const CHECK_REPEAT_MS = 24 * 60 * 60_000;
/** Longer than a listing takes, with room for clocks that disagree. */
const LISTING_MS = 10 * 60_000;
const NO_RESOURCE = '00000000-0000-0000-0000-000000000000';

interface StoredRow {
  readonly id: string;
  readonly resource_kind: CloudResourceKind;
  readonly resource_uid: string;
  readonly retired: boolean;
  /** When the machine was created, as last listed. */
  readonly created_at: string | null;
  readonly managed_by: ResourceManager | null;
  readonly declared_trust_level: TrustLevel | null;
  readonly os_name: string | null;
  readonly os_build_id: string | null;
  readonly os_build_source: OsBuildSource | null;
  readonly os_build_observed_at: Date | null;
  readonly active_image_refs: string[] | null;
}

type Labels = Readonly<Record<string, string>>;
interface AccountLabels {
  readonly labels?: Labels;
  readonly tags?: Labels;
}

/** What is known of the account's labels: as read now, or as last read where that failed. */
function knownLabels(snapshot: CloudAccountSnapshot, stored: AccountLabels): AccountLabels {
  const read = snapshot.accountLabels;
  if (read === undefined) return stored;
  const known = (kind: 'labels' | 'tags') =>
    read[kind].complete ? read[kind].values : { ...stored[kind], ...read[kind].values };
  return { labels: known('labels'), tags: known('tags') };
}

/** Text without the two things PostgreSQL can't store, so one odd label never stops a project. */
function storable<T>(value: T): T {
  const clean = (text: string) => text.replaceAll('\0', '').toWellFormed();
  const walk = (item: unknown): unknown => {
    if (typeof item === 'string') return clean(item);
    if (Array.isArray(item)) return item.map(walk);
    if (typeof item !== 'object' || item === null) return item;
    return Object.fromEntries(
      Object.entries(item).map(([key, entry]) => [clean(key), walk(entry)])
    );
  };
  return walk(value) as T;
}

const keyOf = (kind: string, uid: string) => `${kind}\0${uid}`;

function statusOf(snapshot: CloudAccountSnapshot, stored: readonly StoredRow[]): CloudScanStatus {
  const listings = Object.values(snapshot.sections ?? {}).filter(
    (section) => section.kinds.length > 0
  );
  if (listings.length > 0 && listings.every((section) => section.status === 'error')) {
    return 'error';
  }
  const unanswered = listings.some(
    ({ status, kinds }) =>
      status === 'partial' ||
      status === 'error' ||
      // An API that was turned off can't say what became of the resources it listed before.
      (status === 'disabled' &&
        stored.some(
          (row) =>
            !row.retired && row.managed_by === 'collector' && kinds.includes(row.resource_kind)
        ))
  );
  return unanswered ? 'partial' : 'ok';
}

function metadataOf(
  resource: CloudResourceSnapshot,
  uid: string,
  stored: StoredRow | undefined,
  accountKey: string,
  accountLabels: AccountLabels,
  accountEnvironment: CloudEnvironment,
  { rules, settings }: Classifier,
  now: Date
) {
  const attrs = resource.postureAttrs;
  const project =
    typeof attrs.cloud_project === 'string' && attrs.cloud_project.trim() !== ''
      ? attrs.cloud_project.trim().slice(0, 128)
      : accountKey.slice(0, 128);
  const found = classifyResource(
    {
      project,
      name: resource.name,
      uid,
      labels: resource.tags ?? {},
      projectLabels: { ...accountLabels.labels, ...accountLabels.tags },
    },
    rules,
    settings
  );
  const declared = stored?.declared_trust_level ?? null;
  const trust: { trust_level: TrustLevel | null; trust_level_source: TrustLevelSource } =
    found.trust_level === null && declared !== null
      ? { trust_level: declared, trust_level_source: 'ingest' }
      : { trust_level: found.trust_level, trust_level_source: found.trust_level_source };

  const build = typeof attrs.os_build_id === 'string' ? attrs.os_build_id.slice(0, 120) : null;
  const buildUnread = build === null && !('os_build_id' in attrs);
  const os =
    stored !== undefined && (stored.os_build_source === 'agent' || buildUnread)
      ? {
          os_name: stored.os_name,
          os_build_id: stored.os_build_id,
          os_build_source: stored.os_build_source,
          os_build_observed_at: stored.os_build_observed_at?.toISOString() ?? null,
        }
      : {
          os_name: stored?.os_name ?? null,
          os_build_id: build,
          os_build_source:
            build === null ? null : attrs.os_build_source === 'image' ? 'image' : 'label',
          os_build_observed_at: build === null ? null : now.toISOString(),
        };
  const images = Array.isArray(attrs.active_images)
    ? attrs.active_images
        .filter((image): image is string => typeof image === 'string' && image.trim() !== '')
        .map((image) => image.slice(0, 512))
        .slice(0, 50)
    : (stored?.active_image_refs ?? []);
  return {
    cloud_project: project,
    ...trust,
    owner_team: found.owner_team,
    resource_group: found.resource_group ?? resource.resourceGroup?.slice(0, 200) ?? null,
    environment: found.environment ?? accountEnvironment,
    excluded: found.excluded,
    ...os,
    has_runtime_userdata: attrs.has_runtime_userdata === true,
    active_image_refs: images,
  };
}

/** Returns the account's status, and whether it or any section's outcome changed. */
export async function persistCloudSnapshot(
  tx: TransactionSql,
  collected: CloudAccountSnapshot,
  now: Date
): Promise<{ status: CloudScanStatus; changed: boolean } | null> {
  const snapshot = storable(collected);
  if (
    snapshot.resources.length === 0 &&
    snapshot.checks.length === 0 &&
    snapshot.sections === undefined
  ) {
    return null;
  }
  const displayName = snapshot.displayName.slice(0, 160);
  await tx`
    insert into cloud_accounts (provider, account_key, display_name, updated_at)
    values (${snapshot.provider}, ${snapshot.accountKey}, ${displayName}, ${now})
    on conflict (provider, account_key) do nothing`;
  const [found] = await tx<{ id: string }[]>`
    select id from cloud_accounts
    where provider = ${snapshot.provider} and account_key = ${snapshot.accountKey}`;
  if (found === undefined) throw new Error('the cloud account was not stored');
  await tx`select pg_advisory_xact_lock(hashtextextended(${cloudAccountLock(found.id)}, 0))`;
  const [account] = await tx<
    {
      environment: CloudEnvironment;
      last_status: CloudScanStatus;
      outcome: unknown;
      collected_labels: AccountLabels;
    }[]
  >`
    select environment, last_status, collection_sections as outcome, collected_labels
    from cloud_accounts where id = ${found.id}`;
  if (account === undefined) throw new Error('the cloud account was not stored');
  const labels = knownLabels(snapshot, account.collected_labels);

  const stored = await tx<StoredRow[]>`
    select cr.id, cr.resource_kind, cr.resource_uid,
           (cr.posture_attrs -> ${RETIRED}) is not distinct from 'true'::jsonb as retired,
           cr.posture_attrs ->> 'created_at' as created_at,
           m.managed_by, m.declared_trust_level, m.os_name, m.os_build_id, m.os_build_source,
           m.os_build_observed_at, m.active_image_refs
    from cloud_resources cr
    left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
    where cr.cloud_account_id = ${found.id}`;
  const before = new Map(stored.map((row) => [keyOf(row.resource_kind, row.resource_uid), row]));
  const classifier = await loadClassifier(tx);
  const listed = new Map(
    snapshot.resources.map((resource) => {
      const uid = resource.resourceUid.slice(0, 400);
      return [keyOf(resource.resourceKind, uid), { resource, uid }];
    })
  );

  const ids = new Map<string, string>();
  if (listed.size > 0) {
    const saved = await tx<{ id: string; resource_kind: string; resource_uid: string }[]>`
      insert into cloud_resources
        (cloud_account_id, provider, resource_kind, resource_uid, name, region, exposure,
         crown_jewel, tags, posture_attrs, first_seen_at, last_seen_at)
      select ${found.id}::uuid, ${snapshot.provider}, r.resource_kind, r.resource_uid, r.name,
             r.region, r.exposure, r.crown_jewel, r.tags, r.posture_attrs, ${now}, ${now}
      from jsonb_to_recordset(${tx.json(
        [...listed.values()].map(({ resource, uid }) => ({
          resource_kind: resource.resourceKind,
          resource_uid: uid,
          name: resource.name.slice(0, 300),
          region: resource.region?.slice(0, 80) || null,
          exposure: resource.exposure,
          crown_jewel: resource.crownJewel ?? false,
          tags: { ...resource.tags },
          posture_attrs: { ...resource.postureAttrs } as Record<string, never>,
        }))
      )}::jsonb) as r(
        resource_kind text, resource_uid text, name text, region text, exposure text,
        crown_jewel boolean, tags jsonb, posture_attrs jsonb
      )
      order by r.resource_kind collate "C", r.resource_uid collate "C"
      on conflict (cloud_account_id, resource_kind, resource_uid) do update set
        name = excluded.name,
        region = excluded.region,
        exposure = excluded.exposure,
        crown_jewel = cloud_resources.crown_jewel or excluded.crown_jewel,
        tags = excluded.tags,
        posture_attrs = excluded.posture_attrs,
        last_seen_at = excluded.last_seen_at
      returning id, resource_kind, resource_uid`;
    for (const row of saved) ids.set(keyOf(row.resource_kind, row.resource_uid), row.id);

    const recreated = [...listed].flatMap(([key, { resource }]) => {
      const row = before.get(key);
      const created = resource.postureAttrs.created_at;
      if (row === undefined || typeof created !== 'string' || created === row.created_at) return [];
      // It may have been created since this cycle began. A time that is unreadable or far off says
      // nothing about when, so everything reported before now is taken to be the old machine's.
      const at = Date.parse(created);
      return [{ row, createdAt: at <= now.getTime() + LISTING_MS ? new Date(at) : now }];
    });
    const replaced = await forgetPredecessors(tx, recreated, now);
    await tx`
      insert into cloud_resource_metadata (
        cloud_resource_id, managed_by, cloud_project, trust_level, trust_level_source, owner_team,
        resource_group, environment, excluded, os_name, os_build_id, os_build_source,
        os_build_observed_at, has_runtime_userdata, active_image_refs, last_scanned_at, updated_at
      )
      select r.id, 'collector', r.cloud_project, r.trust_level, r.trust_level_source, r.owner_team,
             r.resource_group, r.environment, r.excluded, r.os_name, r.os_build_id,
             r.os_build_source, r.os_build_observed_at, r.has_runtime_userdata,
             r.active_image_refs, ${now}, ${now}
      from jsonb_to_recordset(${tx.json(
        [...listed].map(([key, { resource, uid }]) => {
          const id = ids.get(key)!;
          const row = before.get(key);
          return {
            id,
            ...metadataOf(
              resource,
              uid,
              row !== undefined && replaced.has(row.id)
                ? { ...row, os_name: null, os_build_id: null, os_build_source: null }
                : row,
              snapshot.accountKey,
              labels,
              account.environment,
              classifier,
              now
            ),
          };
        })
      )}::jsonb) as r(
        id uuid, cloud_project text, trust_level text, trust_level_source text, owner_team text,
        resource_group text, environment text, excluded boolean, os_name text, os_build_id text,
        os_build_source text, os_build_observed_at timestamptz, has_runtime_userdata boolean,
        active_image_refs text[]
      )
      on conflict (cloud_resource_id) do update set
        managed_by = excluded.managed_by,
        cloud_project = excluded.cloud_project,
        trust_level = excluded.trust_level,
        trust_level_source = excluded.trust_level_source,
        owner_team = excluded.owner_team,
        resource_group = excluded.resource_group,
        environment = excluded.environment,
        excluded = excluded.excluded,
        os_name = excluded.os_name,
        os_build_id = excluded.os_build_id,
        os_build_source = excluded.os_build_source,
        os_build_observed_at = excluded.os_build_observed_at,
        has_runtime_userdata = excluded.has_runtime_userdata,
        active_image_refs = excluded.active_image_refs,
        last_scanned_at = excluded.last_scanned_at,
        updated_at = excluded.updated_at`;
  }

  const complete = new Set(
    Object.values(snapshot.sections ?? {})
      .filter((section) => section.status === 'ok')
      .flatMap((section) => section.kinds)
  );
  const gone = stored.filter(
    (row) =>
      !row.retired &&
      row.managed_by === 'collector' &&
      complete.has(row.resource_kind) &&
      !listed.has(keyOf(row.resource_kind, row.resource_uid))
  );
  if (gone.length > 0) {
    await tx`
      update cloud_resources
      set posture_attrs = posture_attrs || ${tx.json({
        [RETIRED]: true,
        [RETIRED_AT]: now.toISOString(),
      })}
      where id = any(${gone.map((row) => row.id)}::uuid[])`;
  }

  await saveChecks(tx, found.id, snapshot, ids, now);

  const status = statusOf(snapshot, stored);
  const outcome = Object.fromEntries(
    Object.entries(snapshot.sections ?? {}).map(([name, { status, error, items }]) => [
      name,
      { status, error, items },
    ])
  );
  // An administrator's name for the account stays.
  await tx`
    update cloud_accounts
    set display_name = case when created_by is null then ${displayName} else display_name end,
        last_scanned_at = ${now}, last_status = ${status},
        collection_sections = ${tx.json(outcome)}, collected_labels = ${tx.json({ ...labels })},
        updated_at = ${now}
    where id = ${found.id}`;
  return {
    status,
    changed: status !== account.last_status || failures(outcome) !== failures(account.outcome),
  };
}

/** The sections that did not succeed, without the counts, which change on every run. */
function failures(outcome: unknown): string {
  return Object.entries((outcome ?? {}) as Record<string, { status: string; error: string | null }>)
    .filter(([, section]) => section.status !== 'ok')
    .map(([name, section]) => `${name}:${section.status}:${section.error}`)
    .sort()
    .join(' ');
}

/**
 * A VM created again under an old name is a new machine. What an agent reported before it was
 * created describes the old one, so its packages and OS build must not be read as this one's.
 * Returns the rows whose stored OS build belongs to a predecessor.
 */
async function forgetPredecessors(
  tx: TransactionSql,
  recreated: readonly { row: StoredRow; createdAt: Date }[],
  now: Date
): Promise<ReadonlySet<string>> {
  if (recreated.length === 0) return new Set();
  const machines = tx.json(
    recreated.map(({ row, createdAt }) => ({ id: row.id, created_at: createdAt.toISOString() }))
  );
  await tx`
    update cloud_resource_software crs set removed_at = ${now}
    from jsonb_to_recordset(${machines}::jsonb) as r(id uuid, created_at timestamptz)
    where crs.cloud_resource_id = r.id and crs.removed_at is null
      and crs.last_seen_at < r.created_at`;
  await tx`
    update cloud_resource_metadata m
    set software_snapshot_id = case when m.software_snapshot_at >= r.created_at
                                    then m.software_snapshot_id end,
        software_snapshot_at = case when m.software_snapshot_at >= r.created_at
                                    then m.software_snapshot_at end,
        claims_at = case when m.software_snapshot_at >= r.created_at then m.claims_at end,
        patch_status = case when m.patch_status_at >= r.created_at
                            then m.patch_status else 'unknown' end,
        patch_status_at = case when m.patch_status_at >= r.created_at then m.patch_status_at end,
        kernel_version = case when m.reported_at >= r.created_at and (
                                m.os_build_source is distinct from 'agent'
                                or m.os_build_observed_at >= r.created_at)
                              then m.kernel_version end
    from jsonb_to_recordset(${machines}::jsonb) as r(id uuid, created_at timestamptz)
    where m.cloud_resource_id = r.id`;
  return new Set(
    recreated
      .filter(
        ({ row, createdAt }) =>
          row.os_build_observed_at !== null && row.os_build_observed_at < createdAt
      )
      .map(({ row }) => row.id)
  );
}

async function saveChecks(
  tx: TransactionSql,
  accountId: string,
  snapshot: CloudAccountSnapshot,
  ids: ReadonlyMap<string, string>,
  now: Date
): Promise<void> {
  if (snapshot.checks.length === 0) return;
  const idOf = new Map([...ids].map(([key, id]) => [key.slice(key.indexOf('\0') + 1), id]));
  const rows = snapshot.checks.map((check) => ({
    resource_id: check.resourceUid ? (idOf.get(check.resourceUid.slice(0, 400)) ?? null) : null,
    check_id: check.checkId,
    title: check.title.slice(0, 300),
    severity: check.severity,
    status: check.status,
    evidence: { ...check.evidence } as Record<string, never>,
  }));
  await tx`
    with recent as (
      select distinct on (cloud_resource_id, check_id)
             coalesce(cloud_resource_id, ${NO_RESOURCE}::uuid) as resource_id, check_id, severity,
             status, evidence
      from posture_checks
      where cloud_account_id = ${accountId}::uuid and engine = 'cspm'
        and checked_at > ${new Date(now.getTime() - CHECK_REPEAT_MS)}
      order by cloud_resource_id, check_id, checked_at desc, id desc
    )
    insert into posture_checks
      (cloud_account_id, cloud_resource_id, engine, check_id, title, severity, status, evidence,
       checked_at)
    select ${accountId}::uuid, r.resource_id, 'cspm', r.check_id, r.title, r.severity, r.status,
           r.evidence, ${now}
    from jsonb_to_recordset(${tx.json(rows)}::jsonb) as r(
      resource_id uuid, check_id text, title text, severity text, status text, evidence jsonb
    )
    left join recent
      on recent.resource_id = coalesce(r.resource_id, ${NO_RESOURCE}::uuid)
     and recent.check_id = r.check_id
    where (recent.status, recent.severity, recent.evidence)
      is distinct from (r.status, r.severity, r.evidence)`;
}
