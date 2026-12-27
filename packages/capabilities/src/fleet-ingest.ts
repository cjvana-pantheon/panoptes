// inventory.fleet_ingest: how a host agent or an inventory export writes what a cloud collector
// can't see. Every table is written once per call, in key order, so overlapping calls queue instead
// of deadlocking.
import { randomUUID } from 'node:crypto';
import {
  BINDING_PATCH_STATUSES,
  CLOUD_EXPOSURES,
  CLOUD_POSTURE_PROVIDERS,
  CLOUD_RESOURCE_KINDS,
  type CloudEnvironment,
  type CloudExposure,
  type CloudResourceKind,
  FLEET_PATCH_STATUSES,
  type FleetPatchStatus,
  LABEL_ENVIRONMENTS,
  type LabelEnvironment,
  type LicenseTier,
  OS_BUILD_SOURCES,
  type OsBuildSource,
  PanoptesError,
  RESOURCE_SOFTWARE_LAYERS,
  type ResourceManager,
  SEVERITIES,
  SOFTWARE_SOURCE_KINDS,
  type Severity,
  type SoftwareClaim,
  type SoftwareSourceKind,
  TRUST_LEVELS,
  type TrustLevel,
  type TrustLevelSource,
  VULN_ID_PATTERN,
  classifyResource,
  classifySpdxExpression,
  matchLicenseGlob,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { type HandlerCtx, defineCapability, identifierSchema, storedTextSchema } from './define.js';
import {
  type Classifier,
  RETIRED,
  RETIRED_AT,
  assertActiveAdmin,
  cloudAccountLock,
  isLive,
  loadClassifier,
  trimmedText,
} from './fleet-shared.js';

const MAX_RESOURCES_PER_CALL = 200;
export const MAX_PACKAGES_PER_CALL = 5_000;
export const MAX_PACKAGES_PER_RESOURCE = 20_000;
const MAX_BINDINGS_PER_CALL = 5_000;
const MAX_PACKAGE_ALIASES = 50;
const MAX_CLOCK_SKEW_MS = 5 * 60_000;
// Shared rows that did not change are touched this often, so hosts that report the same packages
// at the same time don't wait for each other.
const REFRESH_AFTER_MS = 60 * 60_000;
const MAX_LISTED_UIDS = 50;

const reportedTime = z.iso
  .datetime({ offset: true })
  .refine((at) => Date.parse(at) >= Date.UTC(2000, 0, 1), 'is too long ago');

/** A rating made from an analysis takes these names as patterns, where `*` and `?` are wildcards. */
const nameText = (max: number) =>
  trimmedText(1, max).refine((name) => !/[*?]/.test(name), { message: 'must not contain * or ?' });

const vulnerabilityInputSchema = z.strictObject({
  id: z.string().regex(VULN_ID_PATTERN),
  severity: z.enum(SEVERITIES).nullable().optional(),
  fixed_version: trimmedText(1, 120).nullable().optional(),
  fixed_os_builds: z.array(trimmedText(1, 120)).max(32).optional(),
});

const softwareEntryInputSchema = z.strictObject({
  purl: trimmedText(1, 400),
  ecosystem: trimmedText(1, 64),
  package_name: nameText(200),
  version: storedTextSchema(0, 120),
  license_expression: trimmedText(1, 512).nullable().optional(),
  source_kind: z.enum(SOFTWARE_SOURCE_KINDS).optional(),
  source_layer: z.enum(RESOURCE_SOFTWARE_LAYERS).default('library'),
  location_path: storedTextSchema(0, 500).default(''),
  image_digest: trimmedText(1, 160).nullable().optional(),
  latest_fixed_version: trimmedText(1, 120).nullable().optional(),
  vulnerabilities: z.array(vulnerabilityInputSchema).max(2000).optional(),
});

/** One call of several that together carry a list too large for one. */
const snapshotInputSchema = (max: number) =>
  z
    .strictObject({
      id: z.guid().toLowerCase(),
      taken_at: reportedTime,
      finalize: z.boolean().default(false),
      expected_count: z.int().min(0).max(max).optional(),
    })
    .refine((snapshot) => !snapshot.finalize || snapshot.expected_count !== undefined, {
      message: 'finalize needs expected_count',
      path: ['expected_count'],
    });

const resourceIngestInputSchema = z.strictObject({
  resource_kind: z.enum(CLOUD_RESOURCE_KINDS),
  resource_uid: trimmedText(1, 400),
  name: trimmedText(1, 300),
  region: trimmedText(1, 80).nullable().optional(),
  exposure: z.enum(CLOUD_EXPOSURES).optional(),
  crown_jewel: z.boolean().optional(),
  cloud_project: nameText(128),
  trust_level: z.enum(TRUST_LEVELS).nullable().optional(),
  owner_team: nameText(120).nullable().optional(),
  resource_group: nameText(200).nullable().optional(),
  environment: z.enum(LABEL_ENVIRONMENTS).optional(),
  os_name: trimmedText(1, 160).nullable().optional(),
  os_build_id: trimmedText(1, 120).nullable().optional(),
  os_build_source: z.enum(OS_BUILD_SOURCES).nullable().optional(),
  kernel_version: trimmedText(1, 120).nullable().optional(),
  patch_status: z.enum(FLEET_PATCH_STATUSES).optional(),
  has_runtime_userdata: z.boolean().optional(),
  active_image_refs: z.array(trimmedText(1, 512)).max(50).optional(),
  software: z.array(softwareEntryInputSchema).max(MAX_PACKAGES_PER_CALL).optional(),
  software_snapshot: snapshotInputSchema(MAX_PACKAGES_PER_RESOURCE).optional(),
});

const bindingIngestInputSchema = z.strictObject({
  binding_key: trimmedText(1, 200),
  tenant_id: trimmedText(1, 120),
  environment_name: trimmedText(1, 64),
  plan_tier: trimmedText(1, 64).nullable().optional(),
  resource_uid: trimmedText(1, 400).nullable().optional(),
  runtime_name: trimmedText(1, 80),
  runtime_version: trimmedText(1, 120),
  image_digest: trimmedText(1, 160).nullable().optional(),
  patch_status: z.enum(BINDING_PATCH_STATUSES).default('unknown'),
  last_converged_at: reportedTime.nullable().optional(),
});

type ResourceInput = z.output<typeof resourceIngestInputSchema>;
type SoftwareInput = z.output<typeof softwareEntryInputSchema>;
type BindingInput = z.output<typeof bindingIngestInputSchema>;
type SnapshotInput = NonNullable<ResourceInput['software_snapshot']>;

interface Account {
  readonly id: string;
  readonly environment: CloudEnvironment;
  readonly exclude_path_globs: string[];
  readonly resources_snapshot_id: string | null;
  readonly resources_snapshot_at: Date | null;
}

/** A token has to be on the account's own list. The `run` scope alone never allows a write. */
async function writableAccount(
  { db, actor }: HandlerCtx,
  provider: string,
  accountKey: string
): Promise<Account> {
  if (actor.kind === 'account') await assertActiveAdmin(db, actor);
  const [account] = await db<(Account & { enabled: boolean; ingest_token_ids: string[] })[]>`
    select id, environment, enabled, ingest_token_ids, exclude_path_globs, resources_snapshot_id,
           resources_snapshot_at
    from cloud_accounts where provider = ${provider} and account_key = ${accountKey}`;
  if (actor.kind === 'token' && account?.ingest_token_ids.includes(actor.id) !== true) {
    throw new PanoptesError(
      'forbidden',
      'an administrator has to register this account and allow this token to write it'
    );
  }
  if (account === undefined) {
    throw new PanoptesError('not_found', 'an administrator has to register this account first');
  }
  if (!account.enabled) throw new PanoptesError('conflict', 'this account is turned off');
  return account;
}

interface StoredResource {
  readonly id: string;
  readonly resource_kind: CloudResourceKind;
  readonly resource_uid: string;
  readonly name: string;
  readonly region: string | null;
  readonly exposure: CloudExposure;
  readonly crown_jewel: boolean;
  readonly tags: Record<string, unknown>;
  readonly created_at: string | null;
}

interface StoredMetadata {
  readonly managed_by: ResourceManager;
  readonly cloud_project: string;
  readonly trust_level: TrustLevel | null;
  readonly trust_level_source: TrustLevelSource;
  readonly owner_team: string | null;
  readonly resource_group: string | null;
  readonly environment: CloudEnvironment;
  readonly excluded: boolean;
  readonly declared_trust_level: TrustLevel | null;
  readonly declared_owner_team: string | null;
  readonly declared_resource_group: string | null;
  readonly declared_environment: LabelEnvironment | null;
  readonly os_name: string | null;
  readonly os_build_id: string | null;
  readonly os_build_source: OsBuildSource | null;
  readonly os_build_observed_at: Date | null;
  readonly kernel_version: string | null;
  readonly patch_status: FleetPatchStatus;
  readonly patch_status_at: Date | null;
  readonly has_runtime_userdata: boolean;
  readonly active_image_refs: string[];
  readonly reported_at: Date | null;
}

interface SnapshotState {
  readonly software_snapshot_id: string | null;
  readonly software_snapshot_at: Date | null;
}

const given = <T>(value: T | undefined, stored: T): T => (value === undefined ? stored : value);

/** The time a report describes. A sender's clock that runs ahead doesn't make its next one old. */
function describedTime(part: SnapshotInput | undefined, now: Date): Date {
  const taken = part === undefined ? now : new Date(part.taken_at);
  return taken > now ? now : taken;
}

/** The OS fields move together: a name from one source must not reinterpret another's build. */
function mergeOs(
  input: ResourceInput,
  stored: StoredMetadata | undefined,
  describes: Date
): Pick<StoredMetadata, 'os_name' | 'os_build_id' | 'os_build_source' | 'os_build_observed_at'> {
  const before = {
    os_name: stored?.os_name ?? null,
    os_build_id: stored?.os_build_id ?? null,
    os_build_source: stored?.os_build_source ?? null,
    os_build_observed_at: stored?.os_build_observed_at ?? null,
  };
  const source = input.os_build_source ?? null;
  if (before.os_build_source === 'agent' && source !== 'agent') return before;
  const os_name = given(input.os_name, before.os_name);
  if (input.os_build_id === undefined) return { ...before, os_name };
  return {
    os_name,
    os_build_id: input.os_build_id,
    os_build_source: input.os_build_id === null ? null : source,
    os_build_observed_at: input.os_build_id === null ? null : describes,
  };
}

function mergeMetadata(
  input: ResourceInput,
  resource: StoredResource,
  stored: StoredMetadata | undefined,
  managedBy: ResourceManager,
  account: Account,
  accountKey: string,
  classifier: Classifier,
  describes: Date
): StoredMetadata {
  const owned = managedBy !== 'ingest';
  const project = owned ? (stored?.cloud_project ?? accountKey.slice(0, 128)) : input.cloud_project;
  const labels = Object.fromEntries(
    Object.entries(resource.tags).filter(
      (entry): entry is [string, string] => typeof entry[1] === 'string'
    )
  );
  const found = classifyResource(
    { project, name: resource.name, uid: resource.resource_uid, labels },
    classifier.rules,
    classifier.settings
  );
  const declared = {
    declared_trust_level: given(input.trust_level, stored?.declared_trust_level ?? null),
    declared_owner_team: given(input.owner_team, stored?.declared_owner_team ?? null),
    declared_resource_group: given(input.resource_group, stored?.declared_resource_group ?? null),
    declared_environment: given(input.environment, stored?.declared_environment ?? null),
  };
  // A collector's listing applied the rules with the project's labels, which are not known here.
  const decided = managedBy === 'collector' && stored !== undefined ? stored : found;
  const trust =
    decided.trust_level_source === 'rule' || decided.trust_level_source === 'label'
      ? { trust_level: decided.trust_level, trust_level_source: decided.trust_level_source }
      : ({
          trust_level: declared.declared_trust_level,
          trust_level_source: declared.declared_trust_level === null ? 'default' : 'ingest',
        } as const);
  const reportedAt = stored?.reported_at ?? null;
  return {
    managed_by: managedBy,
    cloud_project: project,
    ...trust,
    ...declared,
    owner_team: decided.owner_team ?? (owned ? null : declared.declared_owner_team),
    resource_group: decided.resource_group ?? (owned ? null : declared.declared_resource_group),
    environment:
      decided.environment ?? (owned ? null : declared.declared_environment) ?? account.environment,
    excluded: decided.excluded,
    has_runtime_userdata: owned
      ? (stored?.has_runtime_userdata ?? false)
      : given(input.has_runtime_userdata, stored?.has_runtime_userdata ?? false),
    ...mergeOs(input, stored, describes),
    kernel_version: given(input.kernel_version, stored?.kernel_version ?? null),
    ...(input.patch_status === undefined
      ? {
          patch_status: stored?.patch_status ?? 'unknown',
          patch_status_at: stored?.patch_status_at ?? null,
        }
      : { patch_status: input.patch_status, patch_status_at: describes }),
    active_image_refs: given(input.active_image_refs, stored?.active_image_refs ?? []),
    reported_at: reportedAt !== null && reportedAt > describes ? reportedAt : describes,
  };
}

const resourceKey = (row: { resource_kind: string; resource_uid: string }) =>
  `${row.resource_kind}\0${row.resource_uid}`;

interface SavedResource {
  readonly id: string;
  readonly managedBy: ResourceManager;
  readonly input: ResourceInput;
  readonly snapshot: SnapshotState;
  /** The report describes a time before one already stored, or a replaced machine. */
  readonly outdated: boolean;
  /** The report was taken before the collector says the machine was created. */
  readonly replaced: boolean;
}

async function saveResources(
  { db }: HandlerCtx,
  provider: string,
  accountKey: string,
  account: Account,
  inputs: readonly ResourceInput[],
  part: SnapshotInput | undefined,
  now: Date
): Promise<SavedResource[]> {
  if (inputs.length === 0) return [];
  const byKey = new Map(inputs.map((input) => [resourceKey(input), input]));
  if (byKey.size !== inputs.length) {
    throw new PanoptesError('invalid_input', 'a resource is listed twice');
  }
  const classifier = await loadClassifier(db);
  const listed = db.json(
    inputs.map((input) => ({
      resource_kind: input.resource_kind,
      resource_uid: input.resource_uid,
      name: input.name,
      region: input.region ?? null,
      exposure: input.exposure ?? 'unknown',
      crown_jewel: input.crown_jewel ?? false,
    }))
  );
  const created = await db<{ id: string }[]>`
    insert into cloud_resources (
      cloud_account_id, provider, resource_kind, resource_uid, name, region, exposure, crown_jewel,
      first_seen_at, last_seen_at
    )
    select ${account.id}::uuid, ${provider}, r.resource_kind, r.resource_uid, r.name, r.region,
           r.exposure, r.crown_jewel, ${now}, ${now}
    from jsonb_to_recordset(${listed}::jsonb) as r(
      resource_kind text, resource_uid text, name text, region text, exposure text,
      crown_jewel boolean
    )
    order by r.resource_kind collate "C", r.resource_uid collate "C"
    on conflict (cloud_account_id, resource_kind, resource_uid) do nothing
    returning id`;
  const isNew = new Set(created.map((row) => row.id));
  const rows = await db<StoredResource[]>`
    select cr.id, cr.resource_kind, cr.resource_uid, cr.name, cr.region, cr.exposure,
           cr.crown_jewel, cr.tags, cr.posture_attrs ->> 'created_at' as created_at
    from cloud_resources cr
    join jsonb_to_recordset(${listed}::jsonb) as r(resource_kind text, resource_uid text)
      using (resource_kind, resource_uid)
    where cr.cloud_account_id = ${account.id}::uuid
    order by cr.resource_kind collate "C", cr.resource_uid collate "C"
    for update of cr`;
  // Read after the locks are held: another call may have changed them while this one waited.
  const metadata = new Map(
    (
      await db<(StoredMetadata & SnapshotState & { cloud_resource_id: string })[]>`
        select * from cloud_resource_metadata
        where cloud_resource_id = any(${rows.map((row) => row.id)}::uuid[])`
    ).map((row) => [row.cloud_resource_id, row])
  );

  const saved: SavedResource[] = [];
  const resourceRows: Record<string, string | boolean | null>[] = [];
  const metadataRows: (StoredMetadata & { cloud_resource_id: string })[] = [];
  for (const row of rows) {
    const sent = byKey.get(resourceKey(row))!;
    const stored = metadata.get(row.id);
    const describes = describedTime(sent.software_snapshot ?? part, now);
    const created = row.created_at === null ? NaN : Date.parse(row.created_at);
    const replaced = created > describes.getTime() && created <= now.getTime() + MAX_CLOCK_SKEW_MS;
    const outdated = replaced || (stored?.reported_at != null && stored.reported_at > describes);
    const input: ResourceInput = outdated
      ? {
          resource_kind: sent.resource_kind,
          resource_uid: sent.resource_uid,
          name: row.name,
          cloud_project: stored?.cloud_project ?? sent.cloud_project,
        }
      : sent;
    // The posture scan stores resources without metadata, so a row that has none is the scan's.
    const managedBy = stored?.managed_by ?? (isNew.has(row.id) ? 'ingest' : 'scanner');
    const own = managedBy === 'ingest';
    const resource = {
      ...row,
      name: own ? input.name : row.name,
      region: own ? given(input.region, row.region) : row.region,
      exposure: own ? given(input.exposure, row.exposure) : row.exposure,
      crown_jewel: row.crown_jewel || (own && input.crown_jewel === true),
    };
    if (!outdated) {
      resourceRows.push({
        id: row.id,
        name: resource.name,
        region: resource.region,
        exposure: resource.exposure,
        crown_jewel: resource.crown_jewel,
      });
    }
    metadataRows.push({
      cloud_resource_id: row.id,
      ...mergeMetadata(
        input,
        resource,
        stored,
        managedBy,
        account,
        accountKey,
        classifier,
        describes
      ),
    });
    saved.push({
      id: row.id,
      managedBy,
      input: sent,
      snapshot: {
        software_snapshot_id: stored?.software_snapshot_id ?? null,
        software_snapshot_at: stored?.software_snapshot_at ?? null,
      },
      outdated,
      replaced,
    });
  }
  await db`
    update cloud_resources cr
    set name = r.name, region = r.region, exposure = r.exposure, crown_jewel = r.crown_jewel,
        posture_attrs = cr.posture_attrs - ${[RETIRED, RETIRED_AT]}::text[], last_seen_at = ${now}
    from jsonb_to_recordset(${db.json(resourceRows)}::jsonb) as r(
      id uuid, name text, region text, exposure text, crown_jewel boolean
    )
    where cr.id = r.id`;
  await db`
    insert into cloud_resource_metadata (
      cloud_resource_id, managed_by, cloud_project, trust_level, trust_level_source, owner_team,
      resource_group, environment, excluded, declared_trust_level, declared_owner_team,
      declared_resource_group, declared_environment, os_name, os_build_id, os_build_source,
      os_build_observed_at, kernel_version, patch_status, patch_status_at, has_runtime_userdata,
      active_image_refs, reported_at, listed_snapshot_id, last_scanned_at, updated_at
    )
    select r.cloud_resource_id, r.managed_by, r.cloud_project, r.trust_level, r.trust_level_source,
           r.owner_team, r.resource_group, r.environment, r.excluded, r.declared_trust_level,
           r.declared_owner_team, r.declared_resource_group, r.declared_environment, r.os_name,
           r.os_build_id, r.os_build_source, r.os_build_observed_at, r.kernel_version,
           r.patch_status, r.patch_status_at, r.has_runtime_userdata, r.active_image_refs,
           r.reported_at, ${part?.id ?? null}::uuid, ${now}, ${now}
    from jsonb_to_recordset(${db.json(
      metadataRows.map((row) => ({
        ...row,
        os_build_observed_at: row.os_build_observed_at?.toISOString() ?? null,
        patch_status_at: row.patch_status_at?.toISOString() ?? null,
        reported_at: row.reported_at?.toISOString() ?? null,
      }))
    )}::jsonb) as r(
      cloud_resource_id uuid, managed_by text, cloud_project text, trust_level text,
      trust_level_source text, owner_team text, resource_group text, environment text,
      excluded boolean, declared_trust_level text, declared_owner_team text,
      declared_resource_group text, declared_environment text, os_name text, os_build_id text,
      os_build_source text, os_build_observed_at timestamptz, kernel_version text,
      patch_status text, patch_status_at timestamptz, has_runtime_userdata boolean,
      active_image_refs text[], reported_at timestamptz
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
      declared_trust_level = excluded.declared_trust_level,
      declared_owner_team = excluded.declared_owner_team,
      declared_resource_group = excluded.declared_resource_group,
      declared_environment = excluded.declared_environment,
      os_name = excluded.os_name,
      os_build_id = excluded.os_build_id,
      os_build_source = excluded.os_build_source,
      os_build_observed_at = excluded.os_build_observed_at,
      kernel_version = excluded.kernel_version,
      patch_status = excluded.patch_status,
      patch_status_at = excluded.patch_status_at,
      has_runtime_userdata = excluded.has_runtime_userdata,
      active_image_refs = excluded.active_image_refs,
      reported_at = excluded.reported_at,
      listed_snapshot_id =
        coalesce(excluded.listed_snapshot_id, cloud_resource_metadata.listed_snapshot_id),
      last_scanned_at = excluded.last_scanned_at,
      updated_at = excluded.updated_at`;
  return saved;
}

interface CatalogRow {
  readonly id: string;
  readonly purl: string;
  readonly ecosystem: string;
  readonly package_name: string;
  readonly version: string;
  readonly license_expression: string | null;
  readonly source_kind: SoftwareSourceKind;
  readonly latest_fixed_version: string | null;
  readonly aliases: string[];
  readonly last_seen_at: Date;
}
type CatalogFields = Omit<CatalogRow, 'id' | 'purl' | 'last_seen_at'>;

/** The package URL without its qualifiers, split into the package and its version. */
export function readPurl(purl: string): { path: string; version: string } {
  let text = purl.split(/[?#]/, 1)[0]!;
  try {
    text = decodeURIComponent(text);
  } catch {
    // Not percent-encoded the way a package URL should be, so it is read as it stands.
  }
  const at = text.lastIndexOf('@');
  return at > text.lastIndexOf('/')
    ? { path: text.slice(0, at), version: text.slice(at + 1) }
    : { path: text, version: '' };
}

/** Whether the package URL itself ends in this name, with or without its namespace. */
const purlHasName = (purl: string, name: string) =>
  readPurl(purl)
    .path.toLowerCase()
    .endsWith(`/${name.replaceAll(':', '/')}`.toLowerCase());
const purlHasVersion = (purl: string, version: string) => readPurl(purl).version === version;

const LICENSE_CAUTION: readonly LicenseTier[] = [
  'permissive',
  'weak_copyleft',
  'strong_copyleft',
  'unknown',
  'network_copyleft',
  'prohibited',
];
/** Of two accounts' answers for one package, the one that asks for more care. */
function stricterLicense(a: string | null, b: string | null): string | null {
  if (a === null || b === null) return a ?? b;
  const caution = (license: string) =>
    LICENSE_CAUTION.indexOf(classifySpdxExpression(license).tier);
  return caution(b) > caution(a) ? b : a;
}

const sameFields = (a: CatalogFields, b: CatalogFields) =>
  (
    [
      'ecosystem',
      'package_name',
      'version',
      'source_kind',
      'license_expression',
      'latest_fixed_version',
    ] as const
  ).every((key) => a[key] === b[key]);

/** The aliases that leave every name used so far findable once the package is called `shown`. */
function withNames(
  purl: string,
  shown: string,
  before: CatalogFields,
  wanted: CatalogFields
): string[] {
  const aliases = [...before.aliases];
  for (const name of [before.package_name.toLowerCase(), wanted.package_name.toLowerCase()]) {
    const known = name === shown.toLowerCase() || aliases.includes(name);
    // A name the package URL holds always fits: there are only as many as it has segments.
    if (!known && (aliases.length < MAX_PACKAGE_ALIASES || purlHasName(purl, name))) {
      aliases.push(name);
    }
  }
  return aliases;
}

/**
 * Finds or creates one catalog row per package. The catalog is shared, so an account may fill in a
 * blank for everyone, but it can correct a name, kind or license only while no other account's
 * resources use the package. While others do, the package URL settles a name or version, the
 * stricter license stands, and every name is kept as an alias, so whoever came first can't hide the
 * package from a lookup by the name another account uses.
 */
async function saveCatalog(
  { db }: HandlerCtx,
  accountId: string,
  entries: ReadonlyMap<string, SoftwareInput>,
  now: Date
): Promise<{ ids: Map<string, string>; conflicts: number }> {
  const stored = new Map(
    (
      await db<CatalogRow[]>`
        select id, purl, ecosystem, package_name, version, license_expression, source_kind,
               latest_fixed_version, aliases, last_seen_at
        from software_catalog where purl = any(${[...entries.keys()]}::text[])`
    ).map((row) => [row.purl, row])
  );
  const write = new Map<string, CatalogFields>();
  const corrections = new Map<
    string,
    { id: string; fields: CatalogFields; safe: CatalogFields | null }
  >();
  for (const [purl, entry] of entries) {
    const before = stored.get(purl);
    const wanted: CatalogFields = {
      ecosystem: entry.ecosystem,
      package_name: entry.package_name,
      version: entry.version,
      license_expression: entry.license_expression ?? before?.license_expression ?? null,
      source_kind: entry.source_kind ?? before?.source_kind ?? 'library',
      latest_fixed_version: entry.latest_fixed_version ?? before?.latest_fixed_version ?? null,
      aliases: before?.aliases ?? [],
    };
    if (before === undefined) {
      write.set(purl, wanted);
      continue;
    }
    const package_name =
      purlHasName(purl, wanted.package_name) && !purlHasName(purl, before.package_name)
        ? wanted.package_name
        : before.package_name;
    const safe: CatalogFields = {
      ecosystem: before.ecosystem,
      package_name,
      version:
        purlHasVersion(purl, wanted.version) && !purlHasVersion(purl, before.version)
          ? wanted.version
          : before.version,
      source_kind: before.source_kind,
      license_expression: stricterLicense(before.license_expression, wanted.license_expression),
      latest_fixed_version: before.latest_fixed_version ?? wanted.latest_fixed_version,
      aliases: withNames(purl, package_name, before, wanted),
    };
    const due = now.getTime() - before.last_seen_at.getTime() > REFRESH_AFTER_MS;
    if (sameFields(wanted, safe)) {
      if (due || !sameFields(safe, before) || safe.aliases.length !== before.aliases.length) {
        write.set(purl, safe);
      }
      continue;
    }
    const keeps = sameFields(safe, before) && safe.aliases.length === before.aliases.length;
    corrections.set(purl, { id: before.id, fields: wanted, safe: due || !keeps ? safe : null });
  }
  let conflicts = 0;
  if (corrections.size > 0) {
    const shared = new Set(
      (
        await db<{ software_id: string }[]>`
          select distinct crs.software_id
          from cloud_resource_software crs
          join cloud_resources cr on cr.id = crs.cloud_resource_id
          where crs.software_id = any(${[...corrections.values()].map((row) => row.id)}::uuid[])
            and crs.removed_at is null and cr.cloud_account_id <> ${accountId}::uuid`
      ).map((row) => row.software_id)
    );
    for (const [purl, { id, fields, safe }] of corrections) {
      if (!shared.has(id)) write.set(purl, fields);
      else {
        conflicts += 1;
        if (safe !== null) write.set(purl, safe);
      }
    }
  }
  const ids = new Map([...stored].map(([purl, row]) => [purl, row.id]));
  if (write.size > 0) {
    const rows = [...write].map(([purl, fields]) => ({
      purl,
      ...fields,
      license_tier: classifySpdxExpression(fields.license_expression).tier,
    }));
    const saved = await db<{ id: string; purl: string }[]>`
      insert into software_catalog (
        purl, ecosystem, package_name, version, license_expression, license_tier, source_kind,
        latest_fixed_version, aliases, first_seen_at, last_seen_at
      )
      select r.purl, r.ecosystem, r.package_name, r.version, r.license_expression, r.license_tier,
             r.source_kind, r.latest_fixed_version, r.aliases, ${now}, ${now}
      from jsonb_to_recordset(${db.json(rows)}::jsonb) as r(
        purl text, ecosystem text, package_name text, version text, license_expression text,
        license_tier text, source_kind text, latest_fixed_version text, aliases text[]
      )
      order by r.purl collate "C"
      on conflict (purl) do update set
        ecosystem = excluded.ecosystem,
        package_name = excluded.package_name,
        version = excluded.version,
        license_expression = excluded.license_expression,
        license_tier = excluded.license_tier,
        source_kind = excluded.source_kind,
        latest_fixed_version = excluded.latest_fixed_version,
        aliases = array(
          select distinct name from unnest(software_catalog.aliases || excluded.aliases) as name
        ),
        last_seen_at = excluded.last_seen_at
      returning id, purl`;
    for (const row of saved) ids.set(row.purl, row.id);
  }
  return { ids, conflicts };
}

interface Claim {
  readonly software_id: string;
  readonly vuln_id: string;
  readonly severity: Severity | null;
  readonly fixed_version: string | null;
  readonly fixed_os_builds: string[];
}

const severityRank = (severity: Severity | null) => (severity ? SEVERITIES.indexOf(severity) : -1);
const claimKey = (softwareId: string, vulnId: string) => `${softwareId}\0${vulnId}`;

/** What two reports about one package add up to: the higher severity and every fixed build. */
function addUp(a: Claim | undefined, b: Claim): Claim {
  if (a === undefined) return b;
  return {
    ...b,
    severity: severityRank(a.severity) > severityRank(b.severity) ? a.severity : b.severity,
    fixed_version: a.fixed_version ?? b.fixed_version,
    fixed_os_builds: [...new Set([...a.fixed_os_builds, ...b.fixed_os_builds])],
  };
}

const sameClaim = (a: Claim, b: Claim) =>
  a.severity === b.severity &&
  a.fixed_version === b.fixed_version &&
  a.fixed_os_builds.length === b.fixed_os_builds.length &&
  a.fixed_os_builds.every((build) => b.fixed_os_builds.includes(build));

interface Mapping {
  readonly resource_id: string;
  readonly software_id: string;
  readonly location_path: string;
  readonly claims: SoftwareClaim[] | null;
}

const mappingKey = (row: { resource_id: string; software_id: string; location_path: string }) =>
  `${row.resource_id}\0${row.software_id}\0${row.location_path}`;

/**
 * Gives each reported vulnerability the fields the host left out this time and sent before, and
 * says which answers are not what the same host said last time.
 */
async function readReports<T extends Mapping>(
  { db }: HandlerCtx,
  mappings: readonly T[]
): Promise<{ reports: T[]; changed: Set<string> }> {
  const changed = new Set<string>();
  const making = mappings.filter((row) => (row.claims?.length ?? 0) > 0);
  if (making.length === 0) return { reports: [...mappings], changed };
  const stored = await db<{ claims: SoftwareClaim[]; key: string[] }[]>`
    select claims, array[cloud_resource_id::text, software_id::text, location_path] as key
    from cloud_resource_software
    where cloud_resource_id = any(${[...new Set(making.map((row) => row.resource_id))]}::uuid[])
      and software_id = any(${[...new Set(making.map((row) => row.software_id))]}::uuid[])
      and removed_at is null and claims <> '[]'::jsonb`;
  const before = new Map(
    stored.map((row) => [row.key.join('\0'), new Map(row.claims.map((claim) => [claim.id, claim]))])
  );
  const answer = (claim: SoftwareClaim | undefined) =>
    JSON.stringify([claim?.severity, claim?.fixed_version, claim?.fixed_os_builds]);
  const reports = mappings.map((row) => {
    if (row.claims === null) return row;
    const known = before.get(mappingKey(row));
    const claims = row.claims.map((claim) => ({ ...known?.get(claim.id), ...claim }));
    for (const claim of claims) {
      const last = known?.get(claim.id);
      if (last === undefined || answer(last) !== answer(claim)) {
        changed.add(claimKey(row.software_id, claim.id));
      }
    }
    return { ...row, claims };
  });
  return { reports, changed };
}

/**
 * Brings the account's claims in line with what its resources now report. A claim is added or
 * raised as soon as one resource makes it. It is lowered only once no live resource of the account
 * gives the higher answer, and withdrawn only when a resource with a complete, checked list no
 * longer makes it and no other one does. A host with an older vulnerability database, or one that
 * reports later, therefore can't clear what another host found.
 */
async function saveClaims(
  { db }: HandlerCtx,
  accountId: string,
  mappings: readonly Mapping[],
  changed: ReadonlySet<string>,
  completed: readonly string[],
  now: Date
): Promise<void> {
  // One call at a time from here to its commit: a call must see the reports the last one stored.
  await db`select pg_advisory_xact_lock(hashtextextended(${`panoptes:claims:${accountId}`}, 0))`;
  const made = new Map<string, Claim>();
  for (const { software_id, claims } of mappings) {
    for (const claim of claims ?? []) {
      const key = claimKey(software_id, claim.id);
      const said = {
        software_id,
        vuln_id: claim.id,
        severity: claim.severity ?? null,
        fixed_version: claim.fixed_version ?? null,
        fixed_os_builds: claim.fixed_os_builds ?? [],
      };
      made.set(key, addUp(made.get(key), said));
    }
  }
  const stored = await db<(Claim & { last_seen_at: Date })[]>`
    select software_id, vuln_id, severity, fixed_version, fixed_os_builds, last_seen_at
    from software_cves
    where cloud_account_id = ${accountId}::uuid and withdrawn_at is null
      and software_id = any(${[...new Set([...made.values()].map((row) => row.software_id))]}::uuid[])`;
  const seen = new Map(stored.map((row) => [claimKey(row.software_id, row.vuln_id), row]));
  const rows: Claim[] = [];
  const lower: Claim[] = [];
  for (const [key, claim] of made) {
    const before = seen.get(key);
    const next = addUp(before, claim);
    const due =
      before === undefined || now.getTime() - before.last_seen_at.getTime() > REFRESH_AFTER_MS;
    if (due || !sameClaim(before, next)) rows.push(next);
    // Hosts can disagree for good, so the others are asked only when an answer is new, or hourly.
    if (before !== undefined && !sameClaim(next, claim) && (due || changed.has(key))) {
      lower.push(claim);
    }
  }
  if (rows.length > 0) {
    await db`
      insert into software_cves (
        software_id, cloud_account_id, vuln_id, severity, fixed_version, fixed_os_builds,
        first_seen_at, last_seen_at
      )
      select r.software_id, ${accountId}::uuid, r.vuln_id, r.severity, r.fixed_version,
             r.fixed_os_builds, ${now}, ${now}
      from jsonb_to_recordset(${db.json(rows)}::jsonb) as r(
        software_id uuid, vuln_id text, severity text, fixed_version text, fixed_os_builds text[]
      )
      on conflict (software_id, cloud_account_id, vuln_id) do update set
        severity = excluded.severity,
        fixed_version = excluded.fixed_version,
        fixed_os_builds = excluded.fixed_os_builds,
        last_seen_at = excluded.last_seen_at,
        withdrawn_at = null`;
  }
  /** Whether a live resource of the account still reports `c`, with these fields if any. */
  const reported = (fields = db``) => db`exists (
    select 1 from cloud_resource_software crs
    join cloud_resources cr on cr.id = crs.cloud_resource_id
    where crs.software_id = c.software_id and crs.removed_at is null
      and cr.cloud_account_id = c.cloud_account_id and ${isLive(db)}
      and crs.claims @> jsonb_build_array(jsonb_build_object('id', c.vuln_id ${fields}))
  )`;
  if (lower.length > 0) {
    await db`
      update software_cves c
      set severity = (
            select given.severity
            from unnest(${[...SEVERITIES].reverse()}::text[]) with ordinality as given(severity, rank)
            where ${reported(db`, 'severity', given.severity`)}
            order by given.rank limit 1
          ),
          fixed_version = case
            when ${reported(db`, 'fixed_version', c.fixed_version`)} then c.fixed_version
            else r.fixed_version
          end,
          fixed_os_builds = array(
            select build from unnest(c.fixed_os_builds) with ordinality as given(build, place)
            where ${reported(db`, 'fixed_os_builds', jsonb_build_array(build)`)}
            order by place
          )
      from jsonb_to_recordset(${db.json(lower)}::jsonb) as r(
        software_id uuid, vuln_id text, fixed_version text
      )
      where c.software_id = r.software_id and c.vuln_id = r.vuln_id
        and c.cloud_account_id = ${accountId}::uuid`;
  }
  if (completed.length > 0) {
    await db`
      with checked as materialized (
        select software_id, claims from cloud_resource_software
        where cloud_resource_id = any(${[...completed]}::uuid[])
          and removed_at is null and claims is not null
      ),
      named as materialized (
        select software_id, claim ->> 'id' as vuln_id
        from checked cross join lateral jsonb_array_elements(claims) as claim
      )
      update software_cves c set withdrawn_at = ${now}
      where c.cloud_account_id = ${accountId}::uuid and c.withdrawn_at is null
        and c.software_id in (select software_id from checked)
        and not exists (
          select 1 from named where named.software_id = c.software_id and named.vuln_id = c.vuln_id
        )
        and not ${reported()}`;
  }
}

const SNAPSHOT_STATES = ['complete', 'in_progress', 'count_mismatch', 'superseded'] as const;
type SnapshotStatus = (typeof SNAPSHOT_STATES)[number];
const snapshotResultSchema = z.object({
  /**
   * `complete`: the stored list is now exactly this one. `in_progress`: stored, but nothing is
   * retired or withdrawn before the finalizing call. `count_mismatch`: parts are missing, so
   * nothing was. `superseded`: a newer list is already complete, or the machine was created after
   * this one was taken, so it was ignored.
   */
  status: z.enum(SNAPSHOT_STATES),
  stored_count: z.int().min(0),
});

/** Entries that name one vulnerability twice count as one, with the higher severity. */
function oneEach(vulnerabilities: NonNullable<SoftwareInput['vulnerabilities']>): SoftwareClaim[] {
  const claims = new Map<string, SoftwareClaim>();
  for (const next of vulnerabilities) {
    const before = claims.get(next.id);
    const claim = { ...before, ...next };
    if (before?.severity && severityRank(before.severity) > severityRank(next.severity ?? null)) {
      claim.severity = before.severity;
    }
    if (before?.fixed_os_builds && next.fixed_os_builds) {
      claim.fixed_os_builds = [...new Set([...before.fixed_os_builds, ...next.fixed_os_builds])];
    }
    claims.set(next.id, claim);
  }
  return [...claims.values()];
}

interface PackageList {
  readonly resourceId: string;
  readonly uid: string;
  readonly snapshotId: string;
  readonly takenAt: Date;
  readonly finalize: boolean;
  readonly expected: number | null;
  readonly packages: Map<string, SoftwareInput>;
  status: SnapshotStatus;
  stored: number;
  /** When the least recently checked of its packages was checked for vulnerabilities. */
  checkedAt: Date | null;
}

function packageList(
  { id, input, snapshot, replaced }: SavedResource,
  now: Date
): PackageList | null {
  const { software, software_snapshot: part } = input;
  if (software === undefined && part === undefined) return null;
  const takenAt = part === undefined ? now : new Date(part.taken_at);
  const newer =
    replaced ||
    (part !== undefined &&
      snapshot.software_snapshot_id !== part.id &&
      snapshot.software_snapshot_at !== null &&
      snapshot.software_snapshot_at > takenAt);
  return {
    resourceId: id,
    uid: input.resource_uid,
    snapshotId: part?.id ?? randomUUID(),
    takenAt,
    finalize: part?.finalize ?? true,
    expected: part?.expected_count ?? null,
    packages: new Map(
      (newer ? [] : (software ?? [])).map((entry) => [
        `${entry.purl}\0${entry.location_path}`,
        entry,
      ])
    ),
    status: newer ? 'superseded' : 'in_progress',
    stored: 0,
    checkedAt: null,
  };
}

async function saveSoftware(
  ctx: HandlerCtx,
  account: Account,
  resources: readonly SavedResource[],
  now: Date
): Promise<{ lists: PackageList[]; catalog: number; mappings: number; conflicts: number }> {
  const { db } = ctx;
  const lists = resources
    .map((resource) => packageList(resource, now))
    .filter((list): list is PackageList => list !== null);
  const live = lists.filter((list) => list.status !== 'superseded');
  if (live.length === 0) return { lists, catalog: 0, mappings: 0, conflicts: 0 };

  const byPurl = new Map<string, SoftwareInput>();
  for (const list of live)
    for (const entry of list.packages.values()) byPurl.set(entry.purl, entry);
  const { ids, conflicts } = await saveCatalog(ctx, account.id, byPurl, now);

  const { reports, changed } = await readReports(
    ctx,
    live.flatMap((list) =>
      [...list.packages.values()].map((entry) => ({
        resource_id: list.resourceId,
        software_id: ids.get(entry.purl)!,
        source_layer: entry.source_layer,
        location_path: entry.location_path,
        image_digest: entry.image_digest ?? null,
        excluded: account.exclude_path_globs.some((glob) =>
          matchLicenseGlob(glob, entry.location_path)
        ),
        snapshot_id: list.snapshotId,
        claims: entry.vulnerabilities === undefined ? null : oneEach(entry.vulnerabilities),
        claims_at: entry.vulnerabilities === undefined ? null : list.takenAt.toISOString(),
      }))
    )
  );
  if (reports.length > 0) {
    await db`
      insert into cloud_resource_software (
        cloud_resource_id, software_id, source_layer, location_path, image_digest,
        excluded_by_path, last_snapshot_id, claims, claims_at, first_seen_at, last_seen_at,
        removed_at
      )
      select r.resource_id, r.software_id, r.source_layer, r.location_path, r.image_digest,
             r.excluded, r.snapshot_id, nullif(r.claims, 'null'::jsonb), r.claims_at, ${now},
             ${now}, null
      from jsonb_to_recordset(${db.json(reports)}::jsonb) as r(
        resource_id uuid, software_id uuid, source_layer text, location_path text,
        image_digest text, excluded boolean, snapshot_id uuid, claims jsonb, claims_at timestamptz
      )
      order by r.resource_id, r.software_id, r.location_path collate "C"
      on conflict (cloud_resource_id, software_id, location_path) do update set
        source_layer = excluded.source_layer,
        image_digest = excluded.image_digest,
        excluded_by_path = excluded.excluded_by_path,
        last_snapshot_id = excluded.last_snapshot_id,
        claims = case
          when excluded.claims is null and cloud_resource_software.removed_at is null
          then cloud_resource_software.claims else excluded.claims
        end,
        claims_at = case
          when excluded.claims is null and cloud_resource_software.removed_at is null
          then cloud_resource_software.claims_at else excluded.claims_at
        end,
        last_seen_at = excluded.last_seen_at,
        removed_at = null`;
  }

  const listed = db.json(
    live.map((list) => ({ resource_id: list.resourceId, snapshot_id: list.snapshotId }))
  );
  const counts = new Map(
    (
      await db<{ resource_id: string; stored: number; checked_at: Date | null }[]>`
        select r.resource_id, count(*)::int as stored,
               case when count(*) = count(crs.claims_at) then min(crs.claims_at) end as checked_at
        from jsonb_to_recordset(${listed}::jsonb) as r(resource_id uuid, snapshot_id uuid)
        join cloud_resource_software crs
          on crs.cloud_resource_id = r.resource_id and crs.last_snapshot_id = r.snapshot_id
        group by r.resource_id`
    ).map((row) => [row.resource_id, row])
  );
  for (const list of live) {
    const found = counts.get(list.resourceId);
    list.stored = found?.stored ?? 0;
    list.checkedAt = found === undefined ? list.takenAt : found.checked_at;
    if (list.stored > MAX_PACKAGES_PER_RESOURCE) {
      throw new PanoptesError(
        'invalid_input',
        `a resource can have at most ${MAX_PACKAGES_PER_RESOURCE} packages`
      );
    }
    if (!list.finalize) continue;
    list.status =
      list.expected === null || list.expected === list.stored ? 'complete' : 'count_mismatch';
  }
  const complete = live.filter((list) => list.status === 'complete');
  if (complete.length > 0) {
    const done = db.json(
      complete.map((list) => ({
        resource_id: list.resourceId,
        snapshot_id: list.snapshotId,
        taken_at: list.takenAt.toISOString(),
        checked_at: list.checkedAt?.toISOString() ?? null,
      }))
    );
    // An older list that completed between this one's parts may have retired some of its packages.
    await db`
      update cloud_resource_software crs
      set removed_at = case
        when crs.last_snapshot_id = r.snapshot_id then null else ${now}::timestamptz
      end
      from jsonb_to_recordset(${done}::jsonb) as r(resource_id uuid, snapshot_id uuid)
      where crs.cloud_resource_id = r.resource_id
        and (crs.last_snapshot_id is distinct from r.snapshot_id) = (crs.removed_at is null)`;
    await db`
      update cloud_resource_metadata m
      set software_snapshot_id = r.snapshot_id, software_snapshot_at = r.taken_at,
          claims_at = r.checked_at
      from jsonb_to_recordset(${done}::jsonb) as r(
        resource_id uuid, snapshot_id uuid, taken_at timestamptz, checked_at timestamptz
      )
      where m.cloud_resource_id = r.resource_id`;
  }
  await saveClaims(
    ctx,
    account.id,
    reports,
    changed,
    complete.map((list) => list.resourceId),
    now
  );
  return { lists, catalog: byPurl.size, mappings: reports.length, conflicts };
}

interface BindingResult {
  readonly upserted: number;
  readonly unresolved: string[];
  readonly snapshot: z.output<typeof snapshotResultSchema> | null;
}

async function saveBindings(
  { db }: HandlerCtx,
  accountId: string,
  inputs: readonly BindingInput[],
  part: SnapshotInput | undefined,
  now: Date
): Promise<BindingResult> {
  if (inputs.length === 0 && part === undefined) {
    return { upserted: 0, unresolved: [], snapshot: null };
  }
  const takenAt = part === undefined ? now : new Date(part.taken_at);
  const describes = describedTime(part, now);
  if (part !== undefined) {
    const [state] = await db<{ id: string | null; taken_at: Date | null }[]>`
      select bindings_snapshot_id as id, bindings_snapshot_at as taken_at
      from cloud_accounts where id = ${accountId}`;
    if (state?.taken_at && state.id !== part.id && state.taken_at > takenAt) {
      return { upserted: 0, unresolved: [], snapshot: { status: 'superseded', stored_count: 0 } };
    }
  }
  const bindings = [...new Map(inputs.map((input) => [input.binding_key, input])).values()];
  const uids = [...new Set(bindings.flatMap((input) => input.resource_uid ?? []))];
  const hosts = new Map(
    (
      await db<{ id: string; resource_uid: string }[]>`
        select distinct on (resource_uid) id, resource_uid
        from cloud_resources
        where cloud_account_id = ${accountId} and resource_uid = any(${uids}::text[])
        order by resource_uid, resource_kind = 'vm_instance' desc, resource_kind`
    ).map((row) => [row.resource_uid, row.id])
  );
  if (bindings.length > 0) {
    await db`
      insert into workload_bindings (
        cloud_account_id, binding_key, tenant_id, environment_name, plan_tier, cloud_resource_id,
        runtime_name, runtime_version, image_digest, patch_status, last_converged_at,
        last_snapshot_id, last_seen_at, removed_at, updated_at
      )
      select ${accountId}::uuid, r.binding_key, r.tenant_id, r.environment_name, r.plan_tier,
             case when r.keep_host then stored.cloud_resource_id else r.resource_id end,
             r.runtime_name, r.runtime_version, r.image_digest, r.patch_status,
             r.last_converged_at, ${part?.id ?? null}::uuid, ${describes}, null, ${now}
      from jsonb_to_recordset(${db.json(
        bindings.map((input) => ({
          binding_key: input.binding_key,
          tenant_id: input.tenant_id,
          environment_name: input.environment_name,
          plan_tier: input.plan_tier ?? null,
          keep_host: input.resource_uid === undefined,
          resource_id: input.resource_uid ? (hosts.get(input.resource_uid) ?? null) : null,
          runtime_name: input.runtime_name,
          runtime_version: input.runtime_version,
          image_digest: input.image_digest ?? null,
          patch_status: input.patch_status,
          last_converged_at: input.last_converged_at ?? null,
        }))
      )}::jsonb) as r(
        binding_key text, tenant_id text, environment_name text, plan_tier text,
        keep_host boolean, resource_id uuid, runtime_name text, runtime_version text,
        image_digest text, patch_status text, last_converged_at timestamptz
      )
      left join workload_bindings stored
        on stored.cloud_account_id = ${accountId}::uuid and stored.binding_key = r.binding_key
      order by r.binding_key collate "C"
      on conflict (cloud_account_id, binding_key) do update set
        tenant_id = excluded.tenant_id,
        environment_name = excluded.environment_name,
        plan_tier = excluded.plan_tier,
        cloud_resource_id = excluded.cloud_resource_id,
        runtime_name = excluded.runtime_name,
        runtime_version = excluded.runtime_version,
        image_digest = excluded.image_digest,
        patch_status = excluded.patch_status,
        last_converged_at = excluded.last_converged_at,
        last_snapshot_id = coalesce(excluded.last_snapshot_id, workload_bindings.last_snapshot_id),
        last_seen_at = excluded.last_seen_at,
        removed_at = null,
        updated_at = excluded.updated_at
      where workload_bindings.last_seen_at <= excluded.last_seen_at`;
    if (part !== undefined) {
      // A binding reported again since the list was taken keeps its newer values and still counts.
      await db`
        update workload_bindings set last_snapshot_id = ${part.id}
        where cloud_account_id = ${accountId}
          and binding_key = any(${bindings.map((input) => input.binding_key)}::text[])
          and last_seen_at > ${describes} and last_snapshot_id is distinct from ${part.id}::uuid`;
    }
  }
  const result = {
    upserted: bindings.length,
    unresolved: uids.filter((uid) => !hosts.has(uid)),
  };
  if (part === undefined) return { ...result, snapshot: null };

  const [counted] = await db<{ stored: number }[]>`
    select count(*)::int as stored from workload_bindings
    where cloud_account_id = ${accountId} and last_snapshot_id = ${part.id}`;
  const stored = counted?.stored ?? 0;
  const status = !part.finalize
    ? 'in_progress'
    : part.expected_count === stored
      ? 'complete'
      : 'count_mismatch';
  if (status === 'complete') {
    // A locked row is being reported right now, so it has not gone.
    await db`
      update workload_bindings b
      set removed_at = case when b.last_snapshot_id = ${part.id} then null else ${now}::timestamptz end
      from (
        select id from workload_bindings
        where cloud_account_id = ${accountId}
          and case
            when last_snapshot_id = ${part.id} then removed_at is not null
            else removed_at is null and last_seen_at <= ${describes}
          end
        for update skip locked
      ) as moved
      where b.id = moved.id`;
    await db`
      update cloud_accounts
      set bindings_snapshot_id = ${part.id}, bindings_snapshot_at = ${takenAt}
      where id = ${accountId}`;
  }
  return { ...result, snapshot: { status, stored_count: stored } };
}

/** Finishes one part of a list of every resource in the account. */
async function finishResources(
  { db }: HandlerCtx,
  accountId: string,
  part: SnapshotInput,
  now: Date
): Promise<z.output<typeof snapshotResultSchema>> {
  const [counted] = await db<{ stored: number }[]>`
    select count(*)::int as stored
    from cloud_resource_metadata m join cloud_resources cr on cr.id = m.cloud_resource_id
    where cr.cloud_account_id = ${accountId} and m.listed_snapshot_id = ${part.id}`;
  const stored = counted?.stored ?? 0;
  if (!part.finalize) return { status: 'in_progress', stored_count: stored };
  if (part.expected_count !== stored) return { status: 'count_mismatch', stored_count: stored };
  // A locked row is being reported right now, so it has not gone.
  await db`
    update cloud_resources
    set posture_attrs = posture_attrs || ${db.json({
      [RETIRED]: true,
      [RETIRED_AT]: now.toISOString(),
    })}
    where id in (
      select cr.id from cloud_resources cr
      join cloud_resource_metadata m on m.cloud_resource_id = cr.id
      where cr.cloud_account_id = ${accountId} and m.managed_by = 'ingest' and ${isLive(db)}
        and m.listed_snapshot_id is distinct from ${part.id}::uuid
        and m.reported_at <= ${describedTime(part, now)}
      for update of cr skip locked
    )`;
  await db`
    update cloud_accounts
    set resources_snapshot_id = ${part.id}, resources_snapshot_at = ${new Date(part.taken_at)}
    where id = ${accountId}`;
  return { status: 'complete', stored_count: stored };
}

function assertNotFromTheFuture(snapshots: readonly (SnapshotInput | undefined)[], now: Date) {
  const latest = now.getTime() + MAX_CLOCK_SKEW_MS;
  if (snapshots.some((part) => part !== undefined && Date.parse(part.taken_at) > latest)) {
    throw new PanoptesError('invalid_input', 'taken_at is in the future');
  }
}

export const inventoryFleetIngest = defineCapability({
  name: 'inventory.fleet_ingest',
  title: 'Ingest cloud compute patch and software catalog snapshot',
  description:
    'Stores hosts, their OS build and packages, and workload bindings for one registered cloud ' +
    'account. A token can write only an account an administrator listed it on, and can never ' +
    'create one. Fields left out keep their value and null clears them. On a resource a collector ' +
    'also lists, only the OS, kernel, patch status, images, packages and an otherwise unset trust ' +
    'level are taken. No caller can mark a resource sandbox or excluded. A software list replaces ' +
    'the stored list, unless software_snapshot says it is one part: then packages are retired only ' +
    'when the call with finalize matches expected_count, the number of distinct purl and path ' +
    'pairs. bindings_snapshot does the same for bindings, and resources_snapshot for resources: ' +
    'its final call retires resources only this operation knows that are not in it, and shows that ' +
    'an account no collector lists was listed in full. A vulnerabilities list says what is known ' +
    'to affect that package on that host, and an empty one that a check found nothing. Without it ' +
    'the package counts as not checked. A claim is withdrawn once no host in the account makes it. ' +
    'A report about a time before the one already stored changes no resource fields. ' +
    'os_build_source agent means the running host reported the build, and only that can prove a ' +
    'host is patched.',
  scope: 'run',
  write: true,
  mcp: false,
  input: z
    .strictObject({
      provider: z.enum(CLOUD_POSTURE_PROVIDERS).default('gcp'),
      account_key: identifierSchema,
      resources: z.array(resourceIngestInputSchema).max(MAX_RESOURCES_PER_CALL).default([]),
      resources_snapshot: snapshotInputSchema(1_000_000).optional(),
      bindings: z.array(bindingIngestInputSchema).max(MAX_BINDINGS_PER_CALL).default([]),
      bindings_snapshot: snapshotInputSchema(10_000_000).optional(),
    })
    .refine(
      (input) =>
        input.resources.reduce((total, resource) => total + (resource.software?.length ?? 0), 0) <=
        MAX_PACKAGES_PER_CALL,
      { message: `at most ${MAX_PACKAGES_PER_CALL} packages in one call`, path: ['resources'] }
    ),
  output: z.object({
    cloud_account_id: z.guid(),
    resources_upserted: z.int().min(0),
    /** Of those, how many the collector or posture scan also lists, so some fields were not used. */
    collector_managed_resources: z.int().min(0),
    /** Of those, how many already had a newer report, so only package lists were looked at. */
    outdated_resources: z.int().min(0),
    resources_snapshot: snapshotResultSchema.nullable(),
    /** Distinct packages, not list entries. */
    software_catalog_upserted: z.int().min(0),
    /** Packages whose stored name, kind or license differs and is shared with another account. */
    catalog_conflicts: z.int().min(0),
    /** Distinct package and path pairs per resource, not list entries. */
    mappings_upserted: z.int().min(0),
    software_snapshots: z.array(snapshotResultSchema.extend({ resource_uid: untrustedTextSchema })),
    bindings_upserted: z.int().min(0),
    /** Hosts named by a binding that are not in this account. Those bindings have no host now. */
    unresolved_resources: z.int().min(0),
    unresolved_resource_uids: z.array(untrustedTextSchema).max(MAX_LISTED_UIDS),
    bindings_snapshot: snapshotResultSchema.nullable(),
    ingested_at: z.date(),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const { resources_snapshot: listing, bindings_snapshot: bindingList } = input;
    assertNotFromTheFuture(
      [listing, bindingList, ...input.resources.map((resource) => resource.software_snapshot)],
      now
    );
    const { id } = await writableAccount(ctx, input.provider, input.account_key);
    await lockAccount(db, id, listing !== undefined || bindingList !== undefined);
    // Read again: an administrator may have changed the account while this call waited.
    const account = await writableAccount(ctx, input.provider, input.account_key);
    const superseded =
      listing !== undefined &&
      account.resources_snapshot_id !== listing.id &&
      account.resources_snapshot_at !== null &&
      account.resources_snapshot_at > new Date(listing.taken_at);
    const resources = await saveResources(
      ctx,
      input.provider,
      input.account_key,
      account,
      superseded ? [] : input.resources,
      listing,
      now
    );
    const software = await saveSoftware(ctx, account, resources, now);
    const bindings = await saveBindings(ctx, account.id, input.bindings, bindingList, now);
    const listed = superseded
      ? ({ status: 'superseded', stored_count: 0 } as const)
      : listing === undefined
        ? null
        : await finishResources(ctx, account.id, listing, now);
    return {
      cloud_account_id: account.id,
      resources_upserted: resources.length,
      collector_managed_resources: resources.filter((row) => row.managedBy !== 'ingest').length,
      outdated_resources: resources.filter((row) => row.outdated).length,
      resources_snapshot: listed,
      software_catalog_upserted: software.catalog,
      catalog_conflicts: software.conflicts,
      mappings_upserted: software.mappings,
      software_snapshots: software.lists.map((list) => ({
        resource_uid: untrusted(list.uid),
        status: list.status,
        stored_count: list.stored,
      })),
      bindings_upserted: bindings.upserted,
      unresolved_resources: bindings.unresolved.length,
      unresolved_resource_uids: bindings.unresolved.slice(0, MAX_LISTED_UIDS).map(untrusted),
      bindings_snapshot: bindings.snapshot,
      ingested_at: now,
    };
  },
});

async function lockAccount(db: HandlerCtx['db'], accountId: string, partOfList: boolean) {
  await db`select pg_advisory_xact_lock_shared(hashtextextended(${cloudAccountLock(accountId)}, 0))`;
  if (partOfList) {
    await db`select pg_advisory_xact_lock(
      hashtextextended(${`panoptes:ingest_lists:${accountId}`}, 0))`;
  }
}
