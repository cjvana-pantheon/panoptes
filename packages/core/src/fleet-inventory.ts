// Persistent cloud compute patch inventory, normalized software catalog, resource-to-software
// mappings, customer/workload binding patch status, classification rules, rollout profiles for
// maintenance-window modeling, and rescan request contracts.
import { z } from 'zod';
import { ACTOR_KINDS, SEVERITIES, type Severity } from './enums.js';
import { LICENSE_TIERS, matchLicenseGlob } from './licenses.js';
import {
  CLOUD_ENVIRONMENTS,
  type CloudEnvironment,
  type CloudExposure,
  type CloudResourceKind,
} from './parity-v2.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const TRUST_LEVELS = ['tl1', 'tl2', 'tl3', 'tl4', 'tl5'] as const;
export type TrustLevel = (typeof TRUST_LEVELS)[number];

export const TRUST_LEVEL_FLOORS: Readonly<Record<TrustLevel, number>> = Object.freeze({
  tl1: 2.75,
  tl2: 2.5,
  tl3: 2.0,
  tl4: 1.25,
  tl5: 1.0,
});

export const SOFTWARE_SOURCE_KINDS = [
  'os_package',
  'library',
  'kernel',
  'container_image',
  'runtime_unpacked',
  'managed_service',
] as const;
export type SoftwareSourceKind = (typeof SOFTWARE_SOURCE_KINDS)[number];

export const RESOURCE_SOFTWARE_LAYERS = [
  'os_package',
  'image_layer',
  'runtime_unpacked',
  'library',
  'kernel',
  'userdata',
] as const;
export type ResourceSoftwareLayer = (typeof RESOURCE_SOFTWARE_LAYERS)[number];

/** The layers an OS build replaces. It says nothing about a copy in an image or a library. */
export const OS_BUILD_LAYERS: readonly ResourceSoftwareLayer[] = ['os_package', 'kernel'];

export const FLEET_PATCH_STATUSES = [
  'current',
  'pending_patch',
  'outdated',
  'end_of_life',
  'unknown',
] as const;
export type FleetPatchStatus = (typeof FLEET_PATCH_STATUSES)[number];

export const BINDING_PATCH_STATUSES = [
  'current',
  'pending_converge',
  'converge_failed',
  'outdated',
  'unknown',
] as const;
export type BindingPatchStatus = (typeof BINDING_PATCH_STATUSES)[number];

export const ROLLOUT_UPDATE_MECHANISMS = [
  'gke_auto_upgrade',
  'gke_manual_pool',
  'cos_inplace_reboot',
  'runtime_converge',
  'k8s_rolling_deploy',
  'cloud_run_revision',
  'managed_db_maintenance',
  'vm_replace',
] as const;
export type RolloutUpdateMechanism = (typeof ROLLOUT_UPDATE_MECHANISMS)[number];

export const ROLLOUT_IMPACT_SCOPES = [
  'none',
  'non_site_serving',
  'site_serving_degraded',
  'site_serving_downtime',
] as const;
export type RolloutImpactScope = (typeof ROLLOUT_IMPACT_SCOPES)[number];

export const RESCAN_TRIGGER_SOURCES = [
  'github_deployment',
  'gcp_api_event',
  'registry_push',
  'cve_drop',
  'manual',
] as const;
export type RescanTriggerSource = (typeof RESCAN_TRIGGER_SOURCES)[number];

export const RESCAN_REQUEST_STATUSES = ['queued', 'running', 'completed', 'failed'] as const;
export type RescanRequestStatus = (typeof RESCAN_REQUEST_STATUSES)[number];

/** Where a resource's trust level came from. `default` means nobody classified it. */
export const TRUST_LEVEL_SOURCES = ['label', 'rule', 'ingest', 'default'] as const;
export type TrustLevelSource = (typeof TRUST_LEVEL_SOURCES)[number];

/**
 * Who owns a resource's row. A collector and the posture scan list resources themselves, so their
 * word on identity, exposure, environment and ownership wins over what an ingest token sends. Only
 * a `collector` row is retired when a complete listing no longer returns it.
 */
export const RESOURCE_MANAGERS = ['collector', 'scanner', 'ingest'] as const;
export type ResourceManager = (typeof RESOURCE_MANAGERS)[number];

/**
 * The environments a label or an ingest token may give. `sandbox` is missing because sandbox
 * resources are left out of lookups by default, so only an administrator can set it.
 */
export const LABEL_ENVIRONMENTS = ['production', 'staging', 'development', 'shared'] as const;
export type LabelEnvironment = (typeof LABEL_ENVIRONMENTS)[number];

/** Who reported an OS build: the running host, the image it was created from, or a label. */
export const OS_BUILD_SOURCES = ['agent', 'image', 'label'] as const;
export type OsBuildSource = (typeof OS_BUILD_SOURCES)[number];

/**
 * The one spelling stored for each vulnerability: an uppercase CVE id, or a GHSA id as GitHub and
 * OSV publish it, with a lowercase body. Keep it equal to the checks in migrations 0084 and 0085.
 */
export const VULN_ID_PATTERN =
  /^(?:CVE-[0-9]{4}-[0-9]{4,19}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$/;

export interface OsBuild {
  readonly family: string;
  readonly milestone: number;
  /** The numbers after the milestone, most significant first. */
  readonly tuple: readonly number[];
}

const COS_NAME = /container-optimized os|(?:^|[^a-z0-9])cos(?:$|[^a-z0-9])/i;
const COS_NAMED_BUILD =
  /^cos(?:-(?:arm64|amd64))?(?:-(?:stable|beta|dev|lts))?-(\d{2,3})[.-](\d{5,6})[.-](\d{1,5})[.-](\d{1,5})$/i;
const COS_FULL_BUILD = /^(\d{2,3})[.-](\d{5,6})[.-](\d{1,5})[.-](\d{1,5})$/;
const COS_BUILD_ID = /^(\d{5,6})[.-](\d{1,5})[.-](\d{1,5})$/;

function cosMilestoneFromName(osName: string): number | null {
  const found = [...osName.matchAll(/(?<![a-z0-9.])\d{2,3}(?![a-z0-9.])/gi)];
  return found.length === 1 ? Number(found[0]![0]) : null;
}

/**
 * Reads a Container-Optimized OS build: `cos-125-19216-104-126`, `125.19216.104.126`, or the bare
 * `BUILD_ID` `19216.104.126` when `osName` names the milestone. Anything else is null, including a
 * name and a build that disagree. Ubuntu, Debian and other distributions patched one package at a
 * time are null on purpose: their release number says nothing about whether a package is fixed.
 */
export function parseOsBuild(raw: string, osName?: string | null): OsBuild | null {
  const name = osName?.trim() ?? '';
  if (name !== '' && !COS_NAME.test(name)) return null;
  const named = name === '' ? null : cosMilestoneFromName(name);
  const text = raw.trim();
  const full = COS_NAMED_BUILD.exec(text) ?? COS_FULL_BUILD.exec(text);
  if (full !== null) {
    const [milestone, ...tuple] = full.slice(1).map(Number);
    if (milestone === undefined || (named !== null && named !== milestone)) return null;
    return { family: 'cos', milestone, tuple };
  }
  const bare = COS_BUILD_ID.exec(text);
  if (bare === null || named === null) return null;
  return { family: 'cos', milestone: named, tuple: bare.slice(1).map(Number) };
}

function compareTuples(a: readonly number[], b: readonly number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    const difference = (a[i] ?? 0) - (b[i] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}

/** The one spelling stored for a build `parseOsBuild` can read, for example `125.19216.104.126`. */
export const formatOsBuild = (build: OsBuild): string =>
  [build.milestone, ...build.tuple].join('.');

export interface InventorySettings {
  /** How an unclassified resource is scored. It is never stored on the resource. */
  readonly default_trust_level: TrustLevel;
  /** Label and tag keys to read, first match first. */
  readonly trust_level_keys: readonly string[];
  readonly owner_keys: readonly string[];
  readonly environment_keys: readonly string[];
  readonly resource_group_keys: readonly string[];
  /** What each lowercase label value means. A value that isn't here counts as no label. */
  readonly environment_values: Readonly<Record<string, LabelEnvironment>>;
  /** Whether the worker reviews a vulnerability by itself once something it read has changed. */
  readonly cve_reviews_enabled: boolean;
  /** Whether the worker answers rescan requests. */
  readonly rescans_enabled: boolean;
  /** Whether the worker automatically queues rescans from matching deployment/cloud/CVE events. */
  readonly auto_rescan_on_events: boolean;
}

export const DEFAULT_INVENTORY_SETTINGS: InventorySettings = Object.freeze({
  default_trust_level: 'tl1',
  trust_level_keys: ['trust-level', 'trust_level'],
  owner_keys: ['owner-team', 'owner_team', 'owner', 'team'],
  environment_keys: ['environment', 'env'],
  resource_group_keys: ['resource-group', 'resource_group', 'goog-k8s-cluster-name'],
  environment_values: Object.freeze({
    production: 'production',
    prod: 'production',
    staging: 'staging',
    stage: 'staging',
    development: 'development',
    dev: 'development',
    test: 'development',
    qa: 'development',
    'non-production': 'development',
    nonproduction: 'development',
    'non-prod': 'development',
    nonprod: 'development',
    shared: 'shared',
  }),
  cve_reviews_enabled: true,
  rescans_enabled: true,
  auto_rescan_on_events: false,
});

export interface ClassificationRule {
  readonly name: string;
  readonly priority: number;
  readonly enabled: boolean;
  /** Globs with `*` and `?`, matched without case. Every one that is set has to match. */
  readonly match_project: string | null;
  readonly match_name: string | null;
  readonly match_uid: string | null;
  readonly match_label_key: string | null;
  readonly match_label_value: string | null;
  readonly trust_level: TrustLevel | null;
  readonly owner_team: string | null;
  readonly environment: CloudEnvironment | null;
  readonly resource_group: string | null;
  readonly excluded: boolean;
}

export interface ResourceFacts {
  readonly project: string;
  readonly name: string;
  readonly uid: string;
  readonly labels: Readonly<Record<string, string>>;
  /** Labels and tags on the project, used where the resource has none. */
  readonly projectLabels?: Readonly<Record<string, string>>;
}

export interface ResourceClassification {
  readonly trust_level: TrustLevel | null;
  readonly trust_level_source: 'rule' | 'label' | 'default';
  readonly owner_team: string | null;
  /** Null when nothing says, so the caller falls back to the account's environment. */
  readonly environment: CloudEnvironment | null;
  readonly resource_group: string | null;
  readonly excluded: boolean;
}

function labelValue(
  labels: Readonly<Record<string, string>>,
  keys: readonly string[],
  accept: (value: string) => boolean = () => true
): string | null {
  for (const key of keys) {
    const value = Object.hasOwn(labels, key) ? labels[key]!.trim() : '';
    if (value !== '' && accept(value)) return value;
  }
  return null;
}

const isTrustLevel = (value: string): value is TrustLevel =>
  (TRUST_LEVELS as readonly string[]).includes(value);

/** What a rule looks at, without what it sets. */
export type ClassificationPatterns = Pick<
  ClassificationRule,
  'match_project' | 'match_name' | 'match_uid' | 'match_label_key' | 'match_label_value'
>;

export function classificationRuleMatches(
  rule: ClassificationPatterns,
  facts: ResourceFacts
): boolean {
  const patterns: (readonly [string | null, string])[] = [
    [rule.match_project, facts.project],
    [rule.match_name, facts.name],
    [rule.match_uid, facts.uid],
  ];
  if (rule.match_label_key !== null && rule.match_label_value !== null) {
    const key = rule.match_label_key;
    const value = [facts.labels, facts.projectLabels ?? {}].find((labels) =>
      Object.hasOwn(labels, key)
    )?.[key];
    if (value === undefined) return false;
    patterns.push([rule.match_label_value, value]);
  }
  const used = patterns.filter((entry): entry is readonly [string, string] => entry[0] !== null);
  return used.length > 0 && used.every(([pattern, value]) => matchLicenseGlob(pattern, value));
}

/**
 * Decides a resource's trust level, owner, environment and group. The first enabled rule by
 * priority wins, then the resource's own labels, then its project's. Labels fill in whatever the
 * rule leaves unset, but no label can make a resource excluded or sandbox.
 */
export function classifyResource(
  facts: ResourceFacts,
  rules: readonly ClassificationRule[],
  settings: InventorySettings = DEFAULT_INVENTORY_SETTINGS
): ResourceClassification {
  const rule = rules
    .filter((candidate) => candidate.enabled)
    .sort((a, b) => a.priority - b.priority || (a.name < b.name ? -1 : 1))
    .find((candidate) => classificationRuleMatches(candidate, facts));
  const read = (keys: readonly string[], accept?: (value: string) => boolean) =>
    labelValue(facts.labels, keys, accept) ?? labelValue(facts.projectLabels ?? {}, keys, accept);
  const environmentOf = (value: string): LabelEnvironment | null => {
    const key = value.toLowerCase();
    return Object.hasOwn(settings.environment_values, key)
      ? settings.environment_values[key]!
      : null;
  };
  const labelTrust =
    read(settings.trust_level_keys, (value) => isTrustLevel(value.toLowerCase()))?.toLowerCase() ??
    null;
  const labelEnvironment = read(
    settings.environment_keys,
    (value) => environmentOf(value) !== null
  );
  const trustLevel =
    rule?.trust_level ?? (labelTrust !== null && isTrustLevel(labelTrust) ? labelTrust : null);
  return {
    trust_level: trustLevel,
    trust_level_source: rule?.trust_level ? 'rule' : trustLevel === null ? 'default' : 'label',
    owner_team: rule?.owner_team ?? read(settings.owner_keys)?.slice(0, 120).trim() ?? null,
    environment:
      rule?.environment ?? (labelEnvironment === null ? null : environmentOf(labelEnvironment)),
    resource_group:
      rule?.resource_group ?? read(settings.resource_group_keys)?.slice(0, 200).trim() ?? null,
    excluded: rule?.excluded ?? false,
  };
}

export type FixedBuildVerdict = 'fixed' | 'vulnerable' | 'unknown';

/**
 * Compares a host's OS build with the builds that carry a fix, one per milestone. Only the host's
 * own family and milestone count, because a fix ships separately in each. `fixed` is proof that
 * may lower a severity, so it needs a build the running host reported, at or above every fix named
 * for its milestone, and a list with no entry that could not be read.
 */
export function compareToFixedBuilds(
  host: {
    readonly build: string | null;
    readonly osName: string | null;
    readonly source: OsBuildSource | null;
  },
  fixed: readonly string[]
): FixedBuildVerdict {
  const running = host.build === null ? null : parseOsBuild(host.build, host.osName);
  if (running === null) return 'unknown';
  const fixes = fixed.map((entry) => parseOsBuild(entry));
  const comparable = fixes.filter(
    (fix): fix is OsBuild =>
      fix !== null && fix.family === running.family && fix.milestone === running.milestone
  );
  if (comparable.length === 0) return 'unknown';
  if (comparable.some((fix) => compareTuples(running.tuple, fix.tuple) < 0)) return 'vulnerable';
  return host.source === 'agent' && !fixes.includes(null) ? 'fixed' : 'unknown';
}

/**
 * How much of the fleet the stored inventory can answer for. An empty result means no stored host
 * was affected at its last check, and only when `status` is `complete`. Retired resources are left out of every count. Excluded and
 * sandbox resources stay in the totals, and the counts overlap.
 */
export const inventoryCoverageSchema = z.object({
  /**
   * `no_data`: no resource has a complete package list. `partial`: some lack one, have an old one
   * or have packages nobody checked for vulnerabilities, or an enabled account was not listed in
   * full, so there may be resources nobody knows about.
   */
  status: z.enum(['complete', 'partial', 'no_data']),
  /** Live resources of a kind that runs software. */
  resources_total: z.int().min(0),
  /** Of those, how many have had a complete package list recorded, even an empty one. */
  resources_with_software: z.int().min(0),
  /** Hosts with no OS build, or one `parseOsBuild` can't read. */
  unknown_build_resources: z.int().min(0),
  /** Resources whose last complete package list is too old to rely on. */
  stale_resources: z.int().min(0),
  /** Resources with a package list that nobody checked in full for vulnerabilities lately. */
  unchecked_resources: z.int().min(0),
  /** Enabled accounts with no recent evidence that all their resources were listed. */
  unlisted_accounts: z.int().min(0),
  /** Resources left out by a rule, or with a package hidden by an excluded path. */
  excluded_resources: z.int().min(0),
  sandbox_resources: z.int().min(0),
  /** Resources with no trust level. */
  unclassified_resources: z.int().min(0),
});
export type InventoryCoverage = Readonly<z.output<typeof inventoryCoverageSchema>>;

/**
 * One vulnerable package at one path on one live resource. The text came from cloud APIs, agents
 * and vulnerability feeds, so frame it with `untrusted` before it leaves the server.
 */
export interface AffectedResource {
  readonly cloud_resource_id: string;
  readonly cloud_account_id: string;
  readonly resource_kind: CloudResourceKind;
  readonly resource_uid: string;
  readonly resource_name: string;
  readonly resource_group: string | null;
  readonly cloud_project: string;
  readonly owner_team: string | null;
  readonly environment: CloudEnvironment;
  readonly trust_level: TrustLevel | null;
  readonly exposure: CloudExposure;
  /** Left out by an administrator's rule. Returned so callers can count it, not hide it. */
  readonly excluded: boolean;
  readonly os_name: string | null;
  readonly os_build_id: string | null;
  readonly os_build_source: OsBuildSource | null;
  readonly os_build_observed_at: Date | null;
  readonly software_id: string;
  readonly package_name: string;
  readonly package_version: string;
  readonly source_layer: ResourceSoftwareLayer;
  /** Empty when the source gave no path. */
  readonly location_path: string;
  readonly excluded_by_path: boolean;
  /** The highest severity any live claim gives, or null when none gives one. */
  readonly severity: Severity | null;
  readonly fixed_versions: readonly string[];
  readonly fixed_os_builds: readonly string[];
  /** The later of when the package was first seen here and when the CVE was first claimed. */
  readonly first_detected_at: Date;
}

export interface RolloutProfileSimInput {
  readonly group_key: string;
  readonly trust_level: TrustLevel;
  readonly requires_maintenance_window: boolean;
  readonly unit_count: number;
  readonly parallelism_limit: number;
  readonly unit_duration_minutes: number;
  readonly prep_overhead_minutes: number;
  readonly open_patchable_cves: number;
}

export interface MaintenanceWindowSimulationPoint {
  readonly window_minutes: number;
  readonly services_fit: number;
  readonly total_services: number;
  /** Null when there is nothing to measure. */
  readonly service_coverage_pct: number | null;
  readonly critical_tier_fit: number;
  readonly total_critical_tier: number;
  readonly critical_tier_coverage_pct: number | null;
  readonly patchable_cves_cleared: number;
  readonly total_patchable_cves: number;
  readonly cve_coverage_pct: number | null;
  readonly unpatched_groups: readonly string[];
}

export function rolloutWallClockMinutes(profile: RolloutProfileSimInput): number {
  if (!profile.requires_maintenance_window) return 0;
  const parallel = Math.max(1, profile.parallelism_limit);
  const units = Math.max(1, profile.unit_count);
  const batches = Math.ceil(units / parallel);
  return (
    batches * Math.max(1, profile.unit_duration_minutes) +
    Math.max(0, profile.prep_overhead_minutes)
  );
}

/**
 * Simulates how many services, TL1/TL2 critical services, and open patchable CVEs can be patched
 * within each candidate maintenance window duration (in minutes). A group counts only if all of it
 * fits. A group that needs no window always fits, however long it takes, and upstream dependencies
 * are not modeled.
 */
export function simulateMaintenanceWindows(
  profiles: readonly RolloutProfileSimInput[],
  windowMinutesList: readonly number[],
  heldGroupKeys: ReadonlySet<string> = new Set()
): MaintenanceWindowSimulationPoint[] {
  const totalServices = profiles.length;
  const criticalProfiles = profiles.filter(
    (p) => p.trust_level === 'tl1' || p.trust_level === 'tl2'
  );
  const totalCritical = criticalProfiles.length;
  const totalCves = profiles.reduce((acc, p) => acc + Math.max(0, p.open_patchable_cves), 0);

  return windowMinutesList.map((windowMinutes) => {
    let servicesFit = 0;
    let criticalFit = 0;
    let cvesCleared = 0;
    const unpatchedGroups: string[] = [];

    for (const profile of profiles) {
      const needed = rolloutWallClockMinutes(profile);
      if (!heldGroupKeys.has(profile.group_key) && needed <= windowMinutes) {
        servicesFit += 1;
        if (profile.trust_level === 'tl1' || profile.trust_level === 'tl2') criticalFit += 1;
        cvesCleared += Math.max(0, profile.open_patchable_cves);
      } else {
        unpatchedGroups.push(profile.group_key);
      }
    }

    const pct = (part: number, whole: number) =>
      whole === 0 ? null : Math.round((part / whole) * 1000) / 10;

    return {
      window_minutes: windowMinutes,
      services_fit: servicesFit,
      total_services: totalServices,
      service_coverage_pct: pct(servicesFit, totalServices),
      critical_tier_fit: criticalFit,
      total_critical_tier: totalCritical,
      critical_tier_coverage_pct: pct(criticalFit, totalCritical),
      patchable_cves_cleared: cvesCleared,
      total_patchable_cves: totalCves,
      cve_coverage_pct: pct(cvesCleared, totalCves),
      unpatched_groups: unpatchedGroups,
    };
  });
}

const uuid = z.guid();
const time = z.date();
const text = z.string();
const flag = z.boolean();
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

const softwareCatalogRow = z.object({
  id: uuid,
  purl: text,
  ecosystem: text,
  package_name: text,
  version: text,
  license_expression: text.nullable(),
  license_tier: z.enum(LICENSE_TIERS),
  source_kind: z.enum(SOFTWARE_SOURCE_KINDS),
  latest_fixed_version: text.nullable(),
  aliases: z.array(text),
  first_seen_at: time,
  last_seen_at: time,
});
export const softwareCatalogSchema = softwareCatalogRow.extend({
  purl: outside,
  package_name: outside,
  version: outside,
  license_expression: optionalOutside,
  aliases: z.array(outside),
});
export type SoftwareCatalogRecord = z.output<typeof softwareCatalogSchema>;
export function softwareCatalogFromRow(input: unknown): SoftwareCatalogRecord {
  const row = softwareCatalogRow.parse(input);
  return softwareCatalogSchema.parse({
    ...row,
    purl: untrusted(row.purl),
    package_name: untrusted(row.package_name),
    version: untrusted(row.version),
    license_expression: row.license_expression !== null ? untrusted(row.license_expression) : null,
    aliases: row.aliases.map((name) => untrusted(name)),
  });
}

const cloudResourceMetadataRow = z.object({
  cloud_resource_id: uuid,
  managed_by: z.enum(RESOURCE_MANAGERS),
  cloud_project: text,
  trust_level: z.enum(TRUST_LEVELS).nullable(),
  trust_level_source: z.enum(TRUST_LEVEL_SOURCES),
  owner_team: text.nullable(),
  resource_group: text.nullable(),
  environment: z.enum(CLOUD_ENVIRONMENTS),
  excluded: flag,
  declared_trust_level: z.enum(TRUST_LEVELS).nullable(),
  declared_owner_team: text.nullable(),
  declared_resource_group: text.nullable(),
  declared_environment: z.enum(LABEL_ENVIRONMENTS).nullable(),
  os_name: text.nullable(),
  os_build_id: text.nullable(),
  os_build_source: z.enum(OS_BUILD_SOURCES).nullable(),
  os_build_observed_at: time.nullable(),
  kernel_version: text.nullable(),
  patch_status: z.enum(FLEET_PATCH_STATUSES),
  patch_status_at: time.nullable(),
  has_runtime_userdata: flag,
  active_image_refs: z.array(text),
  reported_at: time.nullable(),
  listed_snapshot_id: uuid.nullable(),
  software_snapshot_id: uuid.nullable(),
  software_snapshot_at: time.nullable(),
  claims_at: time.nullable(),
  last_scanned_at: time,
  updated_at: time,
});
export const cloudResourceMetadataSchema = cloudResourceMetadataRow.extend({
  cloud_project: outside,
  owner_team: optionalOutside,
  resource_group: optionalOutside,
  declared_owner_team: optionalOutside,
  declared_resource_group: optionalOutside,
  os_name: optionalOutside,
  os_build_id: optionalOutside,
  kernel_version: optionalOutside,
  active_image_refs: z.array(outside),
});
export type CloudResourceMetadataRecord = z.output<typeof cloudResourceMetadataSchema>;
export function cloudResourceMetadataFromRow(input: unknown): CloudResourceMetadataRecord {
  const row = cloudResourceMetadataRow.parse(input);
  return cloudResourceMetadataSchema.parse({
    ...row,
    cloud_project: untrusted(row.cloud_project),
    owner_team: row.owner_team !== null ? untrusted(row.owner_team) : null,
    resource_group: row.resource_group !== null ? untrusted(row.resource_group) : null,
    declared_owner_team:
      row.declared_owner_team !== null ? untrusted(row.declared_owner_team) : null,
    declared_resource_group:
      row.declared_resource_group !== null ? untrusted(row.declared_resource_group) : null,
    os_name: row.os_name !== null ? untrusted(row.os_name) : null,
    os_build_id: row.os_build_id !== null ? untrusted(row.os_build_id) : null,
    kernel_version: row.kernel_version !== null ? untrusted(row.kernel_version) : null,
    active_image_refs: row.active_image_refs.map((image) => untrusted(image)),
  });
}

/**
 * One vulnerability a host's report gave for a package. A field is missing when no report ever gave
 * it, and null when one said there is none.
 */
export const softwareClaimSchema = z.object({
  id: z.string().regex(VULN_ID_PATTERN),
  severity: z.enum(SEVERITIES).nullable().optional(),
  fixed_version: z.string().nullable().optional(),
  fixed_os_builds: z.array(z.string()).optional(),
});
export type SoftwareClaim = z.output<typeof softwareClaimSchema>;

const cloudResourceSoftwareRow = z.object({
  id: uuid,
  cloud_resource_id: uuid,
  software_id: uuid,
  source_layer: z.enum(RESOURCE_SOFTWARE_LAYERS),
  location_path: text,
  image_digest: text.nullable(),
  excluded_by_path: flag,
  last_snapshot_id: uuid.nullable(),
  claims: z.array(softwareClaimSchema).nullable(),
  claims_at: time.nullable(),
  first_seen_at: time,
  last_seen_at: time,
  removed_at: time.nullable(),
});
export const cloudResourceSoftwareSchema = cloudResourceSoftwareRow.extend({
  location_path: outside,
  claims: optionalOutside,
});
export type CloudResourceSoftwareRecord = z.output<typeof cloudResourceSoftwareSchema>;
export function cloudResourceSoftwareFromRow(input: unknown): CloudResourceSoftwareRecord {
  const row = cloudResourceSoftwareRow.parse(input);
  return cloudResourceSoftwareSchema.parse({
    ...row,
    location_path: untrusted(row.location_path),
    claims: row.claims !== null ? untrustedJson(row.claims) : null,
  });
}

const softwareCveRow = z.object({
  software_id: uuid,
  cloud_account_id: uuid,
  vuln_id: text,
  severity: z.enum(SEVERITIES).nullable(),
  fixed_version: text.nullable(),
  fixed_os_builds: z.array(text),
  first_seen_at: time,
  last_seen_at: time,
  withdrawn_at: time.nullable(),
});
export const softwareCveSchema = softwareCveRow.extend({
  fixed_version: optionalOutside,
  fixed_os_builds: z.array(outside),
});
export type SoftwareCveRecord = z.output<typeof softwareCveSchema>;
export function softwareCveFromRow(input: unknown): SoftwareCveRecord {
  const row = softwareCveRow.parse(input);
  return softwareCveSchema.parse({
    ...row,
    fixed_version: row.fixed_version !== null ? untrusted(row.fixed_version) : null,
    fixed_os_builds: row.fixed_os_builds.map((build) => untrusted(build)),
  });
}

const workloadBindingRow = z.object({
  id: uuid,
  cloud_account_id: uuid,
  binding_key: text,
  tenant_id: text,
  environment_name: text,
  plan_tier: text.nullable(),
  cloud_resource_id: uuid.nullable(),
  runtime_name: text,
  runtime_version: text,
  image_digest: text.nullable(),
  patch_status: z.enum(BINDING_PATCH_STATUSES),
  last_converged_at: time.nullable(),
  last_snapshot_id: uuid.nullable(),
  last_seen_at: time,
  removed_at: time.nullable(),
  updated_at: time,
});
export const workloadBindingSchema = workloadBindingRow.extend({
  binding_key: outside,
  tenant_id: outside,
  environment_name: outside,
  plan_tier: optionalOutside,
  runtime_name: outside,
  runtime_version: outside,
  image_digest: optionalOutside,
});
export type WorkloadBindingRecord = z.output<typeof workloadBindingSchema>;
export function workloadBindingFromRow(input: unknown): WorkloadBindingRecord {
  const row = workloadBindingRow.parse(input);
  return workloadBindingSchema.parse({
    ...row,
    binding_key: untrusted(row.binding_key),
    tenant_id: untrusted(row.tenant_id),
    environment_name: untrusted(row.environment_name),
    plan_tier: row.plan_tier !== null ? untrusted(row.plan_tier) : null,
    runtime_name: untrusted(row.runtime_name),
    runtime_version: untrusted(row.runtime_version),
    image_digest: row.image_digest !== null ? untrusted(row.image_digest) : null,
  });
}

const inventorySettingsRow = z.object({
  singleton: z.literal(true),
  default_trust_level: z.enum(TRUST_LEVELS),
  trust_level_keys: z.array(text),
  owner_keys: z.array(text),
  environment_keys: z.array(text),
  resource_group_keys: z.array(text),
  environment_values: z.record(text, z.enum(LABEL_ENVIRONMENTS)),
  cve_reviews_enabled: flag,
  rescans_enabled: flag,
  auto_rescan_on_events: flag,
  updated_by: uuid.nullable(),
  updated_at: time,
});
export const inventorySettingsSchema = inventorySettingsRow;
export type InventorySettingsRecord = z.output<typeof inventorySettingsSchema>;
export const inventorySettingsFromRow = (input: unknown): InventorySettingsRecord =>
  inventorySettingsRow.parse(input);

const classificationRuleRow = z.object({
  id: uuid,
  name: text,
  priority: z.int().min(1).max(10_000),
  enabled: flag,
  match_project: text.nullable(),
  match_name: text.nullable(),
  match_uid: text.nullable(),
  match_label_key: text.nullable(),
  match_label_value: text.nullable(),
  trust_level: z.enum(TRUST_LEVELS).nullable(),
  owner_team: text.nullable(),
  environment: z.enum(CLOUD_ENVIRONMENTS).nullable(),
  resource_group: text.nullable(),
  excluded: flag,
  note: text.nullable(),
  updated_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});
export const classificationRuleSchema = classificationRuleRow.extend({ note: optionalOutside });
export type ClassificationRuleRecord = z.output<typeof classificationRuleSchema>;
export function classificationRuleFromRow(input: unknown): ClassificationRuleRecord {
  const row = classificationRuleRow.parse(input);
  return { ...row, note: row.note !== null ? untrusted(row.note) : null };
}

const rolloutProfileRow = z.object({
  id: uuid,
  group_key: text,
  owner_team: text.nullable(),
  trust_level: z.enum(TRUST_LEVELS),
  update_mechanism: z.enum(ROLLOUT_UPDATE_MECHANISMS),
  requires_maintenance_window: flag,
  impact_scope: z.enum(ROLLOUT_IMPACT_SCOPES),
  unit_count: z.int().min(1),
  parallelism_limit: z.int().min(1),
  unit_duration_minutes: z.int().min(1),
  prep_overhead_minutes: z.int().min(0),
  customer_notice_lead_days: z.int().min(0),
  upstream_dependencies: z.array(text),
  open_patchable_cves: z.int().min(0),
  active: flag,
  updated_at: time,
});
export const rolloutProfileSchema = rolloutProfileRow;
export type RolloutProfileRecord = z.output<typeof rolloutProfileSchema>;
export const rolloutProfileFromRow = (input: unknown): RolloutProfileRecord =>
  rolloutProfileRow.parse(input);

const rescanRequestRow = z.object({
  id: uuid,
  trigger_source: z.enum(RESCAN_TRIGGER_SOURCES),
  resource_group: text,
  cloud_project: text.nullable(),
  target_resource_uids: z.array(text),
  event_ref: text.nullable(),
  status: z.enum(RESCAN_REQUEST_STATUSES),
  requested_by_kind: z.enum(ACTOR_KINDS),
  requested_by_id: uuid.nullable(),
  requested_at: time,
  sources: z.array(text),
  started_at: time.nullable(),
  completed_at: time.nullable(),
  reason: text.nullable(),
});
export const rescanRequestSchema = rescanRequestRow.extend({
  resource_group: outside,
  cloud_project: optionalOutside,
  target_resource_uids: z.array(outside),
  event_ref: optionalOutside,
  /** Why it failed, or what a completed one could not read. */
  reason: optionalOutside,
});
export type RescanRequestRecord = z.output<typeof rescanRequestSchema>;
export function rescanRequestFromRow(input: unknown): RescanRequestRecord {
  const row = rescanRequestRow.parse(input);
  return rescanRequestSchema.parse({
    ...row,
    resource_group: untrusted(row.resource_group),
    cloud_project: row.cloud_project !== null ? untrusted(row.cloud_project) : null,
    target_resource_uids: row.target_resource_uids.map((uid) => untrusted(uid)),
    event_ref: row.event_ref !== null ? untrusted(row.event_ref) : null,
    reason: row.reason !== null ? untrusted(row.reason) : null,
  });
}

export const fleetInventoryRecords = {
  software_catalog: {
    row: softwareCatalogRow,
    schema: softwareCatalogSchema,
    fromRow: softwareCatalogFromRow,
    untrusted: ['purl', 'package_name', 'version', 'license_expression', 'aliases'] as const,
  },
  cloud_resource_metadata: {
    row: cloudResourceMetadataRow,
    schema: cloudResourceMetadataSchema,
    fromRow: cloudResourceMetadataFromRow,
    untrusted: [
      'cloud_project',
      'owner_team',
      'resource_group',
      'declared_owner_team',
      'declared_resource_group',
      'os_name',
      'os_build_id',
      'kernel_version',
      'active_image_refs',
    ] as const,
  },
  cloud_resource_software: {
    row: cloudResourceSoftwareRow,
    schema: cloudResourceSoftwareSchema,
    fromRow: cloudResourceSoftwareFromRow,
    untrusted: ['location_path', 'claims'] as const,
  },
  software_cves: {
    row: softwareCveRow,
    schema: softwareCveSchema,
    fromRow: softwareCveFromRow,
    untrusted: ['fixed_version', 'fixed_os_builds'] as const,
  },
  workload_bindings: {
    row: workloadBindingRow,
    schema: workloadBindingSchema,
    fromRow: workloadBindingFromRow,
    untrusted: [
      'binding_key',
      'tenant_id',
      'environment_name',
      'plan_tier',
      'runtime_name',
      'runtime_version',
      'image_digest',
    ] as const,
  },
  inventory_settings: {
    row: inventorySettingsRow,
    schema: inventorySettingsSchema,
    fromRow: inventorySettingsFromRow,
    untrusted: [] as const,
  },
  resource_classification_rules: {
    row: classificationRuleRow,
    schema: classificationRuleSchema,
    fromRow: classificationRuleFromRow,
    untrusted: ['note'] as const,
  },
  rollout_profiles: {
    row: rolloutProfileRow,
    schema: rolloutProfileSchema,
    fromRow: rolloutProfileFromRow,
    untrusted: [] as const,
  },
  rescan_requests: {
    row: rescanRequestRow,
    schema: rescanRequestSchema,
    fromRow: rescanRequestFromRow,
    untrusted: [
      'resource_group',
      'cloud_project',
      'target_resource_uids',
      'event_ref',
      'reason',
    ] as const,
  },
} as const;
