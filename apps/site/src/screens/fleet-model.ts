// What the fleet inventory screen reads, edits and checks before it sends anything.
import {
  BINDING_PATCH_STATUSES,
  CLOUD_ENVIRONMENTS,
  CLOUD_EXPOSURES,
  CLOUD_POSTURE_PROVIDERS,
  CLOUD_RESOURCE_KINDS,
  CLOUD_SCAN_STATUSES,
  type BindingPatchStatus,
  type CloudEnvironment,
  type CloudPostureProvider,
  type CloudResourceKind,
  type CloudScanStatus,
  FLEET_PATCH_STATUSES,
  type FleetPatchStatus,
  IDENTIFIER_PATTERN,
  type InventoryCoverage,
  LABEL_ENVIRONMENTS,
  type LabelEnvironment,
  RESOURCE_SOFTWARE_LAYERS,
  type ResourceSoftwareLayer,
  TRUST_LEVELS,
  type TrustLevel,
  VULN_ID_PATTERN,
  inventoryCoverageSchema,
  parseOsBuild,
} from '@panoptes/core';
import { z } from 'zod';
import { entriesOf } from './licenses-model.js';
import type { Tone } from './parity-ui.js';
import { outside } from './workflow-ui.js';

const count = z.int().min(0);

export const patchStatusSchema = z.object({
  as_of: z.string(),
  resources_by_status: z.partialRecord(z.enum(FLEET_PATCH_STATUSES), count),
  resources_by_kind: z.partialRecord(z.enum(CLOUD_RESOURCE_KINDS), count),
  bindings_by_status: z.partialRecord(z.enum(BINDING_PATCH_STATUSES), count),
  stale_status_resources: count,
  total_resources: count,
  total_bindings: count,
  unlinked_bindings: count,
  coverage: inventoryCoverageSchema,
});

export const radiusSchema = z.object({
  as_of: z.string(),
  total_affected_resources: count,
  hidden_resources: count,
  total_affected_bindings: count,
  by_trust_level: z.partialRecord(z.enum([...TRUST_LEVELS, 'unclassified']), count),
  by_owner_team: z.array(z.object({ owner_team: outside.nullable(), resources: count })),
  owner_teams_total: count,
  unknown_build_resources: count,
  coverage: inventoryCoverageSchema,
  items: z.array(
    z.object({
      cloud_resource_id: z.guid(),
      resource_kind: z.enum(CLOUD_RESOURCE_KINDS),
      resource_name: outside,
      cloud_project: outside,
      trust_level: z.enum(TRUST_LEVELS).nullable(),
      owner_team: outside.nullable(),
      environment: z.enum(CLOUD_ENVIRONMENTS),
      exposure: z.enum(CLOUD_EXPOSURES),
      os_build_id: outside.nullable(),
      package_name: outside.nullable(),
      package_version: outside.nullable(),
      source_layer: z.enum(RESOURCE_SOFTWARE_LAYERS).nullable(),
      location_path: outside.nullable(),
    })
  ),
  next_cursor: z.string().nullable(),
});
export type Radius = z.output<typeof radiusSchema>;

export const ruleSchema = z.object({
  id: z.guid(),
  name: z.string(),
  priority: z.int(),
  enabled: z.boolean(),
  match_project: z.string().nullable(),
  match_name: z.string().nullable(),
  match_uid: z.string().nullable(),
  match_label_key: z.string().nullable(),
  match_label_value: z.string().nullable(),
  trust_level: z.enum(TRUST_LEVELS).nullable(),
  owner_team: z.string().nullable(),
  environment: z.enum(CLOUD_ENVIRONMENTS).nullable(),
  resource_group: z.string().nullable(),
  excluded: z.boolean(),
  note: outside.nullable(),
  updated_at: z.string(),
});
export type Rule = z.output<typeof ruleSchema>;
export const rulesSchema = z.object({ items: z.array(ruleSchema) });

export const previewSchema = z.object({
  checked_resources: count,
  matched_resources: count,
  decided_resources: count,
  newly_excluded_resources: count,
  decided_by_earlier_rule: z.array(z.object({ name: z.string(), resources: count })),
  items: z.array(
    z.object({
      cloud_resource_id: z.guid(),
      resource_kind: z.enum(CLOUD_RESOURCE_KINDS),
      name: outside,
      cloud_project: outside,
    })
  ),
});
export type Preview = z.output<typeof previewSchema>;

export const accountSchema = z.object({
  id: z.guid(),
  provider: z.enum(CLOUD_POSTURE_PROVIDERS),
  account_key: z.string(),
  display_name: outside,
  environment: z.enum(CLOUD_ENVIRONMENTS),
  ingest_token_ids: z.array(z.guid()),
  exclude_path_globs: z.array(z.string()),
  resources_snapshot_at: z.string().nullable(),
  enabled: z.boolean(),
  last_scanned_at: z.string().nullable(),
  last_status: z.enum(CLOUD_SCAN_STATUSES),
});
export type Account = z.output<typeof accountSchema>;

export const settingsSchema = z.object({
  default_trust_level: z.enum(TRUST_LEVELS),
  trust_level_keys: z.array(z.string()),
  owner_keys: z.array(z.string()),
  environment_keys: z.array(z.string()),
  resource_group_keys: z.array(z.string()),
  environment_values: z.record(z.string(), z.enum(LABEL_ENVIRONMENTS)),
  cve_reviews_enabled: z.boolean(),
  rescans_enabled: z.boolean(),
});
export type Settings = z.output<typeof settingsSchema>;

export const tokenSchema = z.object({
  id: z.guid(),
  name: z.string(),
  owner_name: z.string(),
  scopes: z.array(z.string()),
  ci: z.unknown().nullable(),
  collector: z.unknown().nullable(),
  expires_at: z.string(),
  revoked_at: z.string().nullable(),
});
export type ApiToken = z.output<typeof tokenSchema>;
/** Whether listing the token would let it send an inventory. CI and telemetry tokens cannot. */
export const canIngest = (token: ApiToken, now: number): boolean =>
  token.revoked_at === null &&
  Date.parse(token.expires_at) > now &&
  token.ci === null &&
  token.collector === null &&
  (token.scopes.includes('run') || token.scopes.includes('admin'));

export const KIND_TEXT: Record<CloudResourceKind, string> = {
  vm_instance: 'VM',
  storage_bucket: 'Storage bucket',
  iam_role: 'IAM role',
  iam_user: 'IAM user',
  iam_policy: 'IAM policy',
  security_group: 'Security group',
  database_instance: 'Database',
  k8s_cluster: 'Kubernetes cluster',
  k8s_namespace: 'Kubernetes namespace',
  k8s_workload: 'Kubernetes workload',
  k8s_rbac: 'Kubernetes access rule',
  host_os: 'Host',
  docker_daemon: 'Docker host',
  gke_node_pool: 'GKE node pool',
  artifact_repository: 'Image repository',
  cloud_run_service: 'Cloud Run service',
};
export const PROVIDER_TEXT: Record<CloudPostureProvider, string> = {
  aws: 'AWS',
  gcp: 'Google Cloud',
  azure: 'Azure',
  kubernetes: 'Kubernetes',
  ssh_host: 'SSH host',
};
export const SCAN_TEXT: Record<CloudScanStatus, { title: string; tone: Tone }> = {
  ok: { title: 'Collected in full', tone: 'go' },
  partial: { title: 'Collected in part', tone: 'warn' },
  error: { title: 'Collection failed', tone: 'stop' },
  not_run: { title: 'Not collected', tone: 'neutral' },
};
export const WORKLOAD_TEXT: Record<BindingPatchStatus, { title: string; tone: Tone }> = {
  current: { title: 'Current', tone: 'go' },
  pending_converge: { title: 'Rollout waiting', tone: 'warn' },
  converge_failed: { title: 'Rollout failed', tone: 'stop' },
  outdated: { title: 'Outdated', tone: 'stop' },
  unknown: { title: 'Unknown', tone: 'neutral' },
};
export const TRUST_TEXT: Record<TrustLevel, string> = {
  tl1: 'TL1',
  tl2: 'TL2',
  tl3: 'TL3',
  tl4: 'TL4',
  tl5: 'TL5',
};
export const PATCH_TEXT: Record<FleetPatchStatus, { title: string; tone: Tone }> = {
  current: { title: 'Current', tone: 'go' },
  pending_patch: { title: 'Patch waiting', tone: 'warn' },
  outdated: { title: 'Outdated', tone: 'stop' },
  end_of_life: { title: 'End of life', tone: 'stop' },
  unknown: { title: 'Unknown', tone: 'neutral' },
};
export const LAYER_TEXT: Record<ResourceSoftwareLayer, string> = {
  os_package: 'OS package',
  image_layer: 'Container image',
  runtime_unpacked: 'Unpacked runtime',
  library: 'Library',
  kernel: 'Kernel',
  userdata: 'User data',
};

export interface Verdict {
  readonly tone: Tone;
  readonly title: string;
  readonly detail: string;
}
export function coverageVerdict(coverage: InventoryCoverage): Verdict {
  if (coverage.status === 'no_data')
    return {
      tone: 'stop',
      title: 'No package data',
      detail: 'No resource has sent a full package list, so a lookup can find nothing.',
    };
  if (coverage.status === 'partial')
    return {
      tone: 'warn',
      title: 'Partly covered',
      detail: 'A lookup that finds nothing does not mean that nothing is affected.',
    };
  return {
    tone: 'go',
    title: 'Fully covered',
    detail: 'Every resource sent a full package list that was checked in the last three days.',
  };
}

export interface Gap {
  readonly key: string;
  readonly resources: number;
  readonly title: string;
  readonly detail: string;
}
/** Only what is missing, in the order someone would fix it. The counts overlap. */
export function coverageGaps(coverage: InventoryCoverage): Gap[] {
  const gaps: Gap[] = [
    {
      key: 'accounts',
      resources: coverage.unlisted_accounts,
      title: 'Accounts not listed in full',
      detail: 'Some of their resources may be missing here.',
    },
    {
      key: 'software',
      resources: coverage.resources_total - coverage.resources_with_software,
      title: 'Resources with no package list',
      detail: 'No lookup can find a package on them.',
    },
    {
      key: 'stale',
      resources: coverage.stale_resources,
      title: 'Resources with a package list over three days old',
      detail: 'What they run now may differ.',
    },
    {
      key: 'unchecked',
      resources: coverage.unchecked_resources,
      title: 'Resources with packages not checked lately',
      detail: 'Nobody compared those packages with known vulnerabilities in the last three days.',
    },
    {
      key: 'builds',
      resources: coverage.unknown_build_resources,
      title: 'Hosts with an unknown OS build',
      detail: 'A build can neither list nor clear them.',
    },
    {
      key: 'unclassified',
      resources: coverage.unclassified_resources,
      title: 'Resources with no trust level',
      detail: 'Risk scores use the default trust level for them.',
    },
    {
      key: 'excluded',
      resources: coverage.excluded_resources,
      title: 'Resources left out in whole or in part',
      detail: 'A rule or an excluded path hides them from lookups.',
    },
    {
      key: 'sandbox',
      resources: coverage.sandbox_resources,
      title: 'Sandbox resources',
      detail: 'Lookups leave them out unless you ask for them.',
    },
  ];
  return gaps.filter((gap) => gap.resources > 0);
}

export interface Lookup {
  readonly vulnerability: string;
  readonly package_name: string;
  readonly builds: string;
  readonly include_sandbox: boolean;
  readonly include_excluded_paths: boolean;
}
export const EMPTY_LOOKUP: Lookup = {
  vulnerability: '',
  package_name: '',
  builds: '',
  include_sandbox: false,
  include_excluded_paths: false,
};
export type Problems<Field extends string> = Partial<Record<Field, string>>;
const found = <Field extends string>(
  problems: Record<Field, string | undefined>
): Problems<Field> =>
  Object.fromEntries(
    Object.entries(problems).filter(([, problem]) => problem !== undefined)
  ) as Problems<Field>;

/** CVE ids are stored in capitals and GHSA ids with a small body, so either case works here. */
export function vulnerabilityId(text: string): string | null {
  const upper = text.trim().toUpperCase();
  const id = upper.startsWith('GHSA-') ? `GHSA-${upper.slice(5).toLowerCase()}` : upper;
  return VULN_ID_PATTERN.test(id) ? id : null;
}

export type LookupField = 'vulnerability' | 'builds' | 'scope';
export function lookupProblems(lookup: Lookup): Problems<LookupField> {
  const builds = entriesOf(lookup.builds);
  const unread = builds.find((build) => build.length > 120 || parseOsBuild(build) === null);
  const empty =
    lookup.vulnerability.trim() === '' && lookup.package_name.trim() === '' && builds.length === 0;
  return found({
    vulnerability:
      lookup.vulnerability.trim() === '' || vulnerabilityId(lookup.vulnerability) !== null
        ? undefined
        : 'Use an ID such as CVE-2026-90001 or GHSA-23cf-45gh-67jm.',
    builds:
      builds.length > 32
        ? 'Use at most 32 builds.'
        : unread === undefined
          ? undefined
          : `"${unread.slice(0, 40)}": use a milestone and a build, such as 125.19216.104.126.`,
    scope: empty ? 'Enter a vulnerability, a package or a fixed build.' : undefined,
  });
}
export function lookupInput(lookup: Lookup) {
  const id = vulnerabilityId(lookup.vulnerability);
  const name = lookup.package_name.trim();
  const builds = entriesOf(lookup.builds);
  return {
    ...(id === null ? {} : { cve_id: id }),
    ...(name === '' ? {} : { package_name: name }),
    ...(builds.length === 0 ? {} : { fixed_os_builds: builds }),
    include_sandbox: lookup.include_sandbox,
    include_excluded_paths: lookup.include_excluded_paths,
  };
}
const things = (n: number, one: string) => `${String(n)} ${n === 1 ? one : `${one}s`}`;
/** Only full coverage with nothing hidden or unknown lets an empty result read as unaffected. */
export function radiusVerdict(result: Radius): Verdict {
  const total = result.total_affected_resources;
  const unsure = [
    result.hidden_resources > 0
      ? `${things(result.hidden_resources, 'affected resource')} left out: sandbox or excluded.`
      : '',
    result.unknown_build_resources > 0
      ? `${things(result.unknown_build_resources, 'resource')} could not be judged by OS build.`
      : '',
    result.coverage.status === 'complete' ? '' : coverageVerdict(result.coverage).detail,
  ].filter((text) => text !== '');
  if (total > 0)
    return {
      tone: 'stop',
      title: `${things(total, 'resource')} affected`,
      detail: unsure
        .filter((text) => text !== coverageVerdict(result.coverage).detail)
        .concat(
          result.coverage.status === 'complete'
            ? []
            : ['Coverage is partial, so there may be more.']
        )
        .join(' '),
    };
  if (unsure.length > 0)
    return { tone: 'warn', title: 'None found, not a clean result', detail: unsure.join(' ') };
  return {
    tone: 'go',
    title: 'None affected at the last check',
    detail: 'It says nothing about a vulnerability published since then.',
  };
}

export const RULE_TEXT_FIELDS = [
  'match_project',
  'match_name',
  'match_uid',
  'match_label_key',
  'match_label_value',
  'owner_team',
  'resource_group',
] as const;
export type RuleTextField = (typeof RULE_TEXT_FIELDS)[number];
export type RuleDraft = Record<RuleTextField | 'name' | 'priority' | 'note', string> & {
  readonly enabled: boolean;
  readonly excluded: boolean;
  readonly trust_level: TrustLevel | '';
  readonly environment: CloudEnvironment | '';
};
export const ruleDraft = (rule: Rule | null): RuleDraft => ({
  name: rule?.name ?? '',
  priority: String(rule?.priority ?? 100),
  enabled: rule?.enabled ?? true,
  match_project: rule?.match_project ?? '',
  match_name: rule?.match_name ?? '',
  match_uid: rule?.match_uid ?? '',
  match_label_key: rule?.match_label_key ?? '',
  match_label_value: rule?.match_label_value ?? '',
  trust_level: rule?.trust_level ?? '',
  owner_team: rule?.owner_team ?? '',
  environment: rule?.environment ?? '',
  resource_group: rule?.resource_group ?? '',
  excluded: rule?.excluded ?? false,
  note: rule?.note?.text ?? '',
});

const given = (text: string) => text.trim() || null;
const PATTERNS = ['match_project', 'match_name', 'match_uid', 'match_label_value'] as const;
export type RuleField = (typeof PATTERNS)[number] | 'name' | 'priority' | 'match' | 'sets';
/** IDENTIFIER_PATTERN for a `pattern` attribute, where browsers need `/` and `-` escaped. */
export const RULE_NAME_INPUT = '[A-Za-z0-9._:\\/@+#~=\\-]{1,120}';
export function ruleProblems(draft: RuleDraft, taken: readonly string[]): Problems<RuleField> {
  const name = draft.name.trim();
  const priority = Number(draft.priority);
  const pattern = (field: (typeof PATTERNS)[number]) =>
    given(draft[field]) !== null && !/[^*?\s]/.test(draft[field])
      ? 'Use at least one character other than * and ?.'
      : undefined;
  const pair =
    (given(draft.match_label_key) === null) !== (given(draft.match_label_value) === null);
  return found({
    name: taken.includes(name)
      ? 'A rule with this name is already stored. Edit that one instead.'
      : name.length <= 120 && IDENTIFIER_PATTERN.test(name)
        ? undefined
        : 'Use letters, digits and - . _ without spaces, such as edge-hosts.',
    priority:
      /^\d+$/.test(draft.priority.trim()) && priority >= 1 && priority <= 10_000
        ? undefined
        : 'Use a whole number from 1 to 10000.',
    match_project: pattern('match_project'),
    match_name: pattern('match_name'),
    match_uid: pattern('match_uid'),
    match_label_value: pair ? 'Give both the label and its value.' : pattern('match_label_value'),
    match: [...PATTERNS, 'match_label_key' as const].every((field) => given(draft[field]) === null)
      ? 'Say which resources it matches: a project, name, resource ID or label.'
      : undefined,
    sets:
      draft.excluded ||
      draft.trust_level !== '' ||
      draft.environment !== '' ||
      given(draft.owner_team) !== null ||
      given(draft.resource_group) !== null
        ? undefined
        : 'Say what the rule sets.',
  });
}
/** What the preview reads. Its text is the identity of a preview, so an old answer is never shown. */
export const previewInput = (draft: RuleDraft) => ({
  ...(IDENTIFIER_PATTERN.test(draft.name.trim()) ? { name: draft.name.trim() } : {}),
  priority: Number(draft.priority),
  match_project: given(draft.match_project),
  match_name: given(draft.match_name),
  match_uid: given(draft.match_uid),
  match_label_key: given(draft.match_label_key),
  match_label_value: given(draft.match_label_value),
});
/** Whether the rule takes resources out of vulnerability lookups. */
export const hides = (draft: RuleDraft): boolean =>
  draft.enabled && (draft.excluded || draft.environment === 'sandbox');

/** Only what changed, so an edit does not undo one that someone else saved meanwhile. */
export function ruleInput(draft: RuleDraft, stored: Rule | null) {
  const next = {
    priority: Number(draft.priority),
    enabled: draft.enabled,
    match_project: given(draft.match_project),
    match_name: given(draft.match_name),
    match_uid: given(draft.match_uid),
    match_label_key: given(draft.match_label_key),
    match_label_value: given(draft.match_label_value),
    trust_level: draft.trust_level || null,
    owner_team: given(draft.owner_team),
    environment: draft.environment || null,
    resource_group: given(draft.resource_group),
    excluded: draft.excluded,
    note: given(draft.note),
  };
  const before = stored === null ? null : { ...stored, note: stored.note?.text ?? null };
  const changed = Object.entries(next).filter(
    ([key, value]) => before === null || before[key as keyof typeof next] !== value
  );
  return { name: draft.name.trim(), ...Object.fromEntries(changed) };
}

export type KeyList =
  'trust_level_keys' | 'owner_keys' | 'environment_keys' | 'resource_group_keys';
export type SettingsDraft = Record<KeyList | 'environment_values', string> & {
  readonly default_trust_level: TrustLevel;
  readonly cve_reviews_enabled: boolean;
  readonly rescans_enabled: boolean;
};
export const settingsDraft = (settings: Settings): SettingsDraft => ({
  default_trust_level: settings.default_trust_level,
  trust_level_keys: settings.trust_level_keys.join('\n'),
  owner_keys: settings.owner_keys.join('\n'),
  environment_keys: settings.environment_keys.join('\n'),
  resource_group_keys: settings.resource_group_keys.join('\n'),
  environment_values: Object.entries(settings.environment_values)
    .map(([value, meaning]) => `${value} = ${meaning}`)
    .join('\n'),
  cve_reviews_enabled: settings.cve_reviews_enabled,
  rescans_enabled: settings.rescans_enabled,
});

const isMeaning = (text: string): text is LabelEnvironment =>
  (LABEL_ENVIRONMENTS as readonly string[]).includes(text);
/** `prod = production` per line. The last equals sign splits, because a label value may hold one. */
function environmentValues(text: string): Map<string, LabelEnvironment> | string {
  const values = new Map<string, LabelEnvironment>();
  for (const line of entriesOf(text)) {
    const at = line.lastIndexOf('=');
    const value = line.slice(0, Math.max(at, 0)).trim().toLowerCase();
    const meaning = line
      .slice(at + 1)
      .trim()
      .toLowerCase();
    if (at < 1 || value === '' || value.length > 128 || !isMeaning(meaning))
      return `"${line.slice(0, 60)}": write a label value, = and one of ${LABEL_ENVIRONMENTS.join(', ')}.`;
    if (values.has(value)) return `"${value.slice(0, 60)}" is listed twice.`;
    values.set(value, meaning);
  }
  return values.size > 100 ? 'Use at most 100 values.' : values;
}
export type SettingsField = KeyList | 'environment_values';
export function settingsProblems(draft: SettingsDraft): Problems<SettingsField> {
  const keys = (list: KeyList) => {
    const entries = entriesOf(draft[list]);
    if (entries.length > 20) return 'Use at most 20 labels.';
    return entries.some((entry) => entry.length > 128)
      ? 'Use at most 128 characters for each label.'
      : undefined;
  };
  const values = environmentValues(draft.environment_values);
  return found({
    trust_level_keys: keys('trust_level_keys'),
    owner_keys: keys('owner_keys'),
    environment_keys: keys('environment_keys'),
    resource_group_keys: keys('resource_group_keys'),
    environment_values: typeof values === 'string' ? values : undefined,
  });
}
/** Only what changed. Empty when nothing did. */
export function settingsInput(draft: SettingsDraft, stored: Settings): Partial<Settings> {
  const values = environmentValues(draft.environment_values);
  const next: Settings = {
    default_trust_level: draft.default_trust_level,
    trust_level_keys: entriesOf(draft.trust_level_keys),
    owner_keys: entriesOf(draft.owner_keys),
    environment_keys: entriesOf(draft.environment_keys),
    resource_group_keys: entriesOf(draft.resource_group_keys),
    environment_values:
      typeof values === 'string' ? stored.environment_values : Object.fromEntries(values),
    cve_reviews_enabled: draft.cve_reviews_enabled,
    rescans_enabled: draft.rescans_enabled,
  };
  return Object.fromEntries(
    Object.entries(next).filter(
      ([key, value]) => JSON.stringify(value) !== JSON.stringify(stored[key as keyof Settings])
    )
  );
}

export function globsProblem(text: string): string | undefined {
  const globs = entriesOf(text);
  if (globs.length > 100) return 'Use at most 100 paths.';
  const wrong = globs.find((glob) => glob.length > 300 || !/[^*?\s]/.test(glob));
  return wrong === undefined
    ? undefined
    : `"${wrong.slice(0, 40)}": use up to 300 characters, and more than * and ?.`;
}
