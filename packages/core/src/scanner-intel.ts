// Records and closed lists for advisory intelligence, runtime end-of-life, supply chain registry
// caching and container image scanning (migration 0059).
import { z } from 'zod';
import { SEVERITIES } from './enums.js';
import { INVENTORY_ECOSYSTEMS } from './scanner.js';
import { type UntrustedText, untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const INTEL_REVIEW_STATES = ['matched', 'needs_range', 'ignored'] as const;
export type IntelReviewState = (typeof INTEL_REVIEW_STATES)[number];

/** Why a dependency finding was lowered: dev-only or only in not-shipped folders. */
export const LOWER_REASONS = ['dev_only', 'not_shipped'] as const;
export type LowerReason = (typeof LOWER_REASONS)[number];

/** State of one advisory matched against one package of one watched repository. */
export const INTEL_MATCH_STATES = ['open', 'awaiting_promotion', 'suppressed', 'gone'] as const;
export type IntelMatchState = (typeof INTEL_MATCH_STATES)[number];

/** Open exploit collections read for public exploit marks. */
export const EXPLOIT_SOURCES = ['exploit_db', 'metasploit', 'nuclei_templates'] as const;
export type ExploitSource = (typeof EXPLOIT_SOURCES)[number];

/** Package registries read by the supply chain watch. */
export const REGISTRY_ECOSYSTEMS = ['npm', 'cargo', 'pypi'] as const;
export type RegistryEcosystem = (typeof REGISTRY_ECOSYSTEMS)[number];

/** Outcome of reading a registry, release list or container image. */
export const REGISTRY_OUTCOMES = ['ok', 'not_run'] as const;
export type RegistryOutcome = (typeof REGISTRY_OUTCOMES)[number];

export const REGISTRY_CLASSES = [
  'unreachable',
  'http_error',
  'too_large',
  'malformed',
  'not_found',
  'rate_limited',
] as const;
export type RegistryClass = (typeof REGISTRY_CLASSES)[number];

export const REGISTRY_REMOVALS = ['version_removed', 'security_placeholder'] as const;
export type RegistryRemoval = (typeof REGISTRY_REMOVALS)[number];

export const IMAGE_CLASSES = [
  'not_allowed',
  'needs_login',
  'not_found',
  'rate_limited',
  'unreachable',
  'http_error',
  'malformed',
  'too_large',
  'timeout',
  'private_address',
  'no_platform',
  'unsupported_layer',
  'no_os',
  'unsupported_os',
  'no_packages',
] as const;
export type ImageClass = (typeof IMAGE_CLASSES)[number];

const uuid = z.guid();
const time = z.date();
const text = z.string();
const int = z.int();
const bigintText = text.regex(/^[0-9]+$/);
const jsonObject = z.record(text, z.unknown());
const jsonArray = z.array(z.unknown());
const untrustedOrNull = untrustedTextSchema.nullable();

function textOrNull(value: string | null): UntrustedText | null {
  return value === null ? null : untrusted(value);
}

// intel_items

const intelItemRowSchema = z.object({
  id: uuid,
  key: text,
  identifiers: jsonArray,
  title: text,
  summary: text.nullable(),
  affected: jsonArray,
  exploited: z.boolean(),
  exploit_available: z.boolean(),
  severity: z.enum(SEVERITIES).nullable(),
  sources: jsonArray,
  review_state: z.enum(INTEL_REVIEW_STATES),
  published_at: time.nullable(),
  modified_at: time.nullable(),
});
export const intelItemSchema = intelItemRowSchema.extend({
  title: untrustedTextSchema,
  summary: untrustedOrNull,
});
export type IntelItem = z.output<typeof intelItemSchema>;

export function intelItemFromRow(this: void, input: unknown): IntelItem {
  const row = intelItemRowSchema.parse(input);
  return { ...row, title: untrusted(row.title), summary: textOrNull(row.summary) };
}

// intel_matches

const intelMatchRowSchema = z.object({
  id: uuid,
  repo_id: uuid,
  intel_item_id: uuid,
  ecosystem: z.enum(INVENTORY_ECOSYSTEMS),
  package: text,
  state: z.enum(INTEL_MATCH_STATES),
  versions: jsonObject,
  suppressed_reason: text.nullable(),
  finding_id: uuid.nullable(),
  first_matched_at: time,
  last_matched_at: time,
});
export const intelMatchSchema = intelMatchRowSchema.extend({
  package: untrustedTextSchema,
  versions: untrustedTextSchema,
  suppressed_reason: untrustedOrNull,
});
export type IntelMatch = z.output<typeof intelMatchSchema>;

export function intelMatchFromRow(this: void, input: unknown): IntelMatch {
  const row = intelMatchRowSchema.parse(input);
  return {
    ...row,
    package: untrusted(row.package),
    versions: untrustedJson(row.versions),
    suppressed_reason: textOrNull(row.suppressed_reason),
  };
}

// intel_signals

export const intelSignalSchema = z.object({
  cve: text,
  kev: z.boolean(),
  kev_added_at: time.nullable(),
  kev_ransomware: z.boolean().nullable(),
  epss: z.number().nullable(),
  epss_percentile: z.number().nullable(),
  epss_at: time.nullable(),
  updated_at: time,
  exploit_sources: z.array(z.enum(EXPLOIT_SOURCES)),
  exploit_at: time.nullable(),
});
export type IntelSignal = z.output<typeof intelSignalSchema>;

export function intelSignalFromRow(this: void, input: unknown): IntelSignal {
  return intelSignalSchema.parse(input);
}

// eol_cycles

export const eolCycleSchema = z.object({
  product: text,
  cycle: text,
  eol: time.nullable(),
  release_date: time.nullable(),
  latest: text.nullable(),
  updated_at: time,
});
export type EolCycle = z.output<typeof eolCycleSchema>;

export function eolCycleFromRow(this: void, input: unknown): EolCycle {
  return eolCycleSchema.parse(input);
}

// registry_versions

const registryVersionRowSchema = z.object({
  ecosystem: z.enum(REGISTRY_ECOSYSTEMS),
  package: text,
  version: text,
  checked_at: time,
  outcome: z.enum(REGISTRY_OUTCOMES),
  not_run_class: z.enum(REGISTRY_CLASSES).nullable(),
  published_at: time.nullable(),
  deprecated: text.nullable(),
  yanked: z.boolean(),
  yank_reason: text.nullable(),
  removed: z.enum(REGISTRY_REMOVALS).nullable(),
  licence: text.nullable(),
  publisher: text.nullable(),
  install_script: z.boolean().nullable(),
  repository: text.nullable(),
  latest: text.nullable(),
  risk_read: z.boolean(),
  previous_version: text.nullable(),
  previous_install_script: z.boolean().nullable(),
  previous_publisher: text.nullable(),
});
export const registryVersionSchema = registryVersionRowSchema.extend({
  package: untrustedTextSchema,
  version: untrustedTextSchema,
  deprecated: untrustedOrNull,
  yank_reason: untrustedOrNull,
  licence: untrustedOrNull,
  publisher: untrustedOrNull,
  repository: untrustedOrNull,
  latest: untrustedOrNull,
  previous_version: untrustedOrNull,
  previous_publisher: untrustedOrNull,
});
export type RegistryVersion = z.output<typeof registryVersionSchema>;

export function registryVersionFromRow(this: void, input: unknown): RegistryVersion {
  const row = registryVersionRowSchema.parse(input);
  return {
    ...row,
    package: untrusted(row.package),
    version: untrusted(row.version),
    deprecated: textOrNull(row.deprecated),
    yank_reason: textOrNull(row.yank_reason),
    licence: textOrNull(row.licence),
    publisher: textOrNull(row.publisher),
    repository: textOrNull(row.repository),
    latest: textOrNull(row.latest),
    previous_version: textOrNull(row.previous_version),
    previous_publisher: textOrNull(row.previous_publisher),
  };
}

// supply_seen

const supplySeenRowSchema = z.object({
  repo_id: uuid,
  ecosystem: z.enum(REGISTRY_ECOSYSTEMS),
  package: text,
  version: text,
  first_seen_at: time,
});
export const supplySeenSchema = supplySeenRowSchema.extend({
  package: untrustedTextSchema,
  version: untrustedTextSchema,
});
export type SupplySeen = z.output<typeof supplySeenSchema>;

export function supplySeenFromRow(this: void, input: unknown): SupplySeen {
  const row = supplySeenRowSchema.parse(input);
  return { ...row, package: untrusted(row.package), version: untrusted(row.version) };
}

// release_notes

const releaseNotesRowSchema = z.object({
  repository: text,
  checked_at: time,
  outcome: z.enum(REGISTRY_OUTCOMES),
  not_run_class: z.enum(REGISTRY_CLASSES).nullable(),
  releases: jsonArray,
});
export const releaseNotesSchema = releaseNotesRowSchema.extend({
  repository: untrustedTextSchema,
  releases: untrustedTextSchema,
});
export type ReleaseNotes = z.output<typeof releaseNotesSchema>;

export function releaseNotesFromRow(this: void, input: unknown): ReleaseNotes {
  const row = releaseNotesRowSchema.parse(input);
  return { ...row, repository: untrusted(row.repository), releases: untrustedJson(row.releases) };
}

// image_refs

const imageRefRowSchema = z.object({
  reference: text,
  checked_at: time,
  outcome: z.enum(REGISTRY_OUTCOMES),
  not_run_class: z.enum(IMAGE_CLASSES).nullable(),
  digest: text.nullable(),
});
export const imageRefSchema = imageRefRowSchema.extend({
  reference: untrustedTextSchema,
});
export type ImageRefRecord = z.output<typeof imageRefSchema>;

export function imageRefFromRow(this: void, input: unknown): ImageRefRecord {
  const row = imageRefRowSchema.parse(input);
  return { ...row, reference: untrusted(row.reference) };
}

// image_digests

const imageDigestRowSchema = z.object({
  digest: text,
  reference: text,
  read_at: time,
  outcome: z.enum(REGISTRY_OUTCOMES),
  not_run_class: z.enum(IMAGE_CLASSES).nullable(),
  os_id: text.nullable(),
  os_version: text.nullable(),
  ecosystem: text.nullable(),
  layers: int.nullable(),
  bytes: bigintText.nullable(),
  packages: jsonArray,
});
export const imageDigestSchema = imageDigestRowSchema.extend({
  reference: untrustedTextSchema,
  os_id: untrustedOrNull,
  os_version: untrustedOrNull,
  packages: untrustedTextSchema,
});
export type ImageDigestRecord = z.output<typeof imageDigestSchema>;

export function imageDigestFromRow(this: void, input: unknown): ImageDigestRecord {
  const row = imageDigestRowSchema.parse(input);
  return {
    ...row,
    reference: untrusted(row.reference),
    os_id: textOrNull(row.os_id),
    os_version: textOrNull(row.os_version),
    packages: untrustedJson(row.packages),
  };
}

export const scannerIntelRecords = {
  intel_items: {
    row: intelItemRowSchema,
    schema: intelItemSchema,
    untrusted: ['title', 'summary'],
    fromRow: intelItemFromRow,
  },
  intel_matches: {
    row: intelMatchRowSchema,
    schema: intelMatchSchema,
    untrusted: ['package', 'versions', 'suppressed_reason'],
    fromRow: intelMatchFromRow,
  },
  intel_signals: {
    row: intelSignalSchema,
    schema: intelSignalSchema,
    untrusted: [],
    fromRow: intelSignalFromRow,
  },
  eol_cycles: {
    row: eolCycleSchema,
    schema: eolCycleSchema,
    untrusted: [],
    fromRow: eolCycleFromRow,
  },
  registry_versions: {
    row: registryVersionRowSchema,
    schema: registryVersionSchema,
    untrusted: [
      'package',
      'version',
      'deprecated',
      'yank_reason',
      'licence',
      'publisher',
      'repository',
      'latest',
      'previous_version',
      'previous_publisher',
    ],
    fromRow: registryVersionFromRow,
  },
  supply_seen: {
    row: supplySeenRowSchema,
    schema: supplySeenSchema,
    untrusted: ['package', 'version'],
    fromRow: supplySeenFromRow,
  },
  release_notes: {
    row: releaseNotesRowSchema,
    schema: releaseNotesSchema,
    untrusted: ['repository', 'releases'],
    fromRow: releaseNotesFromRow,
  },
  image_refs: {
    row: imageRefRowSchema,
    schema: imageRefSchema,
    untrusted: ['reference'],
    fromRow: imageRefFromRow,
  },
  image_digests: {
    row: imageDigestRowSchema,
    schema: imageDigestSchema,
    untrusted: ['reference', 'os_id', 'os_version', 'packages'],
    fromRow: imageDigestFromRow,
  },
} as const;
