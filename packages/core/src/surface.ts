// Records and closed lists for website checks, hostname discovery and GitHub repository discovery.

import { z } from 'zod';
import { ACTOR_KINDS } from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

/** A repository's visibility as GitHub names it. */
export const REPO_VISIBILITIES = ['public', 'private', 'internal'] as const;
export type RepoVisibility = (typeof REPO_VISIBILITIES)[number];

/** What a discovery source is: the GitHub listing of an owner's repositories, or a CT log search. */
export const DISCOVERY_KINDS = ['github_repos', 'ct_log'] as const;
export type DiscoveryKind = (typeof DISCOVERY_KINDS)[number];

/** How a discovery read ended: ok, or not run with a class. */
export const DISCOVERY_OUTCOMES = ['ok', 'not_run'] as const;
export type DiscoveryOutcome = (typeof DISCOVERY_OUTCOMES)[number];

/** Why a discovery read did not run. */
export const DISCOVERY_CLASSES = [
  'no_token',
  'unreachable',
  'http_error',
  'too_large',
  'malformed',
  'not_found',
  'rate_limited',
  'not_permitted',
  'off',
] as const;
export type DiscoveryClass = (typeof DISCOVERY_CLASSES)[number];

/** How a discovered hostname's one DNS read ended. */
export const HOST_RESOLUTIONS = ['resolves', 'no_address', 'nxdomain', 'not_run'] as const;
export type HostResolution = (typeof HOST_RESOLUTIONS)[number];

const textOrNull = (value: string | null) => (value === null ? null : untrusted(value));
const untrustedOrNull = untrustedTextSchema.nullable();

// domains: a name an administrator added for the website check. check_state holds the site's own
// content security policy text and header names, so it is read as untrusted.

const domainRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  added_by_kind: z.enum(ACTOR_KINDS),
  added_by_id: z.guid().nullable(),
  created_at: z.date(),
  check_state: z.record(z.string(), z.unknown()),
});
export const domainSchema = domainRowSchema.extend({
  check_state: untrustedTextSchema,
});
export type Domain = z.output<typeof domainSchema>;
export function domainFromRow(this: void, input: unknown): Domain {
  const row = domainRowSchema.parse(input);
  return { ...row, check_state: untrustedJson(row.check_state) };
}

// discovered_repos and discovery_runs: each repository the GitHub listing saw, and each discovery
// source's last outcome per scope.

const discoveredRepoRowSchema = z.object({
  full_name: z.string(),
  owner: z.string(),
  name: z.string(),
  visibility: z.enum(REPO_VISIBILITIES).nullable(),
  archived: z.boolean(),
  default_branch: z.string().nullable(),
  pushed_at: z.date().nullable(),
  url: z.string().nullable(),
  seen_at: z.date(),
  gone_at: z.date().nullable(),
});
export const discoveredRepoSchema = discoveredRepoRowSchema.extend({
  full_name: untrustedTextSchema,
  owner: untrustedTextSchema,
  name: untrustedTextSchema,
  default_branch: untrustedOrNull,
  url: untrustedOrNull,
});
export type DiscoveredRepo = z.output<typeof discoveredRepoSchema>;
export function discoveredRepoFromRow(this: void, input: unknown): DiscoveredRepo {
  const row = discoveredRepoRowSchema.parse(input);
  return {
    ...row,
    full_name: untrusted(row.full_name),
    owner: untrusted(row.owner),
    name: untrusted(row.name),
    default_branch: textOrNull(row.default_branch),
    url: textOrNull(row.url),
  };
}

const discoveryRunRowSchema = z.object({
  kind: z.enum(DISCOVERY_KINDS),
  scope: z.string(),
  checked_at: z.date(),
  outcome: z.enum(DISCOVERY_OUTCOMES),
  not_run_class: z.enum(DISCOVERY_CLASSES).nullable(),
  seen: z.int().nullable(),
});
export const discoveryRunSchema = discoveryRunRowSchema.extend({
  scope: untrustedTextSchema,
});
export type DiscoveryRun = z.output<typeof discoveryRunSchema>;
export function discoveryRunFromRow(this: void, input: unknown): DiscoveryRun {
  const row = discoveryRunRowSchema.parse(input);
  return { ...row, scope: untrusted(row.scope) };
}

// discovered_hosts: each name a repository names under a watched domain.

const discoveredHostRowSchema = z.object({
  name: z.string(),
  parent: z.string(),
  sources: z.array(z.unknown()),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
  resolved_at: z.date().nullable(),
  resolution: z.enum(HOST_RESOLUTIONS).nullable(),
  not_run_class: z.enum(DISCOVERY_CLASSES).nullable(),
  addresses: z.array(z.string()),
  dismissed_reason: z.string().nullable(),
  dismissed_at: z.date().nullable(),
});
export const discoveredHostSchema = discoveredHostRowSchema.extend({
  name: untrustedTextSchema,
  sources: untrustedTextSchema,
  addresses: untrustedTextSchema,
  dismissed_reason: untrustedOrNull,
});
export type DiscoveredHost = z.output<typeof discoveredHostSchema>;
export function discoveredHostFromRow(this: void, input: unknown): DiscoveredHost {
  const row = discoveredHostRowSchema.parse(input);
  return {
    ...row,
    name: untrusted(row.name),
    sources: untrustedJson(row.sources),
    addresses: untrusted(row.addresses.join(', ')),
    dismissed_reason: textOrNull(row.dismissed_reason),
  };
}

export const surfaceDiscoveryRecords = {
  domains: {
    row: domainRowSchema,
    schema: domainSchema,
    untrusted: ['check_state'],
    fromRow: domainFromRow,
  },
  discovered_hosts: {
    row: discoveredHostRowSchema,
    schema: discoveredHostSchema,
    untrusted: ['name', 'sources', 'addresses', 'dismissed_reason'],
    fromRow: discoveredHostFromRow,
  },
  discovered_repos: {
    row: discoveredRepoRowSchema,
    schema: discoveredRepoSchema,
    untrusted: ['full_name', 'owner', 'name', 'default_branch', 'url'],
    fromRow: discoveredRepoFromRow,
  },
  discovery_runs: {
    row: discoveryRunRowSchema,
    schema: discoveryRunSchema,
    untrusted: ['scope'],
    fromRow: discoveryRunFromRow,
  },
} as const;
