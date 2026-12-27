// Shared provider ledger. These are the normalized, non-secret parts of a feed.
import { z } from 'zod';
import { untrusted, untrustedTextSchema } from './untrusted.js';

// The prefix is added by the OTLP receiver, never supplied by log records.
export const collectorName = z
  .string()
  .regex(
    /^[a-z0-9][a-z0-9._-]{0,94}$/,
    'Use a lowercase service name of up to 95 letters, digits, periods, underscores or hyphens. Start with a letter or digit.'
  );
export const telemetrySource = (service: string) => 'otlp.' + service;

export const PROVIDER_NAMES = [
  'github',
  'netlify',
  'supabase',
  'cloudflare',
  'stripe',
  'dependabot',
  'aws',
  'gcp',
  'azure',
  'gitlab',
  'vercel',
  'okta',
  'auth0',
  'google_workspace',
  'sentry',
  'datadog',
] as const;
export type ProviderName = (typeof PROVIDER_NAMES)[number];
// Reserve both disabled feed placeholders and concrete worker-owned sources.
export const PROVIDER_SOURCE_PATTERN = new RegExp(
  '^provider-(' + PROVIDER_NAMES.join('|') + ')(?:-[a-f0-9]{16})?$'
);
export const PROVIDER_ERRORS = [
  'invalid_setting',
  'not_permitted',
  'plan_required',
  'rate_limited',
  'not_found',
  'http_error',
  'unreachable',
  'too_large',
  'malformed',
  'window_full',
] as const;
export type ProviderError = (typeof PROVIDER_ERRORS)[number];
export const PROVIDER_DEPLOYMENTS = [
  'requested',
  'pending',
  'success',
  'failure',
  'inactive',
  'published',
  'unpublished',
] as const;
export const PROVIDER_ENVIRONMENTS = ['production', 'staging', 'preview', 'other'] as const;
export const PROVIDER_FRESH_MS = 15 * 60_000;
export const PROVIDER_STATES = ['off', 'pending', 'current', 'delayed', 'stale', 'failed'] as const;

const revision = z
  .string()
  .regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/)
  .nullable();
const date = z.date().nullable();
export const providerFeedRow = z.object({
  source: z.string().regex(PROVIDER_SOURCE_PATTERN),
  provider: z.enum(PROVIDER_NAMES),
  label: z.string().min(1).max(160),
  current_scope: z.boolean(),
  configured: z.boolean(),
  created_at: z.date(),
  next_attempt_at: z.date(),
  lease_id: z.guid().nullable(),
  inventory_lease_id: z.guid().nullable(),
  inventory_next_at: date,
  inventory_listed_at: date,
  inventory_retry_at: date,
  last_attempt_at: date,
  last_snapshot_at: date,
  last_ok_at: date,
  last_error: z.enum(PROVIDER_ERRORS).nullable(),
  collected_through: date,
  last_usable_at: date,
  last_received: z.int().min(0),
  last_inserted: z.int().min(0),
  inserted_total: z.string().regex(/^[0-9]+$/),
  deployment_state: z.enum(PROVIDER_DEPLOYMENTS).nullable(),
  deployment_environment: z.enum(PROVIDER_ENVIRONMENTS).nullable(),
  deployment_at: date,
  commit_sha: revision,
  previous_sha: revision,
});
export type ProviderFeedRow = z.infer<typeof providerFeedRow>;
export const providerFeedSchema = providerFeedRow.extend({
  label: untrustedTextSchema,
  commit_sha: untrustedTextSchema.nullable(),
  previous_sha: untrustedTextSchema.nullable(),
});

export function providerFeedFromRow(row: unknown): z.infer<typeof providerFeedSchema> {
  const entry = providerFeedRow.parse(row);
  return {
    ...entry,
    label: untrusted(entry.label),
    commit_sha: entry.commit_sha === null ? null : untrusted(entry.commit_sha),
    previous_sha: entry.previous_sha === null ? null : untrusted(entry.previous_sha),
  };
}

export const providerRecords = {
  provider_feeds: {
    row: providerFeedRow,
    schema: providerFeedSchema,
    fromRow: providerFeedFromRow,
    untrusted: ['label', 'commit_sha', 'previous_sha'],
  },
} as const;

// Only these projected fields cross from a signed-in host to the worker.
// Credentials, raw responses and third-party descriptions never enter this format.
export const DEPENDABOT_STATES = ['open', 'fixed', 'dismissed', 'auto_dismissed'] as const;
export const PROVIDER_SNAPSHOT_LIMIT = 4 * 1024 * 1024;
const stamp = z.iso.datetime({ offset: true }).refine((s) => {
  const year = new Date(s).getUTCFullYear();
  return year >= 1 && year <= 9999;
});
const label = (limit: number) =>
  z
    .string()
    .min(1)
    .max(limit)
    .refine(
      (s) =>
        s.isWellFormed() && s === s.trim() && !/[\p{Cc}\p{Cf}?#\\]/u.test(s) && !s.includes('://')
    );

export const dependabotAlertSchema = z
  .strictObject({
    number: z.int().positive().max(2147483647),
    state: z.enum(DEPENDABOT_STATES),
    package_name: label(255),
    ecosystem: label(64),
    manifest_path: label(1024).refine((path) =>
      path.split('/').every((p) => p !== '' && p !== '.' && p !== '..')
    ),
    severity: z.enum(['low', 'medium', 'high', 'critical']),
    created_at: stamp,
    updated_at: stamp,
  })
  .refine((a) => Date.parse(a.updated_at) >= Date.parse(a.created_at));
export type DependabotAlert = z.infer<typeof dependabotAlertSchema>;

const publication = z.strictObject({
  id: z.string().regex(/^[a-zA-Z0-9_-]{1,100}$/),
  site_id: z.guid(),
  state: z.literal('ready'),
  commit_ref: revision,
  published_at: stamp,
  context: z.enum(['production', 'staging']),
});
const header = {
  version: z.literal(1),
  observed_at: stamp,
};
const sites = z
  .strictObject({
    ...header,
    provider: z.literal('netlify'),
    source: z.string().regex(/^provider-netlify-[0-9a-f]{16}$/),
    site: z.strictObject({
      id: z.guid(),
      published_deploy: publication.nullable(),
    }),
  })
  .refine(
    ({ site, observed_at }) =>
      site.published_deploy === null ||
      (site.published_deploy.site_id === site.id &&
        Date.parse(site.published_deploy.published_at) <= Date.parse(observed_at) + 60_000)
  );
const reports = z
  .strictObject({
    ...header,
    provider: z.literal('dependabot'),
    source: z.string().regex(/^provider-dependabot-[0-9a-f]{16}$/),
    repository: z
      .string()
      .regex(/^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}$/)
      .refine((s) => !s.includes('..') && !s.endsWith('/.')),
    alerts: z.array(dependabotAlertSchema).max(10_000),
  })
  .refine(
    ({ alerts, observed_at }) =>
      new Set(alerts.map((a) => a.number)).size === alerts.length &&
      alerts.every((a) => Date.parse(a.updated_at) <= Date.parse(observed_at) + 60_000)
  );
const failure = z
  .strictObject({
    ...header,
    provider: z.enum(['netlify', 'dependabot']),
    source: z.string().regex(/^provider-(netlify|dependabot)-[0-9a-f]{16}$/),
    error: z.enum([
      'not_permitted',
      'not_found',
      'http_error',
      'rate_limited',
      'malformed',
      'unreachable',
      'too_large',
      'window_full',
    ]),
  })
  .refine(({ provider, source }) => source.startsWith('provider-' + provider + '-'));

export const providerSnapshotSchema = z.union([sites, reports, failure]);
export type ProviderSnapshot = z.infer<typeof providerSnapshotSchema>;
