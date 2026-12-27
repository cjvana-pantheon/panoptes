// Read-only operational visibility for the worker's optional provider collectors.
// Raw log entries, resource identifiers, connection settings and leases have no
// place in these capabilities. History is the worker's committed audit trail.
import {
  PROVIDER_ERRORS,
  PROVIDER_FRESH_MS,
  PROVIDER_NAMES,
  PROVIDER_STATES,
  type ProviderFeedRow,
  providerFeedFromRow,
  providerFeedRow,
  providerFeedSchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { defineCapability } from './define.js';

export function providerStateOf(row: ProviderFeedRow, now: Date): (typeof PROVIDER_STATES)[number] {
  if (row.last_error !== null) return 'failed';
  if (!row.configured) return 'off';
  const staleBefore = now.getTime() - PROVIDER_FRESH_MS;
  if ((row.last_ok_at ?? row.created_at).getTime() < staleBefore) return 'stale';
  if (row.last_ok_at === null || row.collected_through === null) return 'pending';
  if (row.collected_through.getTime() < staleBefore) return 'delayed';
  return 'current';
}

function usableFailures(row: ProviderFeedRow, now: Date): boolean {
  return (
    row.provider === 'supabase' &&
    providerStateOf(row, now) === 'current' &&
    row.last_usable_at !== null &&
    row.last_usable_at.getTime() >= now.getTime() - 86_400_000
  );
}

/** A successful query does not guarantee that the logs actually identify a
 * network and target account. Require observed context before marking it live. */
export async function providerSignals(
  db: Sql | TransactionSql,
  now: Date
): Promise<ReadonlyMap<string, string>> {
  const signals = new Map<string, string>();
  for (const row of await db`select * from provider_feeds where current_scope and configured`) {
    const feed = providerFeedRow.parse(row);
    if (providerStateOf(feed, now) !== 'current') continue;
    const identified =
      feed.last_usable_at !== null && feed.last_usable_at.getTime() >= now.getTime() - 86_400_000;
    switch (feed.provider) {
      case 'supabase':
        if (usableFailures(feed, now)) {
          signals.set('sign_in_failed', 'Supabase auth logs');
          signals.set('network:sign_in_failed', 'Supabase auth logs');
        }
        break;
      case 'dependabot':
        // Saved repository alerts provide no activity signal for detectors.
        break;
      case 'github':
        signals.set('deployment_recorded', 'GitHub deployments');
        break;
      case 'netlify':
        signals.set('deployment_published', 'Netlify published deploys');
        if (identified) signals.set('identity:deployment_published', 'Netlify published deploys');
        break;
      case 'cloudflare':
        signals.set('provider_change', 'Cloudflare audit log');
        if (identified) signals.set('identity:provider_change', 'Cloudflare audit log');
        break;
      case 'stripe':
        signals.set('billing_event', 'Stripe events');
        break;
    }
  }
  return signals;
}

const feedSchema = providerFeedSchema
  .omit({
    lease_id: true,
    inventory_lease_id: true,
    inventory_next_at: true,
    inventory_listed_at: true,
    inventory_retry_at: true,
    current_scope: true,
    created_at: true,
    last_snapshot_at: true,
  })
  .extend({
    state: z.enum(PROVIDER_STATES),
    auth_context: z.boolean(),
    report_count: z.int().nonnegative(),
  });

export const providersList = defineCapability({
  name: 'providers.list',
  title: 'List provider coverage',
  description:
    'Returns the managed feeds reported by the worker, with freshness, last successful ' +
    'counts, coverage limits, the most recent deployment observed and the number of reports for its exact commit. ' +
    'No settings, account identifiers, credential details or upstream messages are returned.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: z.object({ as_of: z.date(), items: z.array(feedSchema) }),
  async handler(ctx) {
    const now = ctx.now();
    const rows = (
      await ctx.db`select * from provider_feeds where current_scope order by provider,label,source`
    ).map((row) => providerFeedRow.parse(row));
    const commits = rows.flatMap((row) => (row.commit_sha === null ? [] : [row.commit_sha]));
    // A report may cover just one workspace or tool. Match full commits only
    // and show the number of submissions without claiming release approval.
    const counts =
      commits.length === 0
        ? []
        : await ctx.db<{ commit_sha: string; total: number }[]>`
      select commit_sha,count(*)::int as total
      from intake_reports where commit_sha=any(${commits}::text[]) group by commit_sha`;
    return {
      as_of: now,
      items: rows.map((row) =>
        feedSchema.parse({
          ...providerFeedFromRow(row),
          state: providerStateOf(row, now),
          auth_context: usableFailures(row, now),
          report_count: counts.find((entry) => entry.commit_sha === row.commit_sha)?.total ?? 0,
        })
      ),
    };
  },
});

const historyEntry = z.object({
  at: z.date(),
  source: providerFeedRow.shape.source,
  provider: z.enum(PROVIDER_NAMES),
  inserted: z.int().min(0),
  received: z.int().min(0),
  error: z.enum(PROVIDER_ERRORS).nullable(),
  revision_changed: z.boolean(),
});

export const providersHistory = defineCapability({
  name: 'providers.history',
  title: 'Read provider collection changes',
  description:
    'Lists recent import changes, first reads, failures and recoveries for managed activity ' +
    'feeds. Each item is a fixed summary from the worker, with no log text, settings or error body. ' +
    'Successful polls with no change are omitted.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    provider: z.enum(PROVIDER_NAMES).optional(),
    limit: z.int().min(1).max(100).default(25),
  }),
  output: z.object({ items: z.array(historyEntry) }),
  async handler({ db }, input) {
    const rows = await db`select at,target_id as source,
      args->>'provider' as provider,(args->>'inserted')::int as inserted,
      (args->>'received')::int as received,args->>'error' as error,
      (args->>'revision_changed')::boolean as revision_changed
      from audit_log where actor_kind='system' and capability='providers.collect'
      and target_kind='provider_feed'
      ${input.provider === undefined ? db`` : db`and args->>'provider'=${input.provider}`}
      order by at desc,id desc limit ${input.limit}`;
    return { items: rows.map((row) => historyEntry.parse(row)) };
  },
});

export const providersCapabilities = [providersList, providersHistory] as const;
