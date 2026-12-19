// Desktop release update-feed integrity monitoring capabilities: list configured
// desktop release feeds with their latest check, inspect bounded check history, and
// request an on-demand integrity check (admin account only). Remote version strings,
// tags, diffs and observed manifests leave this boundary wrapped as untrusted text.

import {
  PanoptesError,
  JOB_STATES,
  desktopReleaseCheckFromRow,
  desktopReleaseCheckSchema,
  desktopReleaseFeedFromRow,
  desktopReleaseFeedSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { type HandlerCtx, defineCapability } from './define.js';
import { DESKTOP_INTEGRITY, SCAN_KINDS, enqueueScanJob } from './scan-queue.js';

export const DESKTOP_FEED_APP_KEY_PATTERN = /^[a-z0-9][a-z0-9-]{1,62}$/;
export const appKeySchema = z.string().regex(DESKTOP_FEED_APP_KEY_PATTERN);

/** Priority and lease for desktop.integrity checks. */
export const DESKTOP_INTEGRITY_LEASE_SECONDS = 900;
export const DESKTOP_INTEGRITY_PRIORITY = -20;

/** Builds a `desktop.integrity` scan job (all enabled feeds when `appKey` is omitted). */
export function desktopIntegrityJob(appKey?: string) {
  return {
    kind: DESKTOP_INTEGRITY,
    payload: appKey === undefined ? {} : { app_key: appKey },
    dedupe_key:
      appKey === undefined ? `${DESKTOP_INTEGRITY}:all` : `${DESKTOP_INTEGRITY}:${appKey}`,
    priority: DESKTOP_INTEGRITY_PRIORITY,
    lease_seconds: DESKTOP_INTEGRITY_LEASE_SECONDS,
  };
}

const feedWithLatestCheckSchema = desktopReleaseFeedSchema.extend({
  latest_check: desktopReleaseCheckSchema.nullable(),
});

const queuedJobSchema = z.object({
  id: z.guid(),
  kind: z.enum(SCAN_KINDS),
  state: z.enum(JOB_STATES),
  deduplicated: z.boolean(),
});

async function requireActiveAdmin(ctx: HandlerCtx): Promise<string> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  return account.id;
}

export const desktopFeedsList = defineCapability({
  name: 'desktop_feeds.list',
  title: 'List desktop release feeds',
  description:
    'Lists configured desktop release update feeds together with each feed latest verification check. Remote version labels, tags, diffs and observed manifest snapshots are returned as untrusted text.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    enabled: z.boolean().optional(),
  }),
  output: z.object({
    items: z.array(feedWithLatestCheckSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select f.*,
             c.id as check_id,
             c.checked_at as check_checked_at,
             c.status as check_status,
             c.live_version as check_live_version,
             c.github_release_tag as check_github_release_tag,
             c.diffs as check_diffs,
             c.observed as check_observed
      from desktop_release_feeds f
      left join lateral (
        select id, checked_at, status, live_version, github_release_tag, diffs, observed
        from desktop_release_checks
        where feed_id = f.id
        order by checked_at desc, id desc
        limit 1
      ) c on true
      where true
        ${input.enabled === undefined ? db`` : db`and f.enabled = ${input.enabled}`}
      order by f.app_key collate "C"`;
    return {
      items: rows.map((raw) => {
        const rec: Record<string, unknown> = raw;
        const feed = desktopReleaseFeedFromRow(rec);
        const latestCheck =
          rec.check_id === null || rec.check_id === undefined
            ? null
            : desktopReleaseCheckFromRow({
                id: rec.check_id,
                feed_id: feed.id,
                checked_at: rec.check_checked_at,
                status: rec.check_status,
                live_version: rec.check_live_version,
                github_release_tag: rec.check_github_release_tag,
                diffs: rec.check_diffs,
                observed: rec.check_observed,
              });
        return feedWithLatestCheckSchema.parse({ ...feed, latest_check: latestCheck });
      }),
    };
  },
});

export const desktopFeedsHistory = defineCapability({
  name: 'desktop_feeds.history',
  title: 'Read desktop release feed check history',
  description:
    'Returns the latest verification checks for one desktop release feed (bounded to 1..100 entries, newest first). Remote version labels, tags, diffs and observed payloads are returned as untrusted text.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    app_key: appKeySchema,
    limit: z.int().min(1).max(100).default(20),
  }),
  output: z.object({
    feed: desktopReleaseFeedSchema,
    items: z.array(desktopReleaseCheckSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const [feedRow] = await db`
      select * from desktop_release_feeds where app_key = ${input.app_key}`;
    if (!feedRow) {
      throw new PanoptesError('not_found', 'No desktop release feed matches this app key.');
    }
    const feed = desktopReleaseFeedFromRow(feedRow);
    const checks = await db`
      select id, feed_id, checked_at, status, live_version, github_release_tag, diffs, observed
      from desktop_release_checks
      where feed_id = ${feed.id}
      order by checked_at desc, id desc
      limit ${input.limit}`;
    return {
      feed,
      items: checks.map(desktopReleaseCheckFromRow),
    };
  },
});

export const desktopFeedsCheck = defineCapability({
  name: 'desktop_feeds.check',
  title: 'Queue a desktop release feed integrity check',
  description:
    'Queues an on-demand desktop.integrity scan job for one enabled desktop release feed or all enabled feeds. Requires an active administrator account and is recorded in the audit log. Nothing contacts external hosts during this call.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    app_key: appKeySchema.optional(),
  }),
  output: z.object({
    app_key: appKeySchema.nullable(),
    job: queuedJobSchema,
  }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const { db } = ctx;
    if (input.app_key !== undefined) {
      const [feed] = await db<{ id: string; enabled: boolean }[]>`
        select id, enabled from desktop_release_feeds where app_key = ${input.app_key} for share`;
      if (!feed) {
        throw new PanoptesError('not_found', 'No desktop release feed matches this app key.');
      }
      if (!feed.enabled) {
        throw new PanoptesError('conflict', 'This desktop release feed is disabled.');
      }
    }
    const job = await enqueueScanJob(
      { db, actor: ctx.actor, now: ctx.now() },
      desktopIntegrityJob(input.app_key)
    );
    return {
      app_key: input.app_key ?? null,
      job: queuedJobSchema.parse(job),
    };
  },
});

export const desktopFeedsCapabilities = [
  desktopFeedsList,
  desktopFeedsHistory,
  desktopFeedsCheck,
] as const;
