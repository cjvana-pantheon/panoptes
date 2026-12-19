// Desktop release update-feed integrity monitoring contracts. Remote version labels, GitHub tags,
// diffs and observed manifests leave the storage boundary wrapped as untrusted text.
import { z } from 'zod';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const DESKTOP_FEED_STATUSES = ['ok', 'drifted', 'not_run', 'error'] as const;
export type DesktopFeedStatus = (typeof DESKTOP_FEED_STATUSES)[number];

export const desktopFeedStatusSchema = z.enum(DESKTOP_FEED_STATUSES);

const uuid = z.guid();
const time = z.date();
const text = z.string();
const jsonObject = z.record(text, z.unknown());
const jsonArray = z.array(z.unknown());
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

function mark(value: string | null) {
  return value === null ? null : untrusted(value);
}

const desktopReleaseFeedRow = z.object({
  id: uuid,
  app_key: text.regex(/^[a-z0-9][a-z0-9-]{1,62}$/),
  repo_name: text.min(1).max(200),
  tag_prefix: text.min(1).max(64),
  feed_base_url: text.regex(/^https:[/][/]/),
  manifest_files: z.array(text).min(1).max(12),
  enabled: z.boolean(),
  last_checked_at: time.nullable(),
  last_version: text.max(64).nullable(),
  last_status: desktopFeedStatusSchema,
  last_snapshot: jsonObject,
  created_at: time,
  updated_at: time,
});

export const desktopReleaseFeedSchema = desktopReleaseFeedRow.extend({
  last_version: optionalOutside,
  last_snapshot: outside,
});
export type DesktopReleaseFeed = z.output<typeof desktopReleaseFeedSchema>;

export function desktopReleaseFeedFromRow(this: void, input: unknown): DesktopReleaseFeed {
  const row = desktopReleaseFeedRow.parse(input);
  return {
    ...row,
    last_version: mark(row.last_version),
    last_snapshot: untrustedJson(row.last_snapshot),
  };
}

const desktopReleaseCheckRow = z.object({
  id: uuid,
  feed_id: uuid,
  checked_at: time,
  status: desktopFeedStatusSchema,
  live_version: text.max(64).nullable(),
  github_release_tag: text.max(128).nullable(),
  diffs: jsonArray,
  observed: jsonObject,
});

export const desktopReleaseCheckSchema = desktopReleaseCheckRow.extend({
  live_version: optionalOutside,
  github_release_tag: optionalOutside,
  diffs: outside,
  observed: outside,
});
export type DesktopReleaseCheck = z.output<typeof desktopReleaseCheckSchema>;

export function desktopReleaseCheckFromRow(this: void, input: unknown): DesktopReleaseCheck {
  const row = desktopReleaseCheckRow.parse(input);
  return {
    ...row,
    live_version: mark(row.live_version),
    github_release_tag: mark(row.github_release_tag),
    diffs: untrustedJson(row.diffs),
    observed: untrustedJson(row.observed),
  };
}

export const desktopFeedRecords = {
  desktop_release_feeds: {
    row: desktopReleaseFeedRow,
    schema: desktopReleaseFeedSchema,
    fromRow: desktopReleaseFeedFromRow,
    untrusted: ['last_version', 'last_snapshot'],
  },
  desktop_release_checks: {
    row: desktopReleaseCheckRow,
    schema: desktopReleaseCheckSchema,
    fromRow: desktopReleaseCheckFromRow,
    untrusted: ['live_version', 'github_release_tag', 'diffs', 'observed'],
  },
} as const;
