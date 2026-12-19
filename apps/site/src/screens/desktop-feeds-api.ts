// Contracts and pure view helpers for Desktop Release Feeds (`desktop_feeds.*`),
// multi-environment monitor collector sources (`sources.monitor`), and finding
// deployment status pills (`live_in_prod` / `staging_only` / `ahead_of_prod`).

import { z } from 'zod';
import type { Tone } from './parity-ui.js';
import { safeJsonParse } from './parity-ui.js';
import { outside } from './workflow-ui.js';

export const DESKTOP_FEED_STATUSES = ['ok', 'drifted', 'not_run', 'error'] as const;
export type DesktopFeedStatus = (typeof DESKTOP_FEED_STATUSES)[number];

export const DEPLOYMENT_STATUSES = [
  'live_in_prod',
  'staging_only',
  'ahead_of_prod',
  'unknown',
] as const;
export type DeploymentStatus = (typeof DEPLOYMENT_STATUSES)[number];

export const desktopFeedCheckSchema = z.object({
  id: z.guid(),
  feed_id: z.guid(),
  checked_at: z.string(),
  status: z.enum(DESKTOP_FEED_STATUSES),
  live_version: outside.nullable(),
  github_release_tag: outside.nullable(),
  diffs: outside,
  observed: outside,
});

export const desktopFeedItemSchema = z.object({
  id: z.guid(),
  app_key: z.string(),
  repo_name: z.string(),
  tag_prefix: z.string(),
  feed_base_url: z.string(),
  manifest_files: z.array(z.string()),
  enabled: z.boolean(),
  last_checked_at: z.string().nullable(),
  last_version: outside.nullable(),
  last_status: z.enum(DESKTOP_FEED_STATUSES),
  last_snapshot: outside,
  created_at: z.string(),
  updated_at: z.string(),
  latest_check: desktopFeedCheckSchema.nullable(),
});
export type DesktopFeedItem = z.output<typeof desktopFeedItemSchema>;

export const desktopFeedsListSchema = z.object({
  items: z.array(desktopFeedItemSchema),
});

export const desktopFeedCheckResponseSchema = z.object({
  app_key: z.string().nullable(),
  job: z.object({
    id: z.guid(),
    kind: z.string(),
    state: z.string(),
    deduplicated: z.boolean(),
  }),
});

export const MONITOR_VIEW_GROUP_ORDER = [
  'telemetry',
  'catalog',
  'webhooks',
  'cron',
  'shares',
] as const;
export type MonitorViewGroup = (typeof MONITOR_VIEW_GROUP_ORDER)[number];

export const MONITOR_VIEW_GROUP_LABELS: Readonly<Record<MonitorViewGroup, string>> = {
  telemetry: 'Telemetry',
  catalog: 'Catalog',
  webhooks: 'Webhooks',
  cron: 'Cron',
  shares: 'Shares',
};

export const monitorViewStatusSchema = z.object({
  view: z.string(),
  group: z.enum(MONITOR_VIEW_GROUP_ORDER),
  last_collected_at: z.string().nullable(),
  rows_read_last: z.int(),
  rows_read_total: z.string(),
  watermark_at: z.string().nullable(),
  lag_seconds: z.int().nullable(),
  missing: z.boolean(),
  error_class: z.string().nullable(),
  initialised: z.boolean(),
});
export type MonitorViewStatus = z.output<typeof monitorViewStatusSchema>;

export const monitorSourceStatusSchema = z.object({
  source: z.string(),
  label: z.enum(['staging', 'production']).nullable(),
  configured: z.boolean(),
  last_run_at: z.string().nullable(),
  last_outcome: z.string().nullable(),
  last_error_class: z.string().nullable(),
  tls: z.string().nullable(),
  catalog_repo: z.string().nullable(),
  catalog_branch: z.string().nullable(),
  catalog_taken_at: z.string().nullable(),
  catalog_run_at: z.string().nullable(),
  catalog_outcome: z.string().nullable(),
  catalog_error_class: z.string().nullable(),
  catalog_counts: z.record(z.string(), z.number()),
  updated_at: z.string(),
  views: z.array(monitorViewStatusSchema),
});
export type MonitorSourceStatus = z.output<typeof monitorSourceStatusSchema>;

export const monitorSourcesSchema = z.object({
  as_of: z.string(),
  sources: z.array(monitorSourceStatusSchema),
});

export interface GroupedViews {
  group: MonitorViewGroup;
  label: string;
  views: MonitorViewStatus[];
  live: number;
  missing: number;
  failed: number;
}

/** Groups the 27 security_monitor views into Telemetry, Catalog, Webhooks, Cron, and Shares. */
export function groupMonitorViews(views: readonly MonitorViewStatus[]): GroupedViews[] {
  const byGroup = new Map<MonitorViewGroup, MonitorViewStatus[]>();
  for (const group of MONITOR_VIEW_GROUP_ORDER) byGroup.set(group, []);
  for (const view of views) {
    byGroup.get(view.group)?.push(view);
  }
  return MONITOR_VIEW_GROUP_ORDER.map((group) => {
    const list = byGroup.get(group) ?? [];
    let live = 0;
    let missing = 0;
    let failed = 0;
    for (const v of list) {
      if (v.missing) missing += 1;
      else if (v.error_class !== null) failed += 1;
      else if (v.last_collected_at !== null) live += 1;
    }
    return {
      group,
      label: MONITOR_VIEW_GROUP_LABELS[group],
      views: list,
      live,
      missing,
      failed,
    };
  });
}

export interface ParsedDesktopManifestView {
  file: string;
  version: string | null;
  status: string;
  reason?: string;
  sha512Ok: boolean;
  githubMatch: string | null;
}

export interface ParsedDesktopSnapshot {
  githubStatus: 'ok' | 'mismatch' | 'unreleased' | 'draft' | 'not_run' | 'unknown';
  githubTag: string | null;
  manifests: ParsedDesktopManifestView[];
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/** Safely extracts GitHub release match and per-arch SHA-512 summary from untrusted snapshot JSON. */
export function parseDesktopSnapshot(feed: DesktopFeedItem): ParsedDesktopSnapshot {
  const rawText = feed.latest_check?.observed.text ?? feed.last_snapshot.text;
  const parsed = asRecord(safeJsonParse(rawText));
  const gh = asRecord(parsed?.github_release);
  const rawGhStatus = typeof gh?.status === 'string' ? gh.status : 'unknown';
  const githubStatus =
    rawGhStatus === 'ok' ||
    rawGhStatus === 'mismatch' ||
    rawGhStatus === 'unreleased' ||
    rawGhStatus === 'draft' ||
    rawGhStatus === 'not_run'
      ? rawGhStatus
      : 'unknown';
  const githubTag =
    feed.latest_check?.github_release_tag?.text ?? (typeof gh?.tag === 'string' ? gh.tag : null);

  const manifestsObj = asRecord(parsed?.manifests);
  const manifests: ParsedDesktopManifestView[] = feed.manifest_files.map((file) => {
    const entry = asRecord(manifestsObj?.[file]);
    if (entry === null) {
      return { file, version: null, status: 'pending', sha512Ok: false, githubMatch: null };
    }
    const filesArr = Array.isArray(entry.files) ? entry.files : [];
    const sha512Ok =
      filesArr.length > 0 && filesArr.every((item) => asRecord(item)?.sha512_present === true);
    const reason = typeof entry.reason === 'string' ? entry.reason : undefined;
    return {
      file,
      version: typeof entry.version === 'string' ? entry.version : null,
      status: typeof entry.status === 'string' ? entry.status : 'unknown',
      ...(reason === undefined ? {} : { reason }),
      sha512Ok,
      githubMatch: typeof entry.github_manifest === 'string' ? entry.github_manifest : null,
    };
  });

  return { githubStatus, githubTag, manifests };
}

export function desktopFeedTone(status: string | undefined): Tone {
  if (status === 'ok') return 'go';
  if (status === 'drifted' || status === 'error') return 'stop';
  if (status === 'not_run') return 'warn';
  return 'neutral';
}

export function githubMatchMeta(status: ParsedDesktopSnapshot['githubStatus']): {
  label: string;
  tone: Tone;
} {
  switch (status) {
    case 'ok':
      return { label: 'Matched', tone: 'go' };
    case 'mismatch':
      return { label: 'Hash mismatch', tone: 'stop' };
    case 'unreleased':
      return { label: 'Unreleased', tone: 'stop' };
    case 'draft':
      return { label: 'Draft release', tone: 'warn' };
    case 'not_run':
      return { label: 'Not run', tone: 'warn' };
    default:
      return { label: 'Pending', tone: 'neutral' };
  }
}

export function desktopManifestPill(manifest: ParsedDesktopManifestView): {
  label: string;
  tone: Tone;
} {
  switch (manifest.status) {
    case 'pending':
      return { label: 'Pending', tone: 'neutral' };
    case 'challenge':
      return { label: 'Not run (Cloudflare challenge)', tone: 'neutral' };
    case 'not_run':
      return manifest.reason === 'cloudflare_challenge' || manifest.reason === 'challenge'
        ? { label: 'Not run (Cloudflare challenge)', tone: 'neutral' }
        : { label: 'Not run', tone: 'neutral' };
    case 'missing':
      return { label: 'Missing', tone: 'stop' };
    case 'off_origin':
      return { label: 'Off-origin', tone: 'stop' };
    case 'invalid':
    case 'too_large':
      return { label: 'Invalid', tone: 'stop' };
    case 'error':
    case 'read_error':
      return { label: 'Fetch error', tone: 'stop' };
    case 'drifted':
      if (!manifest.sha512Ok) return { label: 'SHA-512 missing', tone: 'stop' };
      if (manifest.githubMatch === 'mismatch') return { label: 'SHA-512 mismatch', tone: 'stop' };
      if (manifest.githubMatch === 'missing_asset') {
        return { label: 'Missing GH asset', tone: 'stop' };
      }
      return { label: 'Hygiene drift', tone: 'stop' };
    case 'ok':
      if (!manifest.sha512Ok) return { label: 'SHA-512 missing', tone: 'stop' };
      if (manifest.githubMatch === 'mismatch') return { label: 'SHA-512 mismatch', tone: 'stop' };
      if (manifest.githubMatch === 'missing_asset') {
        return { label: 'Missing GH asset', tone: 'stop' };
      }
      if (manifest.githubMatch === null || manifest.githubMatch === 'matched') {
        return { label: 'SHA-512 OK', tone: 'go' };
      }
      return { label: 'SHA-512 OK (GH unverified)', tone: 'warn' };
    default:
      return { label: 'Unknown', tone: 'warn' };
  }
}

export function monitorSourcesKpi(
  configuredSources: readonly Pick<MonitorSourceStatus, 'last_outcome' | 'catalog_outcome'>[],
  legacyCatalog: { configured: boolean; outcome: string | null } | null | undefined,
  formatLabel: (value: string) => string = (value) => value
): { value: string; tone: Tone } {
  if (configuredSources.length > 0) {
    const failed = configuredSources.filter(
      (src) => src.last_outcome === 'failed' || src.catalog_outcome === 'failed'
    ).length;
    const healthy = configuredSources.filter(
      (src) =>
        src.last_outcome !== 'failed' &&
        src.catalog_outcome !== 'failed' &&
        (src.last_outcome === 'collected' || src.catalog_outcome === 'read')
    ).length;
    if (failed > 0) {
      return {
        value:
          failed === configuredSources.length
            ? `${String(failed)} failing`
            : `${String(healthy)}/${String(configuredSources.length)} healthy`,
        tone: 'stop',
      };
    }
    if (healthy === configuredSources.length) {
      return { value: `${String(configuredSources.length)} active`, tone: 'go' };
    }
    return {
      value: `${String(healthy)}/${String(configuredSources.length)} active`,
      tone: 'warn',
    };
  }
  if (legacyCatalog?.configured) {
    return {
      value: formatLabel(legacyCatalog.outcome ?? 'configured'),
      tone:
        legacyCatalog.outcome === 'read'
          ? 'go'
          : legacyCatalog.outcome === 'failed'
            ? 'stop'
            : 'neutral',
    };
  }
  return { value: 'Off', tone: 'neutral' };
}

export function deploymentPill(
  status: DeploymentStatus | undefined
): { label: string; tone: Tone; title: string } | null {
  switch (status) {
    case 'live_in_prod':
      return { label: 'Prod', tone: 'stop', title: 'Live in production' };
    case 'staging_only':
      return { label: 'Staging', tone: 'warn', title: 'Staging only' };
    case 'ahead_of_prod':
      return {
        label: 'Ahead of prod',
        tone: 'neutral',
        title: 'On main branch ahead of deployed production commit',
      };
    default:
      return null;
  }
}
