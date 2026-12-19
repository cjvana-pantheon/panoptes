// Coverage is derived only from events that were already accepted into this database.
// Managed sources have their own freshness checks and never keep a paused feed live.
import {
  CATALOG_OUTCOMES,
  COLLECTION_OUTCOMES,
  MONITOR_SOURCE_LABELS,
  MONITOR_VIEWS,
  EVENT_ACTIONS,
  PROVIDER_FRESH_MS,
  PROVIDER_SOURCE_PATTERN,
  SOURCE_ERROR_CLASSES,
  SOURCE_TLS,
  catalogSnapshotSchema,
  collectorName,
  monitorViewNameSchema,
  untrustedJson,
  untrustedTextSchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { defineCapability } from './define.js';
import { ADDRESSES_TRUNCATE, MONITOR_CATALOG, MONITOR_COLLECT } from './scan-queue.js';

export { ADDRESSES_TRUNCATE, MONITOR_CATALOG, MONITOR_COLLECT };

/** A collection may back-fill for a few minutes; its heartbeats between pages renew this. */
export const COLLECT_LEASE_SECONDS = 600;

/** The collection job, one at a time; the next schedule tick tries again, so no retries.
 * Priority 20 keeps the 5-minute freshness window ahead of priority-0 scan backlogs. */
export const COLLECT_JOB = Object.freeze({
  kind: MONITOR_COLLECT,
  payload: {},
  dedupe_key: MONITOR_COLLECT,
  priority: 20,
  max_attempts: 1,
  lease_seconds: COLLECT_LEASE_SECONDS,
});

/** The catalog snapshot, one at a time, after a collection at most once an hour and on demand. */
export const CATALOG_JOB = Object.freeze({
  kind: MONITOR_CATALOG,
  payload: {},
  dedupe_key: MONITOR_CATALOG,
  max_attempts: 1,
  lease_seconds: 600,
});

/** Builds a per-source (or default) monitor.collect job with isolated dedupe key. */
export function collectJob(source?: string) {
  return source === undefined
    ? { ...COLLECT_JOB, payload: {} }
    : {
        ...COLLECT_JOB,
        payload: { source },
        dedupe_key: `${MONITOR_COLLECT}:${source}`,
      };
}

/** Builds a per-source (or default) monitor.catalog job with isolated dedupe key. */
export function catalogJob(source?: string) {
  return source === undefined
    ? { ...CATALOG_JOB, payload: {} }
    : {
        ...CATALOG_JOB,
        payload: { source },
        dedupe_key: `${MONITOR_CATALOG}:${source}`,
      };
}

export const MONITOR_VIEW_GROUPS = ['telemetry', 'catalog', 'webhooks', 'cron', 'shares'] as const;
export type MonitorViewGroup = (typeof MONITOR_VIEW_GROUPS)[number];

/** Groups built-in and custom security_monitor views into Telemetry, Catalog, Webhooks, Cron or Shares. */
export function monitorViewGroup(view: string): MonitorViewGroup {
  if (
    view === 'catalog_rls_status' ||
    view === 'catalog_definer_functions' ||
    view.startsWith('catalog_')
  ) {
    return 'catalog';
  }
  if (view === 'webhook_receipts' || view.includes('webhook')) return 'webhooks';
  if (view === 'cron_jobs' || view.startsWith('cron_')) return 'cron';
  if (view === 'share_lookup_events' || view.includes('share')) return 'shares';
  return 'telemetry';
}

/** How often a collection may queue the catalog snapshot. */
export const CATALOG_EVERY_MS = 3_600_000;

/** The daily address truncation, one at a time. */
export const TRUNCATE_JOB = Object.freeze({
  kind: ADDRESSES_TRUNCATE,
  payload: {},
  dedupe_key: ADDRESSES_TRUNCATE,
  lease_seconds: 600,
});

type Database = Sql | TransactionSql;
type Signals = ReadonlyMap<string, string>;
const DAY_MS = 86_400_000;

export async function recordedSignals(db: Database, now: Date): Promise<Signals> {
  const rows = await db<{ action: string }[]>`
    with observed as (
      select action,source,outcome,country,ip is not null as network,
        actor_kind in ('user','admin','share_link','api_key') and actor_id is not null as identified
      from events where at >= ${new Date(now.getTime() - PROVIDER_FRESH_MS)} and at <= ${now}
        and source !~ ${PROVIDER_SOURCE_PATTERN.source}
        and action = any(${[...EVENT_ACTIONS]}::text[])
    )
    select action from observed
    union select 'identity:'||action from observed where identified
    union select 'network:'||action from observed where network
    union select 'both:'||action from observed where identified and network
    union select 'region:sign_in' from observed
      where identified and action='sign_in' and country is not null and outcome='success'
    union select 'same_source:role_then_export' from observed where identified and outcome='success'
      group by source having bool_or(action='role_change') and bool_or(action='export')`;
  return new Map(rows.map(({ action }) => [action, 'Recorded application events']));
}

export interface DetectionSource {
  state: 'live' | 'none';
  views: string[];
}

/** The source labels shown to readers exclude external identifiers and log lines. */
export function detectionSource(
  rule: {
    key: string;
    actions: readonly string[];
    document?: { alert: { subject: readonly string[] } };
  },
  recorded: Signals,
  providers: Signals = new Map()
): DetectionSource {
  const subjects = rule.document?.alert.subject ?? [];
  const identity = subjects.includes('identity');
  const network = subjects.includes('network');
  const prefix = identity && network ? 'both:' : identity ? 'identity:' : network ? 'network:' : '';
  const required =
    rule.key === 'role_then_export'
      ? ['same_source:role_then_export']
      : rule.key === 'unfamiliar_region'
        ? ['region:sign_in']
        : rule.actions.map((action) => prefix + action);
  const names = new Set<string>();
  for (const action of required) {
    for (const map of [recorded, providers]) {
      const label = map.get(action);
      if (label !== undefined) names.add(label);
    }
  }
  return { state: names.size ? 'live' : 'none', views: [...names].sort() };
}

const activity = z.object({
  action: z.enum(EVENT_ACTIONS),
  events: z.string().regex(/^[0-9]+$/),
  sources: z.int().positive(),
  latest: z.date(),
  recent: z.boolean(),
});

const stream = activity.omit({ action: true, sources: true }).extend({ service: collectorName });
export const sourcesList = defineCapability({
  name: 'sources.list',
  title: 'Review application activity',
  description:
    'Counts stored application events by action over the last 24 hours. Recent means observed in the last 15 minutes. Includes the latest 25 OpenTelemetry services. Managed feeds are reported separately by providers.list.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: z.object({
    as_of: z.date(),
    items: z.array(activity),
    telemetry: z.array(stream),
    more_telemetry: z.boolean(),
  }),
  async handler(ctx) {
    const now = ctx.now();
    const rows = await ctx.db`
      select action,count(*)::text as events,count(distinct source)::int as sources,max(at) as latest,
        max(at)>=${new Date(now.getTime() - PROVIDER_FRESH_MS)} as recent
      from events where at>=${new Date(now.getTime() - DAY_MS)} and at<=${now}
        and source !~ ${PROVIDER_SOURCE_PATTERN.source}
        and action=any(${[...EVENT_ACTIONS]}::text[])
      group by action order by latest desc,action`;
    const received = await ctx.db`
      select substr(source,6) as service,count(*)::text as events,max(at) as latest,
      max(at)>=${new Date(now.getTime() - PROVIDER_FRESH_MS)} as recent
      from events where at>=${new Date(now.getTime() - DAY_MS)} and at<=${now}
        and source ~ '^otlp[.][a-z0-9][a-z0-9._-]{0,94}$'
      group by source order by latest desc,source limit 26`;
    return {
      as_of: now,
      items: rows.map((row) => activity.parse(row)),
      telemetry: received.slice(0, 25).map((row) => stream.parse(row)),
      more_telemetry: received.length > 25,
    };
  },
});

/** A qualified name as the catalog holds it: `schema.name`. */
const objectNameSchema = z
  .string()
  .regex(/^[A-Za-z0-9_$]+\.[A-Za-z0-9_$]+$/)
  .max(130);

const sourceNameSchema = z.string().regex(/^[A-Za-z0-9._:/@+#~=-]{1,300}$/);

export const sourcesCatalog = defineCapability({
  name: 'sources.catalog',
  title: 'Read the live catalog of the monitored database',
  description:
    "Reads the monitored source's last catalog snapshot: when it ran, how it ended, the " +
    'repository and branch it checks, and its counts. Optionally filter by source name ' +
    '(e.g. monitor-staging or monitor-production). Given schema.name, also returns that ' +
    'object live: its relation (kind, row-level security, client privileges), policies (kind, ' +
    'command, roles, always true, expression hash) and functions (owner rights, EXECUTE). ' +
    'Names come from the monitored database.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    name: objectNameSchema.optional(),
    source: sourceNameSchema.optional(),
  }),
  output: z.object({
    configured: z.boolean(),
    source: z.string().nullable(),
    repo: z.string().nullable(),
    branch: z.string().nullable(),
    taken_at: z.date().nullable(),
    run_at: z.date().nullable(),
    outcome: z.enum(CATALOG_OUTCOMES).nullable(),
    error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
    counts: z.record(z.string(), z.number()),
    /** The named object's live facts as JSON, or null when no name was given or none matched. */
    object: untrustedTextSchema.nullable(),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select source, catalog_repo, catalog_branch, catalog_taken_at, catalog_run_at,
             catalog_outcome, catalog_error_class, catalog_counts, catalog
      from activity_sources
      where configured
        ${input.source === undefined ? db`` : db`and source = ${input.source}`}
      order by updated_at desc limit 1`;
    const row = rows[0];
    if (row === undefined) {
      return {
        configured: false,
        source: null,
        repo: null,
        branch: null,
        taken_at: null,
        run_at: null,
        outcome: null,
        error_class: null,
        counts: {},
        object: null,
      };
    }
    const parsed = z
      .object({
        source: z.string(),
        catalog_repo: z.string().nullable(),
        catalog_branch: z.string().nullable(),
        catalog_taken_at: z.date().nullable(),
        catalog_run_at: z.date().nullable(),
        catalog_outcome: z.enum(CATALOG_OUTCOMES).nullable(),
        catalog_error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
        catalog_counts: z.record(z.string(), z.number()),
        catalog: z.unknown(),
      })
      .parse(row);
    let object: ReturnType<typeof untrustedJson> | null = null;
    const snapshot = catalogSnapshotSchema.safeParse(parsed.catalog);
    if (input.name !== undefined && snapshot.success) {
      const [schema, name] = input.name.split('.') as [string, string];
      const relation = snapshot.data.relations.find((r) => r.schema === schema && r.name === name);
      const policies = snapshot.data.policies.filter(
        (p) => p.schema === schema && p.table === name
      );
      const functions = snapshot.data.functions.filter(
        (f) => f.schema === schema && f.name === name
      );
      if (relation !== undefined || functions.length > 0) {
        object = untrustedJson({ relation: relation ?? null, policies, functions });
      }
    }
    return {
      configured: true,
      source: parsed.source,
      repo: parsed.catalog_repo,
      branch: parsed.catalog_branch,
      taken_at: parsed.catalog_taken_at,
      run_at: parsed.catalog_run_at,
      outcome: parsed.catalog_outcome,
      error_class: parsed.catalog_error_class,
      counts: parsed.catalog_counts,
      object,
    };
  },
});

const monitorViewStatusSchema = z.object({
  view: monitorViewNameSchema,
  group: z.enum(MONITOR_VIEW_GROUPS),
  last_collected_at: z.date().nullable(),
  rows_read_last: z.int(),
  rows_read_total: z.string().regex(/^[0-9]+$/),
  watermark_at: z.date().nullable(),
  lag_seconds: z.int().nullable(),
  missing: z.boolean(),
  error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
  initialised: z.boolean(),
});

const monitorSourceStatusSchema = z.object({
  source: sourceNameSchema,
  label: z.enum(MONITOR_SOURCE_LABELS).nullable(),
  configured: z.boolean(),
  last_run_at: z.date().nullable(),
  last_outcome: z.enum(COLLECTION_OUTCOMES).nullable(),
  last_error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
  tls: z.enum(SOURCE_TLS).nullable(),
  catalog_repo: z.string().nullable(),
  catalog_branch: z.string().nullable(),
  catalog_taken_at: z.date().nullable(),
  catalog_run_at: z.date().nullable(),
  catalog_outcome: z.enum(CATALOG_OUTCOMES).nullable(),
  catalog_error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
  catalog_counts: z.record(z.string(), z.number()),
  updated_at: z.date(),
  views: z.array(monitorViewStatusSchema),
});

const activitySourceStatusRow = z.object({
  source: sourceNameSchema,
  label: z.enum(MONITOR_SOURCE_LABELS).nullable(),
  configured: z.boolean(),
  last_run_at: z.date().nullable(),
  last_outcome: z.enum(COLLECTION_OUTCOMES).nullable(),
  last_error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
  tls: z.enum(SOURCE_TLS).nullable(),
  catalog_repo: z.string().nullable(),
  catalog_branch: z.string().nullable(),
  catalog_taken_at: z.date().nullable(),
  catalog_run_at: z.date().nullable(),
  catalog_outcome: z.enum(CATALOG_OUTCOMES).nullable(),
  catalog_error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
  catalog_counts: z.record(z.string(), z.unknown()),
  updated_at: z.date(),
});

const activityViewRow = z.object({
  source: sourceNameSchema,
  view: monitorViewNameSchema,
  last_collected_at: z.date().nullable(),
  rows_read_last: z.int(),
  rows_read_total: z.string().regex(/^[0-9]+$/),
  watermark_at: z.date().nullable(),
  lag_seconds: z.int().nullable(),
  missing: z.boolean(),
  error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
  initialised: z.boolean(),
});

export const sourcesMonitor = defineCapability({
  name: 'sources.monitor',
  title: 'List monitored database sources and views',
  description:
    'Lists all configured and historical PostgreSQL monitor collector sources (such as monitor-staging and monitor-production) together with catalog status and collection health across all core and custom security_monitor views grouped into Telemetry, Catalog, Webhooks, Cron and Shares.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    configured_only: z.boolean().optional(),
  }),
  output: z.object({
    as_of: z.date(),
    sources: z.array(monitorSourceStatusSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const sourceRows = (
      await db`
        select source, label, configured, last_run_at, last_outcome, last_error_class, tls,
               catalog_repo, catalog_branch, catalog_taken_at, catalog_run_at, catalog_outcome,
               catalog_error_class, catalog_counts, updated_at
        from activity_sources
        where true
          ${input.configured_only === true ? db`and configured` : db``}
        order by configured desc, source collate "C"`
    ).map((row) => activitySourceStatusRow.parse(row));

    const sourceNames = sourceRows.map((row) => row.source);
    const viewRows =
      sourceNames.length === 0
        ? []
        : (
            await db`
              select source, view, last_collected_at, rows_read_last, rows_read_total::text as rows_read_total,
                     watermark_at, lag_seconds, missing, error_class, initialised
              from activity_views
              where source = any(${sourceNames}::text[])`
          ).map((row) => activityViewRow.parse(row));

    const bySource = new Map<string, Map<string, z.output<typeof activityViewRow>>>();
    for (const v of viewRows) {
      const map = bySource.get(v.source) ?? new Map<string, z.output<typeof activityViewRow>>();
      map.set(v.view, v);
      bySource.set(v.source, map);
    }

    const coreSet = new Set<string>(MONITOR_VIEWS);
    return {
      as_of: now,
      sources: sourceRows.map((src) => {
        const viewMap = bySource.get(src.source);
        const extraViewNames = viewMap
          ? [...viewMap.keys()].filter((name) => !coreSet.has(name)).sort()
          : [];
        const allViews = [...MONITOR_VIEWS, ...extraViewNames];
        const numericCounts: Record<string, number> = {};
        for (const [k, v] of Object.entries(src.catalog_counts)) {
          if (typeof v === 'number' && Number.isFinite(v)) numericCounts[k] = v;
        }
        return monitorSourceStatusSchema.parse({
          ...src,
          catalog_counts: numericCounts,
          views: allViews.map((view) => {
            const observed = viewMap?.get(view);
            return {
              view,
              group: monitorViewGroup(view),
              last_collected_at: observed?.last_collected_at ?? null,
              rows_read_last: observed?.rows_read_last ?? 0,
              rows_read_total: observed?.rows_read_total ?? '0',
              watermark_at: observed?.watermark_at ?? null,
              lag_seconds: observed?.lag_seconds ?? null,
              missing: observed?.missing ?? false,
              error_class: observed?.error_class ?? null,
              initialised: observed?.initialised ?? false,
            };
          }),
        });
      }),
    };
  },
});

export const sourcesCapabilities = [sourcesList, sourcesMonitor] as const;
