// The jobs of the PostgreSQL monitor collector: monitor.collect (every five minutes per configured
// source when the engine is on, and on demand through scans.launch kind activity), monitor.catalog
// (after a collection at most once an hour per source, and on demand through scans.launch kind
// catalog) and events.truncate_addresses (daily). Supports both single-source and multi-env
// (monitor-staging + monitor-production) configurations concurrently via `{ source?: string }`.

import {
  CATALOG_EVERY_MS,
  CATALOG_JOB,
  MONITOR_CATALOG,
  catalogJob,
  collectJob,
  enqueueScanJob,
} from '@panoptes/capabilities';
import type { MonitorConfig } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import {
  type CatalogOptions,
  type CatalogTie,
  type ChainRecomputer,
  runCatalog,
} from './catalog.js';
import { type CollectOptions, collectMonitor } from './collect.js';
import { type MonitorSettings, tlsOf } from './settings.js';
import { truncateAddresses } from './truncate.js';

const sourcePayloadSchema = z.object({
  source: z.string().min(1).max(300).optional(),
});

function isSettingsList(
  input: MonitorSettings | readonly MonitorSettings[]
): input is readonly MonitorSettings[] {
  return Array.isArray(input);
}

function normalizeSources(
  input: MonitorSettings | readonly MonitorSettings[]
): readonly MonitorSettings[] {
  return isSettingsList(input) ? input : [input];
}

function unconfiguredFallback(): MonitorSettings {
  return { configured: false, label: null, source: 'monitor' };
}

/**
 * Atomically reconciles `activity_sources.configured` for all configured monitor sources
 * (marking omitted sources `configured = false` while keeping every active environment
 * `configured = true` without clobbering siblings).
 */
export async function recordConfiguredSources(
  db: Sql,
  sources: readonly MonitorSettings[],
  now: Date
): Promise<void> {
  const active = sources.filter((entry) => entry.configured);
  const activeNames = active.map((entry) => entry.source);
  await db.begin(async (tx) => {
    if (activeNames.length === 0) {
      await tx`
        update activity_sources set configured = false, updated_at = ${now}
        where configured`;
      return;
    }
    await tx`
      update activity_sources set configured = false, updated_at = ${now}
      where configured and not (source = any(${activeNames}::text[]))`;
    for (const entry of active) {
      const error = 'error' in entry ? entry.error : null;
      const tls = 'connection' in entry ? tlsOf(entry.connection) : null;
      await tx`
        insert into activity_sources (source, label, configured, last_error_class, tls, updated_at)
        values (${entry.source}, ${entry.label}, true, ${error}, ${tls}, ${now})
        on conflict (source) do update set
          label = excluded.label,
          configured = true,
          last_error_class = coalesce(excluded.last_error_class, activity_sources.last_error_class),
          tls = excluded.tls,
          updated_at = excluded.updated_at`;
    }
  });
}

/**
 * Queues the catalog snapshot unless one was queued in the last hour (or is queued or running)
 * for `source` (or globally when `source` is omitted). Returns whether it was queued.
 */
export async function queueCatalog(db: Sql, now: Date, source?: string): Promise<boolean> {
  const since = new Date(now.getTime() - CATALOG_EVERY_MS);
  const recent =
    source === undefined
      ? await db<{ n: number }[]>`
          select count(*)::int as n from scan_jobs
          where kind = ${MONITOR_CATALOG} and created_at > ${since}`
      : await db<{ n: number }[]>`
          select count(*)::int as n from scan_jobs
          where kind = ${MONITOR_CATALOG}
            and payload ->> 'source' = ${source}
            and created_at > ${since}`;
  if ((recent[0]?.n ?? 0) > 0) return false;
  const call = { db, actor: { kind: 'system' as const }, now };
  const job = source === undefined ? { ...CATALOG_JOB, payload: {} } : catalogJob(source);
  return !(await enqueueScanJob(call, job)).deduplicated;
}

/**
 * monitor.collect: reads the named (or sole configured) monitor source, then queues its
 * catalog snapshot. When multiple sources are configured and a job has no `source` payload
 * (e.g. manual `scans.launch` kind `activity`), fans out per-source jobs with isolated dedupe keys.
 */
export function monitorCollect(
  settings: MonitorSettings | readonly MonitorSettings[],
  now: () => Date = () => new Date(),
  options: {
    collect?: (opts: CollectOptions) => ReturnType<typeof collectMonitor>;
    monitorConfig?: MonitorConfig;
  } = {}
): JobHandler {
  const all = normalizeSources(settings);
  const configured = all.filter((entry) => entry.configured);
  const configuredNames = configured.map((entry) => entry.source);
  const runCollect = options.collect ?? collectMonitor;

  return async (job, ctx) => {
    const payload = readPayload(job.payload.text, sourcePayloadSchema);
    if (payload.source !== undefined) {
      const target = configured.find((entry) => entry.source === payload.source);
      if (target === undefined) {
        return {
          not_run: 1,
          not_run_reason: `monitor source ${payload.source} is not configured`,
        };
      }
      const collectOpts: CollectOptions = {
        db: ctx.db,
        settings: target,
        now,
        signal: ctx.signal,
        heartbeat: ctx.heartbeat,
        configuredSources: configuredNames,
        ...(options.monitorConfig === undefined ? {} : { monitorConfig: options.monitorConfig }),
      };
      const result = await runCollect(collectOpts);
      if (result.not_run === undefined) await queueCatalog(ctx.db, now(), target.source);
      return result;
    }

    if (configured.length > 1) {
      const at = now();
      let queued = 0;
      for (const entry of configured) {
        const res = await enqueueScanJob(
          { db: ctx.db, actor: { kind: 'system' }, now: at },
          collectJob(entry.source)
        );
        if (!res.deduplicated) queued += 1;
      }
      return { fanned_out: configured.length, queued };
    }

    const single = configured[0] ?? all[0] ?? unconfiguredFallback();
    const collectOpts: CollectOptions = {
      db: ctx.db,
      settings: single,
      now,
      signal: ctx.signal,
      heartbeat: ctx.heartbeat,
      ...(configuredNames.length > 0 ? { configuredSources: configuredNames } : {}),
      ...(options.monitorConfig === undefined ? {} : { monitorConfig: options.monitorConfig }),
    };
    const result = await runCollect(collectOpts);
    // A collection that reached the source: the structure is read after it, at most hourly.
    if (result.not_run === undefined) {
      await queueCatalog(ctx.db, now(), configured.length === 1 ? single.source : undefined);
    }
    return result;
  };
}

function isTieMap(
  ties: CatalogTie | null | ReadonlyMap<string, CatalogTie | null>
): ties is ReadonlyMap<string, CatalogTie | null> {
  return ties !== null && 'get' in ties && typeof ties.get === 'function';
}

function tieFor(
  ties: CatalogTie | null | ReadonlyMap<string, CatalogTie | null>,
  source: string
): CatalogTie | null {
  if (isTieMap(ties)) return ties.get(source) ?? null;
  return ties;
}

/**
 * monitor.catalog: reads the structure of the named (or sole configured) monitor source and
 * checks its tied branch against it. Fans out per-source jobs when multiple sources are configured
 * and the job carries no `source` payload.
 */
export function monitorCatalog(
  settings: MonitorSettings | readonly MonitorSettings[],
  tie: CatalogTie | null | ReadonlyMap<string, CatalogTie | null>,
  options: {
    now?: () => Date;
    recomputeChains?: ChainRecomputer;
    catalog?: (opts: CatalogOptions) => ReturnType<typeof runCatalog>;
  } = {}
): JobHandler {
  const now = options.now ?? (() => new Date());
  const all = normalizeSources(settings);
  const configured = all.filter((entry) => entry.configured);
  const configuredNames = configured.map((entry) => entry.source);
  const execCatalog = options.catalog ?? runCatalog;

  return async (job, ctx) => {
    const payload = readPayload(job.payload.text, sourcePayloadSchema);
    if (payload.source !== undefined) {
      const target = configured.find((entry) => entry.source === payload.source);
      if (target === undefined) {
        return {
          outcome: 'not_run',
          error_class: 'not_configured',
          counts: {},
          checked: false,
          chains: null,
          drift: null,
        };
      }
      const catalogOpts: CatalogOptions = {
        db: ctx.db,
        settings: target,
        tie: tieFor(tie, target.source),
        now,
        signal: ctx.signal,
        configuredSources: configuredNames,
        ...(options.recomputeChains === undefined
          ? {}
          : { recomputeChains: options.recomputeChains }),
      };
      return execCatalog(catalogOpts);
    }

    if (configured.length > 1) {
      const at = now();
      let queued = 0;
      for (const entry of configured) {
        const res = await enqueueScanJob(
          { db: ctx.db, actor: { kind: 'system' }, now: at },
          catalogJob(entry.source)
        );
        if (!res.deduplicated) queued += 1;
      }
      return { outcome: 'read', fanned_out: configured.length, queued };
    }

    const single = configured[0] ?? all[0] ?? unconfiguredFallback();
    const catalogOpts: CatalogOptions = {
      db: ctx.db,
      settings: single,
      tie: tieFor(tie, single.source),
      now,
      signal: ctx.signal,
      ...(configuredNames.length > 0 ? { configuredSources: configuredNames } : {}),
      ...(options.recomputeChains === undefined
        ? {}
        : { recomputeChains: options.recomputeChains }),
    };
    return execCatalog(catalogOpts);
  };
}

/** events.truncate_addresses: cuts addresses older than 30 days to their network. */
export function addressesTruncate(now: () => Date = () => new Date()): JobHandler {
  return async (_job, ctx) => truncateAddresses(ctx.db, now(), ctx.signal);
}
