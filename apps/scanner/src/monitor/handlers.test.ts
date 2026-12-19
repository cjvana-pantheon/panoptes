// Multi-environment monitor.collect and monitor.catalog job handlers: per-source routing,
// isolated dedupe keys, fan-out when no source is named, configuredSources forwarding, and
// atomic startup reconciliation without clobbering sibling environments.

import { type Job, jobFromRow } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { JobContext } from '../loop.js';
import type { CatalogOptions, CatalogTie } from './catalog.js';
import type { CollectOptions } from './collect.js';
import {
  monitorCatalog,
  monitorCollect,
  queueCatalog,
  recordConfiguredSources,
} from './handlers.js';
import type { MonitorSettings } from './settings.js';

const NOW = new Date('2026-12-19T08:00:00.000Z');

const STAGING: MonitorSettings = {
  configured: true,
  label: 'staging',
  source: 'monitor-staging',
  connection: {
    host: '127.0.0.1',
    port: 5432,
    database: 'staging',
    username: 'monitor',
    password: 'pw-staging',
    ssl: false,
    ca: null,
  },
};

const PRODUCTION: MonitorSettings = {
  configured: true,
  label: 'production',
  source: 'monitor-production',
  connection: {
    host: '127.0.0.1',
    port: 5433,
    database: 'production',
    username: 'monitor',
    password: 'pw-prod',
    ssl: false,
    ca: null,
  },
};

function jobOf(kind: string, payload: Record<string, unknown> = {}): Job {
  return jobFromRow({
    id: '00000000-0000-4000-8000-0000000000e5',
    kind,
    payload,
    state: 'claimed',
    priority: 20,
    run_after: NOW,
    attempts: 1,
    max_attempts: 1,
    lease_seconds: 600,
    claimed_by: null,
    claimed_at: NOW,
    heartbeat_at: NOW,
    result: null,
    error: null,
    dedupe_key: null,
    created_at: NOW,
    finished_at: null,
  });
}

function ctxFor(db: JobContext['db']): JobContext {
  return {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
}

describe('multi-env monitor handlers', () => {
  it('reconciles activity_sources.configured atomically across staging and production without clobbering', () =>
    withRuntimeTestDb(async (db) => {
      await db`
        insert into activity_sources (source, label, configured, updated_at)
        values ('monitor', null, true, ${NOW})`;

      await recordConfiguredSources(db, [STAGING, PRODUCTION], NOW);
      const rows = await db<{ source: string; label: string | null; configured: boolean }[]>`
        select source, label, configured from activity_sources order by source`;
      expect(rows).toEqual([
        { source: 'monitor', label: null, configured: false },
        { source: 'monitor-production', label: 'production', configured: true },
        { source: 'monitor-staging', label: 'staging', configured: true },
      ]);
    }));

  it('routes monitor.collect and monitor.catalog by payload.source, forwards configuredSources, and uses per-source dedupe keys', () =>
    withRuntimeTestDb(async (db) => {
      const collected: { source: string; configuredSources: readonly string[] | undefined }[] = [];
      const collectHandler = monitorCollect([STAGING, PRODUCTION], () => NOW, {
        collect: (opts: CollectOptions & { configuredSources?: readonly string[] }) => {
          collected.push({
            source: opts.settings.source,
            configuredSources: opts.configuredSources,
          });
          return Promise.resolve({ views_read: 25 });
        },
      });

      // Named staging collection runs staging and queues monitor.catalog:monitor-staging.
      await collectHandler(jobOf('monitor.collect', { source: 'monitor-staging' }), ctxFor(db));
      // Named production collection runs production and queues monitor.catalog:monitor-production independently.
      await collectHandler(jobOf('monitor.collect', { source: 'monitor-production' }), ctxFor(db));

      expect(collected).toEqual([
        {
          source: 'monitor-staging',
          configuredSources: ['monitor-staging', 'monitor-production'],
        },
        {
          source: 'monitor-production',
          configuredSources: ['monitor-staging', 'monitor-production'],
        },
      ]);

      const catJobs = await db<{ dedupe_key: string; source: string | null }[]>`
        select dedupe_key, payload ->> 'source' as source
        from scan_jobs where kind = 'monitor.catalog' order by dedupe_key`;
      expect(catJobs).toEqual([
        { dedupe_key: 'monitor.catalog:monitor-production', source: 'monitor-production' },
        { dedupe_key: 'monitor.catalog:monitor-staging', source: 'monitor-staging' },
      ]);

      // Repeating queueCatalog within the hour for staging is suppressed independently of other sources.
      expect(await queueCatalog(db, NOW, 'monitor-staging')).toBe(false);

      // Empty payload with 2 configured sources fans out per-source collect jobs with isolated dedupe keys.
      const fanOut = await collectHandler(jobOf('monitor.collect', {}), ctxFor(db));
      expect(fanOut).toEqual({ fanned_out: 2, queued: 2 });
      const collectJobs = await db<{ dedupe_key: string; source: string | null }[]>`
        select dedupe_key, payload ->> 'source' as source
        from scan_jobs where kind = 'monitor.collect' order by dedupe_key`;
      expect(collectJobs).toEqual([
        { dedupe_key: 'monitor.collect:monitor-production', source: 'monitor-production' },
        { dedupe_key: 'monitor.collect:monitor-staging', source: 'monitor-staging' },
      ]);

      // Catalog handler routes to each source's exact repo@branch tie and forwards configuredSources.
      const ties = new Map<string, CatalogTie | null>([
        ['monitor-staging', { repo: 'acme/app', branch: 'staging' }],
        ['monitor-production', { repo: 'acme/app', branch: 'main' }],
      ]);
      const catCalls: {
        source: string;
        tie: CatalogTie | null;
        configuredSources: readonly string[] | undefined;
      }[] = [];
      const catalogHandler = monitorCatalog([STAGING, PRODUCTION], ties, {
        now: () => NOW,
        catalog: (opts: CatalogOptions & { configuredSources?: readonly string[] }) => {
          catCalls.push({
            source: opts.settings.source,
            tie: opts.tie,
            configuredSources: opts.configuredSources,
          });
          return Promise.resolve({
            outcome: 'read',
            error_class: null,
            counts: {},
            checked: true,
            chains: null,
            drift: null,
          });
        },
      });
      await catalogHandler(jobOf('monitor.catalog', { source: 'monitor-staging' }), ctxFor(db));
      await catalogHandler(jobOf('monitor.catalog', { source: 'monitor-production' }), ctxFor(db));
      expect(catCalls).toEqual([
        {
          source: 'monitor-staging',
          tie: { repo: 'acme/app', branch: 'staging' },
          configuredSources: ['monitor-staging', 'monitor-production'],
        },
        {
          source: 'monitor-production',
          tie: { repo: 'acme/app', branch: 'main' },
          configuredSources: ['monitor-staging', 'monitor-production'],
        },
      ]);
    }));
});
