// The `intel.refresh` job: pulls CISA KEV (with mirror fallback), EPSS scores, optional public
// exploit marks and runtime end-of-life cycles, then queues `intel.match` for every enabled
// watched repository so updated signals reach findings.

import { EXPLOIT_SOURCES, type ExploitSource } from '@panoptes/core';
import { type QueueCall, enqueueScanJob, matchJob } from '@panoptes/capabilities';
import { z } from 'zod';
import type { JobHandler } from '../loop.js';
import { refreshEol } from './eol.js';
import { refreshExploits } from './exploits.js';
import {
  CVE_PATTERN,
  type Fetch,
  type FeedUrls,
  type KevEntry,
  type KevSource,
  epssScores,
  kevCatalogWithFallback,
} from './feeds.js';

export interface RefreshConfig {
  feeds: FeedUrls;
  /** endoflife.date product API base; omitted, runtime end-of-life dates are not read. */
  eolUrl?: string;
  /** Open exploit collections; omitted or off, none is read and existing marks stay. */
  exploits?: { on: boolean; urls: Readonly<Record<ExploitSource, string>> };
  fetch?: Fetch;
  now?: () => Date;
}

export function intelRefresh(config: RefreshConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  const fetcher = config.fetch ?? fetch;
  return async (_job, ctx) => {
    let kev: KevEntry[] | null = null;
    let kevSource: KevSource = 'none';
    try {
      const pulled = await kevCatalogWithFallback(fetcher, config.feeds, ctx.signal);
      if (pulled.entries.length > 0) {
        kev = pulled.entries;
        kevSource = pulled.source;
      }
    } catch (error) {
      if (ctx.signal.aborted) throw error;
    }
    const at = now();
    if (kev !== null && kev.length > 0) {
      const entries = kev;
      await ctx.db.begin(async (tx) => {
        const listed = entries.map((entry) => ({
          cve: entry.cve,
          added: entry.addedAt?.toISOString() ?? null,
          ransomware: entry.ransomware,
        }));
        await tx`
          update intel_signals set kev = false, kev_added_at = null, kev_ransomware = null,
                                   updated_at = ${at}
          where kev and cve <> all(${entries.map((entry) => entry.cve)}::text[])`;
        await tx`
          insert into intel_signals (cve, kev, kev_added_at, kev_ransomware, updated_at)
          select x.cve, true, x.added::timestamptz, x.ransomware, ${at}
          from jsonb_to_recordset(${tx.json(listed)}::jsonb)
            as x(cve text, added text, ransomware boolean)
          on conflict (cve) do update set
            kev = true,
            kev_added_at = excluded.kev_added_at,
            kev_ransomware = excluded.kev_ransomware,
            updated_at = excluded.updated_at`;
      });
    }
    await ctx.heartbeat();

    const named = await ctx.db`
      select distinct jsonb_array_elements_text(identifiers) as cve
      from intel_items where review_state <> 'ignored'`;
    const cves = named
      .map((row) => z.object({ cve: z.string() }).parse(row).cve)
      .filter((cve) => CVE_PATTERN.test(cve))
      .sort();
    const counter = { requests: 0 };
    let scores: Awaited<ReturnType<typeof epssScores>> = [];
    let epssFailed = 0;
    try {
      scores = await epssScores(fetcher, config.feeds.epss, cves, ctx.signal, counter);
    } catch (error) {
      if (ctx.signal.aborted) throw error;
      epssFailed = 1;
    }
    const written = scores.map((score) => ({
      cve: score.cve,
      epss: score.epss,
      percentile: score.percentile,
      at: score.at?.toISOString() ?? null,
    }));
    await ctx.db.begin(async (tx) => {
      if (written.length > 0) {
        await tx`
          insert into intel_signals (cve, epss, epss_percentile, epss_at, updated_at)
          select x.cve, x.epss, x.percentile, x.at::timestamptz, ${at}
          from jsonb_to_recordset(${tx.json(written)}::jsonb)
            as x(cve text, epss double precision, percentile double precision, at text)
          on conflict (cve) do update set
            epss = excluded.epss,
            epss_percentile = excluded.epss_percentile,
            epss_at = excluded.epss_at,
            updated_at = excluded.updated_at`;
      }
      await tx`
        update intel_items t set
          exploited = exists (
            select 1 from intel_signals s
            where s.kev and s.cve in (select jsonb_array_elements_text(t.identifiers))),
          exploit_available = exists (
            select 1 from intel_signals s
            where (s.kev or cardinality(s.exploit_sources) > 0)
              and s.cve in (select jsonb_array_elements_text(t.identifiers)))`;
    });

    const exploits: Record<string, string | number> = {};
    if (config.exploits?.on === true) {
      const outcomes = await refreshExploits({
        db: ctx.db,
        fetcher: (url, init) => fetcher(url, init),
        urls: config.exploits.urls,
        named: cves,
        now: at,
        signal: ctx.signal,
      });
      for (const source of EXPLOIT_SOURCES) {
        const outcome = outcomes[source];
        exploits[`exploit_${source}`] =
          outcome.outcome === 'ok' ? 'ok' : `not_run:${outcome.class}`;
        if (outcome.outcome === 'ok') exploits[`exploit_${source}_cves`] = outcome.cves;
      }
      await ctx.db`
        update intel_items t set exploit_available = exists (
          select 1 from intel_signals s
          where (s.kev or cardinality(s.exploit_sources) > 0)
            and s.cve in (select jsonb_array_elements_text(t.identifiers)))`;
      await ctx.heartbeat();
    }

    const eol =
      config.eolUrl === undefined
        ? {}
        : await refreshEol(ctx.db, fetcher, config.eolUrl, ctx.signal, now());

    const repos = await ctx.db`select name from repos where enabled order by name collate "C"`;
    const call: QueueCall = { db: ctx.db, actor: { kind: 'system' }, now: now() };
    for (const row of repos) {
      await enqueueScanJob(call, matchJob(z.object({ name: z.string() }).parse(row).name));
    }
    return {
      kev_cves: kev?.length ?? 0,
      kev_failed: kev === null ? 1 : 0,
      kev_mirror: kevSource === 'mirror' ? 1 : 0,
      kev_source: kevSource,
      epss_scores: scores.length,
      ...(epssFailed === 1 ? { epss_failed: 1 } : {}),
      ...exploits,
      ...eol,
      matches_queued: repos.length,
    };
  };
}
