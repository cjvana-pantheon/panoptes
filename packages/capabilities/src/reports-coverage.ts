// Only report evidence we actually have. Counts describe the selected families and their
// explicit inputs. An empty database, disconnected source or disabled rule cannot be a pass.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  CHAIN_KINDS,
  CHAIN_LIVE_STATES,
  COMPLIANCE_FRAMEWORKS,
  DESKTOP_FEED_STATUSES,
  MONITOR_VIEWS,
  FINDING_SOURCES,
  type FindingSource,
  PROVIDER_FRESH_MS,
  PROVIDER_NAMES,
  type PostureRecord,
  SEVERITIES,
  type Severity,
  providerFeedRow,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { complianceScorecardGet } from './compliance-v2.js';
import type { HandlerCtx } from './define.js';
import { allDetections, ruleDirectory } from './detect/registry.js';
import { knownListNames } from './detect/store.js';
import { providerSignals, providerStateOf } from './providers.js';
import { detectionSource, recordedSignals, sourcesList } from './sources.js';

type Coverage = PostureRecord['coverage'][number];
type Status = Coverage['status'];
type Detection = PostureRecord['detections'][number];

export async function detectionRows(
  ctx: HandlerCtx,
  since: Date,
  until: Date
): Promise<Detection[]> {
  const stored = await ctx.db<
    {
      key: string;
      enabled: boolean;
      replay_passed: boolean | null;
      last_run_at: Date | null;
      alerts: number;
    }[]
  >`
    select d.key,d.enabled,d.last_replay_passed as replay_passed,d.last_run_at,
      count(a.id)::int as alerts
    from detections d left join alerts a on a.detection_id=d.id and a.at between ${since} and ${until}
    group by d.id`;
  const rules = await allDetections(ctx.db, await knownListNames(ctx.db));
  // Reuse exactly the activity and provider signals used by the scheduler.
  const live = await recordedSignals(ctx.db, until);
  const providers = await providerSignals(ctx.db, until);
  const feeds = new Map(
    rules.map((rule) => [rule.key, detectionSource(rule, live, providers).state === 'live'])
  );
  const history = new Map(stored.map((row) => [row.key, row]));
  return [...new Set([...feeds.keys(), ...history.keys()])].sort().map((key) => {
    const row = history.get(key);
    return {
      key: untrusted(key),
      enabled: row?.enabled ?? false,
      usable: feeds.has(key),
      fed: feeds.get(key) ?? false,
      replay_passed: row?.replay_passed ?? null,
      last_run_at: row?.last_run_at ?? null,
      alerts: row?.alerts ?? 0,
    };
  });
}

async function activity(ctx: HandlerCtx): Promise<Coverage[]> {
  const { items } = await sourcesList.handler(ctx, {});
  if (!items.length) {
    return [
      {
        family: 'Activity',
        subject: untrusted('Application'),
        status: 'Missing',
        detail: 'No recognized application events in the past 24 hours.',
        at: null,
      },
    ];
  }
  return items.map(({ action, events, sources, latest, recent }) => ({
    family: 'Activity',
    subject: untrusted(action),
    status: recent ? 'Current' : 'Stale',
    at: latest,
    detail: `${events} event${events === '1' ? '' : 's'} from ${sources} source${sources === 1 ? '' : 's'} in the past 24 hours.`,
  }));
}

async function providers(ctx: HandlerCtx): Promise<Coverage[]> {
  const feeds = (await ctx.db`select * from provider_feeds where current_scope`).map((r) =>
    providerFeedRow.parse(r)
  );
  const status = {
    current: 'Current',
    delayed: 'Stale',
    stale: 'Stale',
    pending: 'Missing',
    off: 'Disabled',
    failed: 'Failed',
  } as const;
  const result: Coverage[] = [];
  for (const provider of PROVIDER_NAMES) {
    const counts = new Map<Status, { n: number; at: Date | null }>();
    for (const feed of feeds) {
      if (feed.provider !== provider) continue;
      const label = status[providerStateOf(feed, ctx.now())];
      const current = counts.get(label);
      const at = feed.collected_through;
      counts.set(label, {
        n: (current?.n ?? 0) + 1,
        at:
          current === undefined
            ? at
            : at === null || current.at === null
              ? null
              : new Date(Math.min(current.at.getTime(), at.getTime())),
      });
    }
    // Optional provider feeds appear once configured instead of reporting missing by default.
    if (
      counts.size === 0 &&
      provider !== 'github' &&
      provider !== 'netlify' &&
      provider !== 'supabase' &&
      provider !== 'cloudflare' &&
      provider !== 'stripe'
    )
      continue;
    const subject = untrusted(provider);
    if (counts.size === 0)
      result.push({
        family: 'Provider',
        subject,
        status: 'Missing',
        detail: 'No feed in the current configuration.',
        at: null,
      });
    for (const [label, { n, at }] of [...counts].sort(([a], [b]) => a.localeCompare(b)))
      result.push({
        family: 'Provider',
        subject,
        status: label,
        at,
        detail: `${n} feed${n === 1 ? '' : 's'}${label === 'Missing' ? ' awaiting an initial read' : ''}.`,
      });
  }
  return result;
}

export async function coverageRows(ctx: HandlerCtx): Promise<Coverage[]> {
  const assets = await ctx.db<{ kind: string; n: number; at: Date }[]>`
    select kind, count(*)::int as n, max(last_seen_at) as at from assets
    where retired_at is null group by kind order by kind`;
  const inventory: Coverage[] = assets.map((row) => ({
    family: 'Inventory',
    subject: untrusted(row.kind),
    status: 'Recorded',
    at: row.at,
    detail: `${row.n} active asset${row.n === 1 ? '' : 's'}.`,
  }));
  if (!assets.length)
    inventory.push({
      family: 'Inventory',
      subject: untrusted('Assets'),
      status: 'Missing',
      at: null,
      detail: 'No active inventory.',
    });
  const imports = await ctx.db<
    {
      repository: string;
      workspace: string;
      branch: string;
      format: string;
      count: number;
      skipped: number;
      duplicates: number;
      created_at: Date;
    }[]
  >`
    select repository, workspace, branch, format, count, skipped, duplicates, created_at
    from intake_reports order by created_at desc, id desc limit 20`;
  const receipts: Coverage[] = imports.map((row) => ({
    family: 'Import',
    subject: untrusted(`${row.repository} / ${row.workspace} (${row.branch})`),
    at: row.created_at,
    status: row.skipped ? 'Partial' : 'Recorded',
    detail: `${row.format} with ${row.count} record${row.count === 1 ? '' : 's'}, ${row.duplicates} duplicate${row.duplicates === 1 ? '' : 's'} and ${row.skipped} skipped.`,
  }));
  if (!imports.length)
    receipts.push({
      family: 'Import',
      subject: untrusted('CI reports'),
      status: 'Missing',
      at: null,
      detail: 'No CI report imported.',
    });
  return [...inventory, ...receipts, ...(await activity(ctx)), ...(await providers(ctx))];
}

const mapping = z.object({
  frameworks: z.array(
    z.object({
      name: z.string(),
      url: z.url(),
      controls: z.array(z.object({ id: z.string(), title: z.string() })),
    })
  ),
  mappings: z.array(
    z.object({
      ids: z.array(z.string()).nonempty(),
      family: z.enum(['inventory', 'remediation', 'retention', 'monitoring', 'cases']),
      sources: z.array(z.enum(FINDING_SOURCES)),
      rules: z.array(z.string()),
    })
  ),
});

export function frameworkMapping() {
  const filename = path.resolve(ruleDirectory('detections'), '../frameworks/nist.json');
  return mapping.parse(JSON.parse(readFileSync(filename, 'utf8')));
}

// Counts for mapped families may overlap across frameworks. A null count means there is no
// finding-producing check for this control. Inventory and retention are supporting evidence.
export function controlRows(
  bySource: ReadonlyMap<FindingSource, number>,
  cases: number,
  detections: Detection[],
  coverage: Coverage[],
  retention: PostureRecord['retention']
): PostureRecord['controls'] {
  const data = frameworkMapping();
  return data.frameworks.flatMap((framework) =>
    framework.controls.map((control) => {
      const row = { framework: framework.name, ...control };
      const map = data.mappings.find((m) => m.ids.includes(control.id));
      if (!map) return { ...row, checks: [], evidence: 'No check here', open: null };
      const open = map.sources.reduce((n, source) => n + (bySource.get(source) ?? 0), 0);
      switch (map.family) {
        case 'inventory': {
          const types = coverage.filter(
            (r) => r.family === 'Inventory' && r.status === 'Recorded'
          ).length;
          return {
            ...row,
            checks: ['Asset inventory'],
            open: null,
            evidence:
              types === 0
                ? 'No active inventory.'
                : `${types} asset type${types === 1 ? '' : 's'} recorded.`,
          };
        }
        case 'remediation':
          return {
            ...row,
            checks: map.sources,
            open,
            evidence: 'Open findings across the listed sources.',
          };
        case 'monitoring': {
          const fed = detections.filter(
            (d) => map.rules.includes(d.key.text) && d.enabled && d.fed && d.usable
          ).length;
          return {
            ...row,
            checks: [...map.sources, ...map.rules],
            open,
            evidence: `${fed} of ${map.rules.length} listed rules enabled with current input. Count includes all detection findings.`,
          };
        }
        case 'retention':
          return {
            ...row,
            checks: ['Activity retention'],
            open: null,
            evidence: !retention.last_run
              ? 'No cleanup recorded.'
              : retention.last_run.complete
                ? 'Most recent cleanup completed.'
                : 'Cleanup in progress.',
          };
        case 'cases':
          return {
            ...row,
            checks: ['Case review'],
            open: null,
            evidence: `${cases} open case${cases === 1 ? '' : 's'}.`,
          };
      }
    })
  );
}

const DAY_MS = 86_400_000;
const TOP_CHAINS_LIMIT = 5;
const DESKTOP_FEEDS_LIMIT = 50;
const ACTIVITY_SOURCES_LIMIT = 10;
const count = z.int().nonnegative();

const ageBucketsSchema = z.object({
  le_7d: count,
  d8_to_30d: count,
  gt_30d: count,
});

const severityCountsSchema = z.object({
  critical: count,
  high: count,
  medium: count,
  low: count,
  info: count,
});

export function executiveDigestSectionsSchema<T>(time: z.ZodType<T>) {
  return z.object({
    kev_exposure: z.object({
      open_kev_findings: count,
      open_critical: count,
      open_high: count,
      open_critical_high_overdue: count,
      sla_age_buckets: ageBucketsSchema,
      critical_high_age_buckets: ageBucketsSchema,
    }),
    attack_paths_summary: z.object({
      open_total: count,
      live_confirmed_total: count,
      open_by_severity: severityCountsSchema,
      live_confirmed_by_severity: severityCountsSchema,
      top_chains: z.array(
        z.object({
          id: z.guid(),
          title: untrustedTextSchema,
          kind: z.enum(CHAIN_KINDS),
          severity: z.enum(SEVERITIES),
          score: z.number(),
          live_state: z.enum(CHAIN_LIVE_STATES),
          repo: z.string(),
          branch: z.string(),
          entry_label: untrustedTextSchema,
          target_label: untrustedTextSchema,
        })
      ),
    }),
    ciem_dspm_summary: z.object({
      ciem_total_entries: count,
      ciem_overly_permissive: count,
      ciem_high_risk_overly_permissive: count,
      ciem_latest_snapshot_at: time.nullable(),
      dspm_total_classifications: count,
      dspm_public_exposed: count,
      dspm_unencrypted: count,
      dspm_sensitive_exposed_or_unencrypted: count,
    }),
    hosted_and_desktop_drift: z.object({
      hosted: z.object({
        total_enabled: count,
        ok: count,
        drifted: count,
        not_run: count,
        error: count,
        last_checked_at: time.nullable(),
      }),
      desktop: z.object({
        total_enabled: count,
        ok: count,
        drifted: count,
        not_run: count,
        error: count,
        feeds: z.array(
          z.object({
            app_key: z.string(),
            repo_name: z.string(),
            enabled: z.boolean(),
            last_version: untrustedTextSchema.nullable(),
            last_status: z.enum(DESKTOP_FEED_STATUSES),
            last_checked_at: time.nullable(),
          })
        ),
      }),
    }),
    framework_readiness: z.object({
      note: z.string(),
      frameworks: z.array(
        z.object({
          framework: z.enum(COMPLIANCE_FRAMEWORKS),
          total_controls: count,
          passing_controls: count,
          failing_controls: count,
          unverified_controls: count,
          open_findings: count,
          passing_pct: z.int().min(0).max(100),
          verified_pct: z.int().min(0).max(100),
        })
      ),
    }),
    live_telemetry_health: z.object({
      expected_views: z.int().positive(),
      configured_sources: count,
      fresh_sources: count,
      active_views: count,
      missing_views: count,
      errored_views: count,
      active_suppression_rules: count,
      sources: z.array(
        z.object({
          source: untrustedTextSchema,
          label: z.enum(['staging', 'production']).nullable(),
          configured: z.boolean(),
          fresh: z.boolean(),
          last_run_at: time.nullable(),
          last_outcome: z.enum(['collected', 'failed', 'not_run']).nullable(),
          active_views: count,
          missing_views: count,
          errored_views: count,
        })
      ),
    }),
  });
}

export const executiveDigestSections = executiveDigestSectionsSchema(z.date());
export type ExecutiveDigestSections = z.output<typeof executiveDigestSections>;

function boundedExcerpt(value: string, limit: number) {
  const chars = Array.from(value);
  return untrusted(chars.length > limit ? chars.slice(0, limit).join('') + '...' : value);
}

function emptySeverityCounts(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export async function kevExposureSummary(
  ctx: HandlerCtx,
  until: Date
): Promise<ExecutiveDigestSections['kev_exposure']> {
  const sevenDaysAgo = new Date(until.getTime() - 7 * DAY_MS);
  const thirtyDaysAgo = new Date(until.getTime() - 30 * DAY_MS);
  const [row] = await ctx.db<
    {
      open_kev_findings: number;
      open_critical: number;
      open_high: number;
      open_critical_high_overdue: number;
      all_le_7d: number;
      all_d8_to_30d: number;
      all_gt_30d: number;
      ch_le_7d: number;
      ch_d8_to_30d: number;
      ch_gt_30d: number;
    }[]
  >`
    with active_findings as (
      select f.id, f.severity, f.first_seen_at, f.evidence, t.due_at
      from workflow_tickets t
      join findings f on f.id = t.id
      where t.kind = 'finding' and t.active
    ),
    kev_intel as (
      select distinct m.finding_id
      from intel_matches m
      join active_findings af on af.id = m.finding_id
      join intel_items ii on ii.id = m.intel_item_id
      where m.state = 'open'
        and (
          ii.exploited
          or exists (
            select 1
            from jsonb_array_elements_text(ii.identifiers) ident(cve)
            join intel_signals s on s.cve = ident.cve
            where s.kev
          )
        )
    )
    select
      count(*) filter (
        where coalesce(af.evidence ->> 'kev' = 'true', false) or ki.finding_id is not null
      )::int as open_kev_findings,
      count(*) filter (where af.severity = 'critical')::int as open_critical,
      count(*) filter (where af.severity = 'high')::int as open_high,
      count(*) filter (
        where af.severity in ('critical', 'high') and af.due_at < ${until}
      )::int as open_critical_high_overdue,
      count(*) filter (where af.first_seen_at >= ${sevenDaysAgo})::int as all_le_7d,
      count(*) filter (
        where af.first_seen_at < ${sevenDaysAgo} and af.first_seen_at >= ${thirtyDaysAgo}
      )::int as all_d8_to_30d,
      count(*) filter (where af.first_seen_at < ${thirtyDaysAgo})::int as all_gt_30d,
      count(*) filter (
        where af.severity in ('critical', 'high') and af.first_seen_at >= ${sevenDaysAgo}
      )::int as ch_le_7d,
      count(*) filter (
        where af.severity in ('critical', 'high')
          and af.first_seen_at < ${sevenDaysAgo}
          and af.first_seen_at >= ${thirtyDaysAgo}
      )::int as ch_d8_to_30d,
      count(*) filter (
        where af.severity in ('critical', 'high') and af.first_seen_at < ${thirtyDaysAgo}
      )::int as ch_gt_30d
    from active_findings af
    left join kev_intel ki on ki.finding_id = af.id`;
  return {
    open_kev_findings: row?.open_kev_findings ?? 0,
    open_critical: row?.open_critical ?? 0,
    open_high: row?.open_high ?? 0,
    open_critical_high_overdue: row?.open_critical_high_overdue ?? 0,
    sla_age_buckets: {
      le_7d: row?.all_le_7d ?? 0,
      d8_to_30d: row?.all_d8_to_30d ?? 0,
      gt_30d: row?.all_gt_30d ?? 0,
    },
    critical_high_age_buckets: {
      le_7d: row?.ch_le_7d ?? 0,
      d8_to_30d: row?.ch_d8_to_30d ?? 0,
      gt_30d: row?.ch_gt_30d ?? 0,
    },
  };
}

export async function attackPathsSummary(
  ctx: HandlerCtx
): Promise<ExecutiveDigestSections['attack_paths_summary']> {
  const counts = await ctx.db<
    { severity: Severity; open_count: number; live_confirmed_count: number }[]
  >`
    select severity,
           count(*)::int as open_count,
           count(*) filter (where live_state = 'confirmed')::int as live_confirmed_count
    from chains
    where status = 'open'
    group by severity`;
  const openBySeverity = emptySeverityCounts();
  const liveBySeverity = emptySeverityCounts();
  let openTotal = 0;
  let liveConfirmedTotal = 0;
  for (const row of counts) {
    openBySeverity[row.severity] = row.open_count;
    liveBySeverity[row.severity] = row.live_confirmed_count;
    openTotal += row.open_count;
    liveConfirmedTotal += row.live_confirmed_count;
  }

  const topRows = await ctx.db<
    {
      id: string;
      title: string;
      kind: (typeof CHAIN_KINDS)[number];
      severity: Severity;
      score: string;
      live_state: (typeof CHAIN_LIVE_STATES)[number];
      repo: string;
      branch: string;
      entry_label: string;
      target_label: string;
    }[]
  >`
    select c.id, left(c.title, 181) as title, c.kind, c.severity, c.score::text as score,
           c.live_state, c.repo, c.branch,
           left(en.label, 121) as entry_label,
           left(tn.label, 121) as target_label
    from chains c
    join graph_nodes en on en.id = c.entry_node
    join graph_nodes tn on tn.id = c.target_node
    where c.status = 'open'
    order by (c.live_state = 'confirmed') desc,
             array_position(${[...SEVERITIES]}::text[], c.severity) desc,
             c.score desc,
             c.id
    limit ${TOP_CHAINS_LIMIT}`;

  return {
    open_total: openTotal,
    live_confirmed_total: liveConfirmedTotal,
    open_by_severity: openBySeverity,
    live_confirmed_by_severity: liveBySeverity,
    top_chains: topRows.map((row) => ({
      id: row.id,
      title: boundedExcerpt(row.title, 180),
      kind: row.kind,
      severity: row.severity,
      score: Number(row.score),
      live_state: row.live_state,
      repo: row.repo,
      branch: row.branch,
      entry_label: boundedExcerpt(row.entry_label, 120),
      target_label: boundedExcerpt(row.target_label, 120),
    })),
  };
}

export async function ciemDspmSummary(
  ctx: HandlerCtx
): Promise<ExecutiveDigestSections['ciem_dspm_summary']> {
  const [ciem] = await ctx.db<
    {
      total_entries: number;
      overly_permissive_count: number;
      high_risk_overly_permissive_count: number;
      latest_snapshot_at: Date | null;
    }[]
  >`
    select count(*)::int as total_entries,
           count(*) filter (where overly_permissive)::int as overly_permissive_count,
           count(*) filter (
             where overly_permissive and privilege in ('bypass_rls', 'admin', 'public_access')
           )::int as high_risk_overly_permissive_count,
           (select max(created_at) from ciem_snapshots) as latest_snapshot_at
    from ciem_access_entries`;
  const [dspm] = await ctx.db<
    {
      total_classifications: number;
      public_exposed_count: number;
      unencrypted_count: number;
      sensitive_exposed_or_unencrypted_count: number;
    }[]
  >`
    select count(*)::int as total_classifications,
           count(*) filter (where exposure = 'public')::int as public_exposed_count,
           count(*) filter (where encryption = 'plaintext')::int as unencrypted_count,
           count(*) filter (
             where (data_class in ('pii', 'financial', 'credentials')
                    and exposure in ('public', 'authenticated'))
                or (data_class in ('pii', 'financial', 'credentials')
                    and encryption = 'plaintext')
           )::int as sensitive_exposed_or_unencrypted_count
    from data_classifications`;

  return {
    ciem_total_entries: ciem?.total_entries ?? 0,
    ciem_overly_permissive: ciem?.overly_permissive_count ?? 0,
    ciem_high_risk_overly_permissive: ciem?.high_risk_overly_permissive_count ?? 0,
    ciem_latest_snapshot_at: ciem?.latest_snapshot_at ?? null,
    dspm_total_classifications: dspm?.total_classifications ?? 0,
    dspm_public_exposed: dspm?.public_exposed_count ?? 0,
    dspm_unencrypted: dspm?.unencrypted_count ?? 0,
    dspm_sensitive_exposed_or_unencrypted: dspm?.sensitive_exposed_or_unencrypted_count ?? 0,
  };
}

export async function hostedAndDesktopDriftSummary(
  ctx: HandlerCtx
): Promise<ExecutiveDigestSections['hosted_and_desktop_drift']> {
  const [hosted] = await ctx.db<
    {
      total_enabled: number;
      ok: number;
      drifted: number;
      not_run: number;
      error: number;
      last_checked_at: Date | null;
    }[]
  >`
    select count(*) filter (where b.enabled)::int as total_enabled,
           count(*) filter (where b.enabled and l.status = 'passed')::int as ok,
           count(*) filter (where b.enabled and l.status = 'drifted')::int as drifted,
           count(*) filter (
             where b.enabled and (l.status is null or l.status = 'not_run')
           )::int as not_run,
           count(*) filter (where b.enabled and l.status = 'error')::int as error,
           max(l.checked_at) filter (where b.enabled) as last_checked_at
    from hosted_baselines b
    left join lateral (
      select status, checked_at
      from hosted_drift_checks
      where baseline_id = b.id
      order by checked_at desc, id desc
      limit 1
    ) l on true`;

  const feedRows = await ctx.db<
    {
      app_key: string;
      repo_name: string;
      enabled: boolean;
      last_version: string | null;
      last_status: (typeof DESKTOP_FEED_STATUSES)[number];
      last_checked_at: Date | null;
    }[]
  >`
    select app_key, repo_name, enabled, left(last_version, 64) as last_version,
           last_status, last_checked_at
    from desktop_release_feeds
    order by app_key
    limit ${DESKTOP_FEEDS_LIMIT}`;

  const enabledFeeds = feedRows.filter((row) => row.enabled);
  const countByStatus = (status: (typeof DESKTOP_FEED_STATUSES)[number]) =>
    enabledFeeds.filter((row) => row.last_status === status).length;

  return {
    hosted: {
      total_enabled: hosted?.total_enabled ?? 0,
      ok: hosted?.ok ?? 0,
      drifted: hosted?.drifted ?? 0,
      not_run: hosted?.not_run ?? 0,
      error: hosted?.error ?? 0,
      last_checked_at: hosted?.last_checked_at ?? null,
    },
    desktop: {
      total_enabled: enabledFeeds.length,
      ok: countByStatus('ok'),
      drifted: countByStatus('drifted'),
      not_run: countByStatus('not_run'),
      error: countByStatus('error'),
      feeds: feedRows.map((row) => ({
        app_key: row.app_key,
        repo_name: row.repo_name,
        enabled: row.enabled,
        last_version: row.last_version === null ? null : boundedExcerpt(row.last_version, 64),
        last_status: row.last_status,
        last_checked_at: row.last_checked_at,
      })),
    },
  };
}

/** Reads the same scorecard as the Control evidence page and the evidence exports. */
export async function frameworkReadinessSummary(
  ctx: HandlerCtx
): Promise<ExecutiveDigestSections['framework_readiness']> {
  const scorecard = await complianceScorecardGet.handler(ctx, {});
  const warned = scorecard.frameworks.filter((fw) => fw.warn_controls > 0);
  return {
    note: [
      scorecard.note,
      'Unverified includes controls with a warning and controls that have not run. Verified % leaves out both.',
      ...(warned.length === 0
        ? []
        : [
            `Controls with a warning: ${warned.map((fw) => `${fw.name} (${fw.warn_controls})`).join(', ')}.`,
          ]),
      ...scorecard.scope_warnings,
    ].join(' '),
    frameworks: scorecard.frameworks.map((fw) => {
      const share = (controls: number) =>
        fw.total_controls === 0 ? 0 : Math.round((controls * 100) / fw.total_controls);
      return {
        framework: fw.framework,
        total_controls: fw.total_controls,
        passing_controls: fw.pass_controls,
        failing_controls: fw.fail_controls,
        unverified_controls: fw.warn_controls + fw.not_run_controls,
        open_findings: fw.open_findings,
        passing_pct: share(fw.pass_controls),
        verified_pct: share(fw.pass_controls + fw.fail_controls),
      };
    }),
  };
}

export async function liveTelemetryHealthSummary(
  ctx: HandlerCtx,
  until: Date
): Promise<ExecutiveDigestSections['live_telemetry_health']> {
  const expectedViews = MONITOR_VIEWS.length;
  const freshCutoff = new Date(until.getTime() - PROVIDER_FRESH_MS);

  const sourceRows = await ctx.db<
    {
      source: string;
      label: 'staging' | 'production' | null;
      configured: boolean;
      last_run_at: Date | null;
      last_outcome: 'collected' | 'failed' | 'not_run' | null;
      active_views: number;
      errored_views: number;
    }[]
  >`
    select s.source, s.label, s.configured, s.last_run_at, s.last_outcome,
           count(v.view) filter (
             where not v.missing and v.error_class is null and v.last_collected_at is not null
           )::int as active_views,
           count(v.view) filter (
             where not v.missing and v.error_class is not null
           )::int as errored_views
    from activity_sources s
    left join activity_views v on v.source = s.source
    where s.configured
    group by s.source, s.label, s.configured, s.last_run_at, s.last_outcome
    order by s.label nulls last, s.source
    limit ${ACTIVITY_SOURCES_LIMIT}`;

  const [viewRollup] = await ctx.db<{ active_views: number; errored_views: number }[]>`
    with per_view as (
      select v.view,
             bool_or(
               not v.missing and v.error_class is null and v.last_collected_at is not null
             ) as is_active,
             bool_or(not v.missing and v.error_class is not null) as has_error
      from activity_views v
      join activity_sources s on s.source = v.source and s.configured
      group by v.view
    )
    select count(*) filter (where is_active)::int as active_views,
           count(*) filter (where not is_active and has_error)::int as errored_views
    from per_view`;

  const [suppressionRow] = await ctx.db<{ active_suppression_rules: number }[]>`
    select count(*)::int as active_suppression_rules
    from finding_suppressions
    where revoked_at is null and expires_at > ${until}`;

  const sources = sourceRows.map((row) => {
    const fresh =
      row.last_outcome === 'collected' &&
      row.last_run_at !== null &&
      row.last_run_at.getTime() >= freshCutoff.getTime();
    return {
      source: boundedExcerpt(row.source, 120),
      label: row.label,
      configured: row.configured,
      fresh,
      last_run_at: row.last_run_at,
      last_outcome: row.last_outcome,
      active_views: row.active_views,
      errored_views: row.errored_views,
      missing_views: Math.max(0, expectedViews - row.active_views - row.errored_views),
    };
  });

  const activeViews = viewRollup?.active_views ?? 0;
  const erroredViews = viewRollup?.errored_views ?? 0;
  return {
    expected_views: expectedViews,
    configured_sources: sources.length,
    fresh_sources: sources.filter((s) => s.fresh).length,
    active_views: activeViews,
    errored_views: erroredViews,
    missing_views: Math.max(0, expectedViews - activeViews - erroredViews),
    active_suppression_rules: suppressionRow?.active_suppression_rules ?? 0,
    sources,
  };
}
