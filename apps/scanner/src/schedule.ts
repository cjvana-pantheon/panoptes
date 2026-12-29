// The scanner's schedule. Every minute it reads which scans are due and queues them for the
// engines that are switched on:
// - inventory: hourly `inventory.sync` per watchable branch of each enabled repository
// - posture: daily `dependabot.check` per enabled GitHub repository
// - intel: 6-hourly `intel.refresh` (KEV, EPSS, optional exploits, runtime EOL)
// - supply: daily `supply.check` per enabled repository
// - images: daily `images.scan` per enabled repository
// - addresses: daily `addresses.refresh`
// - code: daily `code.scan` per watchable branch and `history.scan` per enabled repository
// - pulls: hourly `pulls.scan` per enabled GitHub repository
// - surface: daily `surface.check` per watched domain
// - hosts: daily `hosts.resolve` when unresolved or retryable hosts exist
// - discovery: daily `repos.discover` when an enabled watched repository is on github.com
// - monitor: 5-minute `monitor.collect` when configured and daily `events.truncate_addresses`
// - ciem: daily `ciem.scan` per enabled repository's primary watchable branch
// - dspm: daily `dspm.scan` per enabled repository's primary watchable branch
// - hosted_drift: daily `drift.hosted`
// Intervals are read from scan_jobs on each pass, so a restart neither repeats a scan nor waits a
// full interval after one. Every job carries a dedupe key, so a job already queued or running is
// never queued twice, however many scanners run a schedule. An engine that is switched off queues
// nothing. A failure is logged and the next pass tries again.

import {
  ADDRESSES_REFRESH,
  ADDRESSES_REFRESH_JOB,
  ADDRESSES_TRUNCATE,
  CIEM_SCAN,
  CLOUD_POSTURE_SCAN,
  CODE_SCAN,
  COLLECT_JOB,
  DEPENDABOT_CHECK,
  DESKTOP_INTEGRITY,
  DSPM_SCAN,
  MONITOR_COLLECT,
  HISTORY_SCAN,
  HOST_CIS_SCAN,
  HOSTED_DRIFT,
  HOSTS_RESOLVE,
  HOSTS_RESOLVE_JOB,
  IMAGES_SCAN,
  INTEL_REFRESH,
  INVENTORY_SYNC,
  K8S_POSTURE_SCAN,
  NUCLEI_PASSIVE_SCAN,
  PQC_SCAN,
  PQC_TLS_PROBE,
  PULLS_SCAN,
  type QueueCall,
  REFRESH_JOB,
  REPOS_DISCOVER,
  REPOS_DISCOVER_JOB,
  SBOM_GENERATE,
  SUPPLY_CHECK,
  SURFACE_CHECK,
  TRUNCATE_JOB,
  ciemJob,
  codeScanJob,
  collectJob,
  dependabotJob,
  desktopIntegrityJob,
  dspmJob,
  enqueueScanJob,
  githubRepoOf,
  historyScanJob,
  hostedDriftJob,
  imagesScanJob,
  isWatchableBranch,
  pullsScanJob,
  supplyCheckJob,
  surfaceCheckJob,
  syncJob,
} from '@panoptes/capabilities';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import type { LogLine } from './loop.js';

/** How long after an hourly scan was queued the next one is due. */
export const SYNC_EVERY_MS = 3_600_000;
/** How long after an intel feed refresh was queued the next one is due. */
export const REFRESH_EVERY_MS = 6 * 3_600_000;
/** How long after a daily scan was queued the next one is due. */
export const DAILY_MS = 24 * 3_600_000;
/** How often the monitor collector runs when enabled and configured. */
export const COLLECT_EVERY_MS = 300_000;
/** How often the schedule looks for due scans. */
export const PASS_EVERY_MS = 60_000;

/** Which engines may run. Each is off unless its setting turns it on. */
export interface Engines {
  inventory: boolean;
  posture: boolean;
  intel: boolean;
  supply: boolean;
  images: boolean;
  addresses: boolean;
  code: boolean;
  pulls: boolean;
  surface: boolean;
  hosts: boolean;
  discovery: boolean;
  monitor: boolean;
  deepAudit?: boolean;
  redteam?: boolean;
  ciem?: boolean;
  dspm?: boolean;
  probe?: boolean;
  hostedDrift?: boolean;
  crawl?: boolean;
  liveness?: boolean;
  desktopIntegrity?: boolean;
  trivy?: boolean;
  kingfisher?: boolean;
  syft?: boolean;
  osv?: boolean;
  zizmor?: boolean;
  actionlint?: boolean;
  nucleiPassive?: boolean;
  pqc?: boolean;
  cloudPosture?: boolean;
  k8sPosture?: boolean;
  hostCis?: boolean;
}

export interface QueuedCounts {
  inventory: number;
  posture: number;
  intel: number;
  supply: number;
  images: number;
  addresses: number;
  code: number;
  history: number;
  pulls: number;
  surface: number;
  hosts: number;
  discovery: number;
  monitor: number;
  truncate: number;
  ciem: number;
  dspm: number;
  hosted_drift: number;
  desktop_integrity: number;
  sbom: number;
  pqc: number;
  pqc_tls: number;
  cloud_posture: number;
  k8s_posture: number;
  host_cis: number;
  nuclei_passive: number;
}

export interface DueOptions {
  /** Whether a monitor source URL is configured (defaults to true when omitted). */
  monitorConfigured?: boolean;
  /** Configured monitor source names (e.g. ['monitor-staging', 'monitor-production']). */
  monitorSources?: readonly string[];
}

export interface ScheduleOptions {
  db: Sql;
  signal: AbortSignal;
  engines: Engines;
  monitorConfigured?: boolean;
  monitorSources?: readonly string[];
  log: (line: LogLine) => void;
  now?: () => Date;
  passEveryMs?: number;
  /** Called after each pass that reached the database; the container health check reads its mark. */
  onPass?: () => Promise<void>;
}

const lastSchema = z.object({
  kind: z.string(),
  repo: z.string().nullable(),
  branch: z.string().nullable(),
  domain: z.string().nullable(),
  source: z.string().nullable(),
});

async function queueDueScansLocked(
  call: QueueCall,
  engines: Engines,
  options: DueOptions
): Promise<QueuedCounts> {
  const { db, now } = call;
  const queued: QueuedCounts = {
    inventory: 0,
    posture: 0,
    intel: 0,
    supply: 0,
    images: 0,
    addresses: 0,
    code: 0,
    history: 0,
    pulls: 0,
    surface: 0,
    hosts: 0,
    discovery: 0,
    monitor: 0,
    truncate: 0,
    ciem: 0,
    dspm: 0,
    hosted_drift: 0,
    desktop_integrity: 0,
    sbom: 0,
    pqc: 0,
    pqc_tls: 0,
    cloud_posture: 0,
    k8s_posture: 0,
    host_cis: 0,
    nuclei_passive: 0,
  };
  const [lock] = await db<{ acquired: boolean }[]>`
    select pg_try_advisory_xact_lock(hashtextextended('scanner.schedule', 0)) as acquired`;
  if (!lock?.acquired) return queued;

  const repos = await db<
    {
      id: string;
      name: string;
      url: string;
      branches: string[];
      sync_state: Record<string, unknown>;
      scan_state: Record<string, unknown>;
    }[]
  >`
    select id, name, url, branches, sync_state, scan_state from repos where enabled order by name collate "C"`;
  if (
    !engines.inventory &&
    !engines.posture &&
    !engines.intel &&
    !engines.supply &&
    !engines.images &&
    !engines.addresses &&
    !engines.code &&
    !engines.pulls &&
    !engines.surface &&
    !engines.hosts &&
    !engines.discovery &&
    !engines.monitor &&
    engines.ciem !== true &&
    engines.dspm !== true &&
    engines.hostedDrift !== true &&
    engines.desktopIntegrity !== true &&
    engines.syft !== true &&
    engines.pqc !== true &&
    engines.cloudPosture !== true &&
    engines.k8sPosture !== true &&
    engines.hostCis !== true &&
    engines.nucleiPassive !== true
  ) {
    return queued;
  }
  const syncSince = new Date(now.getTime() - SYNC_EVERY_MS);
  const refreshSince = new Date(now.getTime() - REFRESH_EVERY_MS);
  const dailySince = new Date(now.getTime() - DAILY_MS);
  const collectSince = new Date(now.getTime() - COLLECT_EVERY_MS);
  const dailyKinds = [
    DEPENDABOT_CHECK,
    SUPPLY_CHECK,
    IMAGES_SCAN,
    ADDRESSES_REFRESH,
    CODE_SCAN,
    HISTORY_SCAN,
    SURFACE_CHECK,
    HOSTS_RESOLVE,
    REPOS_DISCOVER,
    ADDRESSES_TRUNCATE,
    CIEM_SCAN,
    DSPM_SCAN,
    HOSTED_DRIFT,
    SBOM_GENERATE,
    PQC_SCAN,
    PQC_TLS_PROBE,
    HOST_CIS_SCAN,
    NUCLEI_PASSIVE_SCAN,
  ];
  // Restrict HOSTED_DRIFT and DESKTOP_INTEGRITY recency to full desk-wide runs (`payload = '{}'::jsonb`)
  // so a manual targeted or deploy-triggered run does not suppress the scheduled sweep.
  const recent = (
    await db`
      select kind,
             payload ->> 'repo' as repo,
             payload ->> 'branch' as branch,
             payload ->> 'domain' as domain,
             payload ->> 'source' as source
      from scan_jobs
      where ((kind in (${INVENTORY_SYNC}, ${PULLS_SCAN}) and created_at > ${syncSince})
          or (kind in (${INTEL_REFRESH}, ${DESKTOP_INTEGRITY}, ${CLOUD_POSTURE_SCAN}, ${K8S_POSTURE_SCAN}) and created_at > ${refreshSince})
          or (kind = ${MONITOR_COLLECT} and created_at > ${collectSince})
          or (kind = any(${dailyKinds}::text[]) and created_at > ${dailySince}))
        and (kind <> ${HOSTED_DRIFT} or payload = '{}'::jsonb)
        and (kind <> ${DESKTOP_INTEGRITY} or payload = '{}'::jsonb)
      group by 1, 2, 3, 4, 5`
  ).map((row) => lastSchema.parse(row));
  const done = new Set(
    recent.map((row) => JSON.stringify([row.kind, row.repo, row.branch, row.domain, row.source]))
  );
  const hasRecentKind = new Set(recent.map((row) => row.kind));

  // Change-driven recheck state: compare each watched branch's latest observed inventory commit
  // against the last successful code.scan / pqc.scan / sbom.generate commit for that branch.
  const observedCommitByBranch = new Map<string, { commit: string; observedAt: Date | null }>();
  const lastCodeCommitByBranch = new Map<string, string>();
  const lastPqcCommitByBranch = new Map<string, string>();
  const lastSbomCommitByBranch = new Map<string, string>();
  const latestBranchJobByKey = new Map<
    string,
    { state: string; createdAt: Date; finishedAt: Date | null }
  >();

  const repoIds = repos.map((repo) => repo.id);
  const branchStateKey = (repoName: string, branch: string): string =>
    JSON.stringify([repoName, branch]);
  const branchJobKey = (kind: string, repoName: string, branch: string): string =>
    JSON.stringify([kind, repoName, branch]);

  if (repoIds.length > 0 && (engines.code || engines.pqc === true || engines.syft === true)) {
    const invRows = await db<
      { repo_name: string; branch: string; commit_sha: string; synced_at: Date }[]
    >`
      select distinct on (i.repo_id, i.branch)
             r.name as repo_name, i.branch, i.commit_sha, i.synced_at
      from inventory_items i
      join repos r on r.id = i.repo_id
      where i.repo_id = any(${repoIds}::uuid[])
      order by i.repo_id, i.branch, i.synced_at desc`;
    for (const row of invRows) {
      observedCommitByBranch.set(branchStateKey(row.repo_name, row.branch), {
        commit: row.commit_sha.toLowerCase(),
        observedAt: row.synced_at,
      });
    }

    for (const repo of repos) {
      for (const branch of repo.branches) {
        const syncEntry = repo.sync_state[branch];
        if (typeof syncEntry === 'object' && syncEntry !== null && !Array.isArray(syncEntry)) {
          const rec = syncEntry as Record<string, unknown>;
          if (typeof rec.commit === 'string' && /^[0-9a-f]{7,64}$/i.test(rec.commit)) {
            const parsedTime = typeof rec.synced_at === 'string' ? new Date(rec.synced_at) : null;
            const observedAt =
              parsedTime !== null && !Number.isNaN(parsedTime.getTime()) ? parsedTime : null;
            observedCommitByBranch.set(branchStateKey(repo.name, branch), {
              commit: rec.commit.toLowerCase(),
              observedAt,
            });
          }
        }
        const scanEntry = repo.scan_state[branch];
        if (typeof scanEntry === 'object' && scanEntry !== null && !Array.isArray(scanEntry)) {
          const rec = scanEntry as Record<string, unknown>;
          if (
            typeof rec.commit === 'string' &&
            /^[0-9a-f]{7,64}$/i.test(rec.commit) &&
            rec.complete === true
          ) {
            lastCodeCommitByBranch.set(branchStateKey(repo.name, branch), rec.commit.toLowerCase());
          }
        }
      }
    }

    if (engines.pqc === true || engines.syft === true) {
      const snapRows = await db<
        {
          repo_name: string;
          branch: string | null;
          format: string;
          generator: string;
          commit_sha: string | null;
        }[]
      >`
        select distinct on (s.repo_id, s.branch, s.generator)
               r.name as repo_name, s.branch, s.format, s.generator, s.commit_sha
        from sbom_snapshots s
        join repos r on r.id = s.repo_id
        where s.repo_id = any(${repoIds}::uuid[])
          and s.branch is not null
          and s.commit_sha is not null
          and s.generator in ('panoptes_pqc', 'syft')
        order by s.repo_id, s.branch, s.generator, s.created_at desc, s.id desc`;
      for (const row of snapRows) {
        if (row.branch === null || row.commit_sha === null) continue;
        const key = branchStateKey(row.repo_name, row.branch);
        if (row.generator === 'panoptes_pqc') {
          lastPqcCommitByBranch.set(key, row.commit_sha.toLowerCase());
        } else if (row.generator === 'syft') {
          lastSbomCommitByBranch.set(key, row.commit_sha.toLowerCase());
        }
      }
    }

    const trackedKinds = [CODE_SCAN, PQC_SCAN, SBOM_GENERATE];
    const latestJobs = await db<
      {
        kind: string;
        repo: string | null;
        branch: string | null;
        state: string;
        commit: string | null;
        created_at: Date;
        finished_at: Date | null;
      }[]
    >`
      select distinct on (kind, payload ->> 'repo', payload ->> 'branch')
             kind, payload ->> 'repo' as repo, payload ->> 'branch' as branch,
             state, result ->> 'commit' as commit, created_at, finished_at
      from scan_jobs
      where kind = any(${trackedKinds}::text[])
        and payload ->> 'repo' is not null
        and payload ->> 'branch' is not null
      order by kind, payload ->> 'repo', payload ->> 'branch', created_at desc, id desc`;
    for (const row of latestJobs) {
      if (row.repo === null || row.branch === null) continue;
      latestBranchJobByKey.set(branchJobKey(row.kind, row.repo, row.branch), {
        state: row.state,
        createdAt: row.created_at,
        finishedAt: row.finished_at,
      });
      if (row.state === 'done' && row.commit !== null && /^[0-9a-f]{7,64}$/i.test(row.commit)) {
        const key = branchStateKey(row.repo, row.branch);
        const lowerCommit = row.commit.toLowerCase();
        if (row.kind === CODE_SCAN && !lastCodeCommitByBranch.has(key)) {
          lastCodeCommitByBranch.set(key, lowerCommit);
        } else if (row.kind === PQC_SCAN && !lastPqcCommitByBranch.has(key)) {
          lastPqcCommitByBranch.set(key, lowerCommit);
        } else if (row.kind === SBOM_GENERATE && !lastSbomCommitByBranch.has(key)) {
          lastSbomCommitByBranch.set(key, lowerCommit);
        }
      }
    }
  }

  const isChangeTriggeredDue = (
    kind: string,
    repoName: string,
    branch: string,
    lastSuccessfulCommit: string | undefined
  ): boolean => {
    const observed = observedCommitByBranch.get(branchStateKey(repoName, branch));
    if (observed === undefined) return false;
    const latestJob = latestBranchJobByKey.get(branchJobKey(kind, repoName, branch));
    if (
      latestJob !== undefined &&
      (latestJob.state === 'queued' || latestJob.state === 'claimed')
    ) {
      return false;
    }
    if (lastSuccessfulCommit !== undefined && lastSuccessfulCommit === observed.commit) {
      return false;
    }
    // Avoid tight-looping if a job already attempted and failed/completed at or after this commit observation.
    if (latestJob !== undefined) {
      if (observed.observedAt !== null && latestJob.createdAt >= observed.observedAt) {
        return false;
      }
      if (observed.observedAt === null && latestJob.state === 'failed') {
        return false;
      }
      // If we have no recorded successful commit yet AND no newer observedAt timestamp, fall back to normal interval.
      if (lastSuccessfulCommit === undefined && observed.observedAt === null) {
        return false;
      }
    }
    return true;
  };

  if (engines.intel && !done.has(JSON.stringify([INTEL_REFRESH, null, null, null, null]))) {
    if (!(await enqueueScanJob(call, REFRESH_JOB)).deduplicated) queued.intel += 1;
  }
  if (
    engines.desktopIntegrity === true &&
    !done.has(JSON.stringify([DESKTOP_INTEGRITY, null, null, null, null]))
  ) {
    if (!(await enqueueScanJob(call, desktopIntegrityJob())).deduplicated)
      queued.desktop_integrity += 1;
  }
  if (engines.addresses && !done.has(JSON.stringify([ADDRESSES_REFRESH, null, null, null, null]))) {
    if (!(await enqueueScanJob(call, ADDRESSES_REFRESH_JOB)).deduplicated) queued.addresses += 1;
  }

  let hasGithubRepo = false;
  for (const repo of repos) {
    const isGithub = githubRepoOf(repo.url) !== undefined;
    if (isGithub) hasGithubRepo = true;
    const watchable = repo.branches.filter(isWatchableBranch);
    for (const branch of watchable) {
      if (
        engines.inventory &&
        !done.has(JSON.stringify([INVENTORY_SYNC, repo.name, branch, null, null]))
      ) {
        if (!(await enqueueScanJob(call, syncJob(repo.name, branch))).deduplicated)
          queued.inventory += 1;
      }
      const bKey = branchStateKey(repo.name, branch);
      if (
        engines.code &&
        (!done.has(JSON.stringify([CODE_SCAN, repo.name, branch, null, null])) ||
          isChangeTriggeredDue(CODE_SCAN, repo.name, branch, lastCodeCommitByBranch.get(bKey)))
      ) {
        if (!(await enqueueScanJob(call, codeScanJob(repo.name, branch))).deduplicated)
          queued.code += 1;
      }
      if (
        engines.syft === true &&
        (!done.has(JSON.stringify([SBOM_GENERATE, repo.name, branch, null, null])) ||
          isChangeTriggeredDue(SBOM_GENERATE, repo.name, branch, lastSbomCommitByBranch.get(bKey)))
      ) {
        if (
          !(
            await enqueueScanJob(call, {
              kind: SBOM_GENERATE,
              payload: { repo: repo.name, branch },
              dedupe_key: `${SBOM_GENERATE}:${repo.name}:${branch}`,
              priority: -15,
              lease_seconds: 1_800,
            })
          ).deduplicated
        ) {
          queued.sbom += 1;
        }
      }
      if (
        engines.pqc === true &&
        (!done.has(JSON.stringify([PQC_SCAN, repo.name, branch, null, null])) ||
          isChangeTriggeredDue(PQC_SCAN, repo.name, branch, lastPqcCommitByBranch.get(bKey)))
      ) {
        if (
          !(
            await enqueueScanJob(call, {
              kind: PQC_SCAN,
              payload: { repo: repo.name, branch },
              dedupe_key: `${PQC_SCAN}:${repo.name}:${branch}`,
              priority: -15,
              lease_seconds: 900,
            })
          ).deduplicated
        ) {
          queued.pqc += 1;
        }
      }
    }
    if (engines.code && !done.has(JSON.stringify([HISTORY_SCAN, repo.name, null, null, null]))) {
      if (!(await enqueueScanJob(call, historyScanJob(repo.name))).deduplicated)
        queued.history += 1;
    }
    if (
      engines.posture &&
      isGithub &&
      !done.has(JSON.stringify([DEPENDABOT_CHECK, repo.name, null, null, null]))
    ) {
      if (!(await enqueueScanJob(call, dependabotJob(repo.name))).deduplicated) queued.posture += 1;
    }
    if (
      engines.pulls &&
      isGithub &&
      !done.has(JSON.stringify([PULLS_SCAN, repo.name, null, null, null]))
    ) {
      if (!(await enqueueScanJob(call, pullsScanJob(repo.name))).deduplicated) queued.pulls += 1;
    }
    if (engines.supply && !done.has(JSON.stringify([SUPPLY_CHECK, repo.name, null, null, null]))) {
      if (!(await enqueueScanJob(call, supplyCheckJob(repo.name))).deduplicated) queued.supply += 1;
    }
    if (engines.images && !done.has(JSON.stringify([IMAGES_SCAN, repo.name, null, null, null]))) {
      if (!(await enqueueScanJob(call, imagesScanJob(repo.name))).deduplicated) queued.images += 1;
    }
    const primary = watchable.includes('staging') ? 'staging' : watchable[0];
    if (
      engines.ciem === true &&
      primary !== undefined &&
      !done.has(JSON.stringify([CIEM_SCAN, repo.name, primary, null, null]))
    ) {
      if (!(await enqueueScanJob(call, ciemJob(repo.name, primary))).deduplicated) queued.ciem += 1;
    }
    if (
      engines.dspm === true &&
      primary !== undefined &&
      !done.has(JSON.stringify([DSPM_SCAN, repo.name, primary, null, null]))
    ) {
      if (!(await enqueueScanJob(call, dspmJob(repo.name, primary))).deduplicated) queued.dspm += 1;
    }
    if (
      engines.k8sPosture === true &&
      primary !== undefined &&
      !done.has(JSON.stringify([K8S_POSTURE_SCAN, repo.name, primary, null, null]))
    ) {
      if (
        !(
          await enqueueScanJob(call, {
            kind: K8S_POSTURE_SCAN,
            payload: { repo: repo.name, branch: primary },
            dedupe_key: `${K8S_POSTURE_SCAN}:${repo.name}:${primary}`,
            priority: -20,
            lease_seconds: 900,
          })
        ).deduplicated
      ) {
        queued.k8s_posture += 1;
      }
    }
  }
  if (
    engines.hostedDrift === true &&
    !done.has(JSON.stringify([HOSTED_DRIFT, null, null, null, null]))
  ) {
    if (!(await enqueueScanJob(call, hostedDriftJob())).deduplicated) queued.hosted_drift += 1;
  }
  if (
    engines.cloudPosture === true &&
    !done.has(JSON.stringify([CLOUD_POSTURE_SCAN, null, null, null, null]))
  ) {
    if (
      !(
        await enqueueScanJob(call, {
          kind: CLOUD_POSTURE_SCAN,
          payload: {},
          dedupe_key: `${CLOUD_POSTURE_SCAN}:all`,
          priority: -20,
          lease_seconds: 900,
        })
      ).deduplicated
    ) {
      queued.cloud_posture += 1;
    }
  }
  if (
    engines.k8sPosture === true &&
    !done.has(JSON.stringify([K8S_POSTURE_SCAN, null, null, null, null]))
  ) {
    if (
      !(
        await enqueueScanJob(call, {
          kind: K8S_POSTURE_SCAN,
          payload: {},
          dedupe_key: `${K8S_POSTURE_SCAN}:clusters`,
          priority: -20,
          lease_seconds: 900,
        })
      ).deduplicated
    ) {
      queued.k8s_posture += 1;
    }
  }
  if (
    engines.hostCis === true &&
    !done.has(JSON.stringify([HOST_CIS_SCAN, null, null, null, null]))
  ) {
    if (
      !(
        await enqueueScanJob(call, {
          kind: HOST_CIS_SCAN,
          payload: {},
          dedupe_key: `${HOST_CIS_SCAN}:all`,
          priority: -20,
          lease_seconds: 900,
        })
      ).deduplicated
    ) {
      queued.host_cis += 1;
    }
  }

  if (engines.surface || engines.pqc === true || engines.nucleiPassive === true) {
    const domains = await db<{ name: string }[]>`
      select name from domains order by name collate "C"`;
    for (const domain of domains) {
      if (
        engines.surface &&
        !done.has(JSON.stringify([SURFACE_CHECK, null, null, domain.name, null]))
      ) {
        if (!(await enqueueScanJob(call, surfaceCheckJob(domain.name))).deduplicated)
          queued.surface += 1;
      }
      if (
        engines.pqc === true &&
        !done.has(JSON.stringify([PQC_TLS_PROBE, null, null, domain.name, null]))
      ) {
        if (
          !(
            await enqueueScanJob(call, {
              kind: PQC_TLS_PROBE,
              payload: { domain: domain.name },
              dedupe_key: `${PQC_TLS_PROBE}:${domain.name}`,
              priority: -20,
              lease_seconds: 300,
            })
          ).deduplicated
        ) {
          queued.pqc_tls += 1;
        }
      }
      if (
        engines.nucleiPassive === true &&
        !done.has(JSON.stringify([NUCLEI_PASSIVE_SCAN, null, null, domain.name, null]))
      ) {
        if (
          !(
            await enqueueScanJob(call, {
              kind: NUCLEI_PASSIVE_SCAN,
              payload: { domain: domain.name },
              dedupe_key: `${NUCLEI_PASSIVE_SCAN}:${domain.name}`,
              priority: -30,
              lease_seconds: 600,
            })
          ).deduplicated
        ) {
          queued.nuclei_passive += 1;
        }
      }
    }
  }

  if (engines.hosts && !hasRecentKind.has(HOSTS_RESOLVE)) {
    const dueHosts = await db`
      select 1 from discovered_hosts
      where dismissed_at is null
        and (resolved_at is null or (resolution = 'not_run' and resolved_at <= ${dailySince}))
      limit 1`;
    if (dueHosts.length > 0) {
      if (!(await enqueueScanJob(call, { ...HOSTS_RESOLVE_JOB, payload: {} })).deduplicated)
        queued.hosts += 1;
    }
  }

  if (engines.discovery && hasGithubRepo && !hasRecentKind.has(REPOS_DISCOVER)) {
    if (!(await enqueueScanJob(call, { ...REPOS_DISCOVER_JOB, payload: {} })).deduplicated)
      queued.discovery += 1;
  }

  if (engines.monitor) {
    if (options.monitorSources !== undefined) {
      for (const source of options.monitorSources) {
        if (done.has(JSON.stringify([MONITOR_COLLECT, null, null, null, source]))) continue;
        if (!(await enqueueScanJob(call, collectJob(source))).deduplicated) queued.monitor += 1;
      }
    } else if (options.monitorConfigured !== false && !hasRecentKind.has(MONITOR_COLLECT)) {
      if (!(await enqueueScanJob(call, { ...COLLECT_JOB, payload: {} })).deduplicated)
        queued.monitor += 1;
    }
    if (!hasRecentKind.has(ADDRESSES_TRUNCATE)) {
      if (!(await enqueueScanJob(call, { ...TRUNCATE_JOB, payload: {} })).deduplicated)
        queued.truncate += 1;
    }
  }

  return queued;
}

/**
 * Queues the scans that are due for the engines that are on under a Postgres advisory transaction
 * lock so concurrent scanner replicas cannot race on fast-completing jobs. Returns how many jobs
 * of each kind were queued (a deduplicated one is not counted). Reads the watched repositories
 * even when all engines are off, so a pass always says whether the database answered.
 */
function isRootSql(db: Sql | TransactionSql): db is Sql {
  return 'begin' in db && typeof db.begin === 'function';
}

export async function queueDueScans(
  call: QueueCall,
  engines: Engines,
  options: DueOptions = {}
): Promise<QueuedCounts> {
  if (isRootSql(call.db)) {
    return call.db.begin((tx) => queueDueScansLocked({ ...call, db: tx }, engines, options));
  }
  return queueDueScansLocked(call, engines, options);
}

function sqlstateOf(error: unknown): string | null {
  if (typeof error !== 'object' || error === null || !('code' in error)) return null;
  const code: unknown = error.code;
  return typeof code === 'string' && /^[0-9A-Z]{5}$/.test(code) ? code : null;
}

/** Runs the schedule until `signal` aborts, draining any active pass before resolving. Never rejects. */
export async function runSchedule(options: ScheduleOptions): Promise<void> {
  const now = options.now ?? ((): Date => new Date());
  const every = options.passEveryMs ?? PASS_EVERY_MS;
  const state: { active: Promise<void> | null } = { active: null };
  const pass = (): Promise<void> => {
    if (state.active !== null || options.signal.aborted) return state.active ?? Promise.resolve();
    const current = (async (): Promise<void> => {
      try {
        const queued = await queueDueScans(
          { db: options.db, actor: { kind: 'system' }, now: now() },
          options.engines,
          {
            ...(options.monitorConfigured === undefined
              ? {}
              : { monitorConfigured: options.monitorConfigured }),
            ...(options.monitorSources === undefined
              ? {}
              : { monitorSources: options.monitorSources }),
          }
        );
        const total =
          queued.inventory +
          queued.posture +
          queued.intel +
          queued.supply +
          queued.images +
          queued.addresses +
          queued.code +
          queued.history +
          queued.pulls +
          queued.surface +
          queued.hosts +
          queued.discovery +
          queued.monitor +
          queued.truncate +
          queued.ciem +
          queued.dspm +
          queued.hosted_drift +
          queued.desktop_integrity +
          queued.sbom +
          queued.pqc +
          queued.pqc_tls +
          queued.cloud_posture +
          queued.k8s_posture +
          queued.host_cis +
          queued.nuclei_passive;
        if (total > 0) options.log({ message: 'scans scheduled', ...queued });
        if (!options.signal.aborted) await options.onPass?.();
      } catch (error) {
        options.log({
          message: 'schedule error',
          error_class: error instanceof Error ? error.name : typeof error,
          sqlstate: sqlstateOf(error),
        });
      }
    })().finally(() => {
      if (state.active === current) state.active = null;
    });
    state.active = current;
    return current;
  };
  if (options.signal.aborted) return;
  await pass();
  const timer = setInterval(() => void pass(), every);
  await new Promise<void>((resolve) => {
    if (options.signal.aborted) resolve();
    else options.signal.addEventListener('abort', () => resolve(), { once: true });
  });
  clearInterval(timer);
  if (state.active !== null) await state.active;
}
