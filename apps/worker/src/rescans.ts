// Answers rescan requests by listing the Google Cloud projects they name ahead of their turn. A
// request is answered by any listing that began after it was made, whichever step ran it, so
// requests for one project share a listing. A listing belongs to the project's own claim, which
// expires with its worker, and the next tick starts it again.
import { inventorySettings } from '@panoptes/capabilities';
import type { Sql, TransactionSql } from '@panoptes/db';
import { inventory, takeInventoriesNow } from './providers.js';
import { type Environment, type RemoteFeed, configuredFeeds } from './providers/settings.js';

const HOUR = 60 * 60_000;
const START_WITHIN_HOURS = 24;
const END_WITHIN_HOURS = 1;
const REASON_MAX = 300;
const NAMES_SHOWN = 3;

interface OpenRequest {
  readonly id: string;
  readonly resource_group: string;
  readonly cloud_project: string | null;
  readonly target_resource_uids: string[];
  readonly sources: string[];
  readonly requested_at: Date;
  readonly started_at: Date | null;
}
interface Listing {
  readonly source: string;
  readonly listed_at: Date | null;
  readonly status: string | null;
  readonly sections: Readonly<Record<string, { status: string; error: string | null }>>;
}
type Ending = { readonly status: 'completed' | 'failed'; readonly reason: string | null };

/** At most three names, so one long list can't fill the reason. */
function some(names: readonly string[]): string {
  const shown = names.slice(0, NAMES_SHOWN).map((name) => name.slice(0, 60));
  const more = names.length - shown.length;
  return shown.join(', ') + (more > 0 ? ` and ${more} more` : '');
}

/** The account keys of the stored resources a request is about. */
async function accountsOf(tx: TransactionSql, request: OpenRequest): Promise<string[]> {
  const { cloud_project: project, target_resource_uids: uids, resource_group: group } = request;
  const rows = await tx<{ account_key: string }[]>`
    select distinct ca.account_key
    from cloud_accounts ca
    left join cloud_resources cr on cr.cloud_account_id = ca.id
    left join cloud_resource_metadata m on m.cloud_resource_id = cr.id
    where ${
      project !== null
        ? tx`ca.account_key = ${project} or m.cloud_project = ${project}`
        : uids.length > 0
          ? tx`cr.resource_uid = any(${uids}::text[])`
          : tx`m.resource_group = ${group} or m.cloud_project || '::' || m.resource_group = ${group}`
    }
    order by ca.account_key`;
  return rows.map((row) => row.account_key);
}

/** The resources a request names that are still not stored after its listings. */
async function notStored(tx: TransactionSql, request: OpenRequest): Promise<string[]> {
  const rows = await tx<{ uid: string }[]>`
    select named.uid from unnest(${request.target_resource_uids}::text[]) as named(uid)
    where not exists (select 1 from cloud_resources cr where cr.resource_uid = named.uid)
    order by named.uid`;
  // The end of a long uid is the part that names the resource.
  return rows.map(({ uid }) => (uid.length > 60 ? `...${uid.slice(-57)}` : uid));
}

/** The feeds that list what a request names, or why there are none. */
async function route(
  tx: TransactionSql,
  request: OpenRequest,
  byProject: ReadonlyMap<string, RemoteFeed>
): Promise<{ sources: string[] } | Ending> {
  const named = request.cloud_project?.trim().toLowerCase();
  const direct = named === undefined ? undefined : byProject.get(named);
  if (direct !== undefined) return { sources: [direct.source] };
  const accounts = await accountsOf(tx, request);
  const missing = accounts.filter((account) => !byProject.has(account));
  if (accounts.length === 0 && request.cloud_project === null) {
    return {
      status: 'failed',
      reason: 'No stored resource matches the request. Send cloud_project to name the project.',
    };
  }
  if (accounts.length === 0 || missing.length > 0) {
    const names = accounts.length === 0 ? [request.cloud_project!] : missing;
    return {
      status: 'failed',
      reason: `No Google Cloud collector is configured for ${some(names)}.`,
    };
  }
  return { sources: accounts.map((account) => byProject.get(account)!.source) };
}

/** How a request ended, or the feeds it still waits for. */
function judge(
  request: OpenRequest,
  now: Date,
  listings: ReadonlyMap<string, Listing>,
  bySource: ReadonlyMap<string, RemoteFeed>
): Ending | string[] {
  const nameOf = (source: string) => bySource.get(source)?.resource ?? source;
  const isListed = (source: string) =>
    (listings.get(source)?.listed_at?.getTime() ?? 0) >= request.requested_at.getTime();
  const pending = request.sources.filter((source) => !isListed(source));
  const gone = pending.filter((source) => !bySource.has(source));
  if (gone.length > 0) {
    return {
      status: 'failed',
      reason: 'The collector was turned off before it listed the project.',
    };
  }
  if (pending.length > 0) {
    const waited = now.getTime() - request.requested_at.getTime();
    const ran = request.started_at === null ? 0 : now.getTime() - request.started_at.getTime();
    if (waited < START_WITHIN_HOURS * HOUR && ran < END_WITHIN_HOURS * HOUR) return pending;
    const within =
      ran >= END_WITHIN_HOURS * HOUR
        ? 'an hour of the first try'
        : `${START_WITHIN_HOURS} hours of the request`;
    return {
      status: 'failed',
      reason: `No listing of ${some(pending.map(nameOf))} ended within ${within}.`,
    };
  }
  // An API that is turned off comes last, because it is seldom why a listing fell short.
  const unread = (source: string) =>
    Object.entries(listings.get(source)?.sections ?? {})
      .filter(([, section]) => section.status !== 'ok')
      .sort(([, a], [, b]) => Number(a.status === 'disabled') - Number(b.status === 'disabled'))
      .map(([name, section]) => `${name} (${section.error ?? section.status})`);
  const failed = request.sources.filter((source) => {
    const status = listings.get(source)?.status;
    return status !== 'ok' && status !== 'partial';
  });
  if (failed.length > 0) {
    return {
      status: 'failed',
      reason: `Nothing could be read in ${some(failed.map(nameOf))}: ${some(unread(failed[0]!))}.`,
    };
  }
  const partial = request.sources.filter((source) => listings.get(source)?.status === 'partial');
  return {
    status: 'completed',
    reason:
      partial.length === 0
        ? null
        : `Not everything was read in ${some(partial.map(nameOf))}: ${some(unread(partial[0]!))}.`,
  };
}

/** Ends the requests that are answered or can't be, and returns the others with what they need. */
async function settle(
  tx: TransactionSql,
  now: Date,
  feeds: readonly RemoteFeed[],
  enabled: boolean
): Promise<{ id: string; pending: string[] }[]> {
  const requests = await tx<OpenRequest[]>`
    select id, resource_group, cloud_project, target_resource_uids, sources, requested_at, started_at
    from rescan_requests
    where status = any(${enabled ? ['queued', 'running'] : ['running']}::text[])
    order by requested_at, id for update`;
  if (requests.length === 0) return [];
  const bySource = new Map(feeds.map((feed) => [feed.source, feed]));
  const byProject = new Map(feeds.map((feed) => [feed.resource, feed]));
  const listings = new Map(
    (
      await tx<Listing[]>`
        select f.source, f.inventory_listed_at as listed_at, ca.last_status as status,
               coalesce(ca.collection_sections, '{}'::jsonb) as sections
        from provider_feeds f
        left join unnest(${feeds.map((feed) => feed.source)}::text[],
                         ${feeds.map((feed) => feed.resource)}::text[]) as known(source, project)
          on known.source = f.source
        left join cloud_accounts ca on ca.provider = 'gcp' and ca.account_key = known.project
        where f.provider = 'gcp'`
    ).map((row) => [row.source, row])
  );
  const open: { id: string; pending: string[] }[] = [];
  for (const request of requests) {
    let { sources } = request;
    let result: Ending | string[] | null = null;
    if (sources.length === 0) {
      const routed = await route(tx, request, byProject);
      if ('sources' in routed) {
        ({ sources } = routed);
        await tx`update rescan_requests set sources = ${sources}::text[] where id = ${request.id}`;
      } else result = routed;
    }
    result ??= judge({ ...request, sources }, now, listings, bySource);
    if (Array.isArray(result)) {
      open.push({ id: request.id, pending: result });
      continue;
    }
    const absent = result.status === 'completed' ? await notStored(tx, request) : [];
    const reasons = [
      absent.length === 0 ? null : `Not in the inventory: ${some(absent)}.`,
      result.reason,
    ].filter((reason) => reason !== null);
    await tx`
      update rescan_requests
      set status = ${result.status}, completed_at = ${now},
          reason = ${reasons.length === 0 ? null : reasons.join(' ').slice(0, REASON_MAX)}
      where id = ${request.id}`;
    await tx`
      insert into audit_log (at, actor_kind, capability, outcome, target_kind, target_id, args)
      values (${now}, 'system', 'inventory.rescan', ${result.status === 'completed' ? 'ok' : 'error'},
              'rescan_request', ${request.id},
              ${tx.json({ status: result.status, projects: sources.length })})`;
  }
  return open;
}

const MAX_QUEUED_RESCANS = 1000;
const MAX_ENDED_RESCANS = 5000;
const MAX_DEPLOY_FANOUT = 25;

/**
 * Opt-in event-driven rescan trigger: gathers all recent GCP cloud-config events, production
 * GitHub deployments (scoped to enabled production GCP accounts, capped at MAX_DEPLOY_FANOUT),
 * and recent critical or KEV vulnerability claims (including KEV promotions and GHSA aliases),
 * filters out event_refs already recorded in rescan_requests before coalescing so one completed
 * trigger never starves other trigger classes, and enforces MAX_QUEUED_RESCANS / MAX_ENDED_RESCANS.
 */
async function enqueueEventDrivenRescans(
  tx: TransactionSql,
  now: Date,
  feeds: readonly RemoteFeed[]
): Promise<number> {
  if (feeds.length === 0) return 0;
  const lookback = new Date(now.getTime() - HOUR);
  const bySource = new Map(feeds.map((f) => [f.source, f.resource] as const));
  const sources = [...bySource.keys()];
  const projects = [...new Set(feeds.map((f) => f.resource))].sort();

  interface TriggerCandidate {
    readonly project: string;
    readonly trigger_source: 'gcp_api_event' | 'github_deployment' | 'cve_drop';
    readonly event_ref: string;
  }

  const allCandidates: TriggerCandidate[] = [];

  // 1. Recent GCP cloud configuration events on configured GCP collector feeds.
  const gcpEvents = await tx<{ source: string; latest_id: string }[]>`
    select source, max(id)::text as latest_id
    from events
    where source = any(${sources}::text[])
      and action = 'cloud_config_changed'
      and at >= ${lookback}
      and at <= ${now}
    group by source`;
  for (const row of gcpEvents) {
    const project = bySource.get(row.source);
    if (project) {
      allCandidates.push({
        project,
        trigger_source: 'gcp_api_event',
        event_ref: `auto:gcp_api_event:${project}:${row.latest_id}`,
      });
    }
  }

  // 2. Recent production GitHub deployments scoped to enabled production GCP accounts.
  const prodDeploys = await tx<{ repo_name: string; commit_sha: string }[]>`
    select repo_name, commit_sha
    from deployed_commits
    where environment = 'production'
      and provider = 'github'
      and deployed_at >= ${lookback}
      and deployed_at <= ${now}
    order by deployed_at desc, repo_name asc
    limit 1`;
  const latestDeploy = prodDeploys[0];
  if (latestDeploy) {
    const prodAccounts = await tx<{ account_key: string }[]>`
      select account_key
      from cloud_accounts
      where provider = 'gcp'
        and enabled = true
        and environment = 'production'
        and account_key = any(${projects}::text[])
      order by account_key asc
      limit ${MAX_DEPLOY_FANOUT}`;
    for (const acct of prodAccounts) {
      allCandidates.push({
        project: acct.account_key,
        trigger_source: 'github_deployment',
        event_ref: `auto:github_deployment:${acct.account_key}:${latestDeploy.repo_name}:${latestDeploy.commit_sha.slice(0, 12)}`,
      });
    }
  }

  // 3. Recent critical or KEV vulnerability claims (including new KEV promotions & GHSA aliases)
  // ordered by trigger recency rather than lexicographic vuln_id.
  const cveDrops = await tx<{ account_key: string; vuln_id: string; trigger_epoch: string }[]>`
    with matched as (
      select
        ca.account_key,
        sc.vuln_id,
        greatest(
          sc.first_seen_at,
          coalesce(direct_sig.kev_added_at, sc.first_seen_at),
          coalesce(alias_sig.kev_added_at, sc.first_seen_at)
        ) as triggered_at,
        (
          (
            sc.first_seen_at >= ${lookback}
            and sc.first_seen_at <= ${now}
            and (sc.severity = 'critical' or direct_sig.kev is true or alias_sig.kev is true)
          )
          or (
            direct_sig.kev is true
            and direct_sig.kev_added_at >= ${lookback}
            and direct_sig.kev_added_at <= ${now}
          )
          or (
            alias_sig.kev is true
            and alias_sig.kev_added_at >= ${lookback}
            and alias_sig.kev_added_at <= ${now}
          )
        ) as eligible
      from software_cves sc
      join cloud_accounts ca on ca.id = sc.cloud_account_id
      left join intel_signals direct_sig on direct_sig.cve = sc.vuln_id and direct_sig.kev = true
      left join lateral (
        select s2.kev, s2.kev_added_at
        from intel_items i
        join intel_signals s2
          on s2.kev = true and (i.key = s2.cve or i.identifiers ? s2.cve)
        where i.key = sc.vuln_id or i.identifiers ? sc.vuln_id
        order by s2.kev_added_at desc nulls last
        limit 1
      ) alias_sig on true
      where ca.provider = 'gcp'
        and ca.account_key = any(${projects}::text[])
        and sc.withdrawn_at is null
    )
    select distinct on (account_key)
      account_key,
      vuln_id,
      floor(extract(epoch from triggered_at))::bigint::text as trigger_epoch
    from matched
    where eligible
    order by account_key asc, triggered_at desc, vuln_id desc`;
  for (const row of cveDrops) {
    allCandidates.push({
      project: row.account_key,
      trigger_source: 'cve_drop',
      event_ref: `auto:cve_drop:${row.account_key}:${row.vuln_id}:${row.trigger_epoch}`,
    });
  }

  if (allCandidates.length === 0) return 0;

  // Filter out already-seen event_refs and currently queued/running projects BEFORE coalescing so
  // a completed trigger from one class never starves an unseen trigger from another class.
  const refs = [...new Set(allCandidates.map((c) => c.event_ref))];
  const candidateProjects = [...new Set(allCandidates.map((c) => c.project))];
  const [seenRefRows, busyProjectRows] = await Promise.all([
    tx<{ event_ref: string }[]>`
      select distinct event_ref from rescan_requests
      where event_ref = any(${refs}::text[])`,
    tx<{ cloud_project: string }[]>`
      select distinct cloud_project from rescan_requests
      where cloud_project = any(${candidateProjects}::text[])
        and status in ('queued', 'running')`,
  ]);
  const seenRefs = new Set(seenRefRows.map((r) => r.event_ref));
  const busyProjects = new Set(busyProjectRows.map((r) => r.cloud_project));

  const chosen = new Map<string, TriggerCandidate>();
  for (const c of allCandidates) {
    if (seenRefs.has(c.event_ref) || busyProjects.has(c.project) || chosen.has(c.project)) continue;
    chosen.set(c.project, c);
  }
  if (chosen.size === 0) return 0;

  let queued = 0;
  for (const [project, trigger] of chosen) {
    await tx`
      update rescan_requests
      set status = 'failed', completed_at = ${now},
          reason = ${`Dropped, because ${MAX_QUEUED_RESCANS} newer requests were waiting.`}
      where status = 'queued' and id in (
        select id from rescan_requests where status = 'queued'
        order by requested_at desc, id desc offset ${MAX_QUEUED_RESCANS - 1}
      )`;
    const [reused] = await tx<{ id: string }[]>`
      select id from rescan_requests where status in ('completed', 'failed')
      order by requested_at desc, id desc offset ${MAX_ENDED_RESCANS - 1} limit 1`;
    const row = {
      trigger_source: trigger.trigger_source,
      resource_group: project,
      cloud_project: project,
      target_resource_uids: [] as string[],
      event_ref: trigger.event_ref,
      requested_by_kind: 'system' as const,
      requested_by_id: null,
      requested_at: now,
    };
    if (reused === undefined) {
      await tx`insert into rescan_requests ${tx(row)}`;
    } else {
      await tx`
        update rescan_requests set ${tx(row)}, id = gen_random_uuid(),
          status = 'queued', sources = '{}', started_at = null, completed_at = null,
          reason = null
        where id = ${reused.id}`;
    }
    queued += 1;
  }
  return queued;
}

/** Tests inject the settings and a local fixture reader. */
export async function runRescans(
  db: Sql,
  now: Date,
  env: Environment,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<void> {
  if (signal?.aborted) return;
  const feeds = configuredFeeds(env).filter(
    (feed): feed is RemoteFeed => feed.provider === 'gcp' && feed.configured && 'credential' in feed
  );
  const inTurn = <T>(
    run: (tx: TransactionSql, enabled: boolean, autoEvents: boolean) => Promise<T>
  ) =>
    db.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(hashtextextended('panoptes:rescan_requests', 0))`;
      const settings = await inventorySettings(tx);
      return run(tx, settings.rescans_enabled, settings.auto_rescan_on_events);
    });
  const claims = await inTurn(async (tx, enabled, autoEvents) => {
    if (enabled && autoEvents) {
      await enqueueEventDrivenRescans(tx, now, feeds);
    }
    const open = await settle(tx, now, feeds, enabled);
    if (!enabled || open.length === 0) return [];
    const taken = await takeInventoriesNow(tx, now, [
      ...new Set(open.flatMap(({ pending }) => pending)),
    ]);
    const sources = new Set(taken.map((claim) => claim.source));
    const started = open.filter(({ pending }) => pending.some((source) => sources.has(source)));
    await tx`
      update rescan_requests
      set status = 'running', started_at = coalesce(started_at, ${now})
      where id = any(${started.map(({ id }) => id)}::uuid[])`;
    return taken;
  });
  if (claims.length === 0 || signal?.aborted) return;
  const bySource = new Map(feeds.map((feed) => [feed.source, feed]));
  const outcomes = await Promise.allSettled(
    claims.map((claim) => inventory(db, now, bySource.get(claim.source)!, claim, fetcher, signal))
  );
  if (signal?.aborted) return;
  await inTurn((tx, enabled) => settle(tx, now, feeds, enabled));
  if (outcomes.some((outcome) => outcome.status === 'rejected')) {
    throw new Error('could not store a requested listing');
  }
}

export async function rescansCycle(db: Sql, now: Date, signal?: AbortSignal): Promise<void> {
  await runRescans(db, now, process.env, fetch, signal);
}
