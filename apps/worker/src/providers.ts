// The read-only provider cycle. Poll five scopes per tick so a large set cannot
// monopolize the worker, plus a separate share for GCP projects, which can number in the
// hundreds. What runs in a GCP project is listed less often than its audit log is read, on its
// own claim, so neither waits for or fails with the other. A claim expires if the process dies.
// No connection to Postgres is held while a provider answers.
import { randomUUID } from 'node:crypto';
import {
  HOSTED_DRIFT,
  SCAN_LEASE_SECONDS,
  enqueueScanJob,
  eventInputSchema,
  ingestEvents,
  saveDependabotSnapshot,
} from '@panoptes/capabilities';
import {
  PanoptesError,
  providerFeedRow,
  type DependabotAlert,
  type ProviderError,
  type ProviderFeedRow,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { persistCloudSnapshot } from './cloud-snapshot.js';
import { activity } from './providers/activity.js';
import { collectAuth0 } from './providers/auth0.js';
import { collectAws } from './providers/aws.js';
import { collectAzure } from './providers/azure.js';
import type { CloudAccountSnapshot } from './providers/cloud-types.js';
import { collectDatadog } from './providers/datadog.js';
import { github, netlify, netlifyPublication, type Snapshot } from './providers/deployment.js';
import { collectGcpInventory } from './providers/gcp-inventory.js';
import { collectGcp } from './providers/gcp.js';
import { collectGitLab } from './providers/gitlab.js';
import { collectGoogleWorkspace } from './providers/google-workspace.js';
import { localSnapshot, SnapshotFailure } from './providers/local.js';
import { collectOkta } from './providers/okta.js';
import { collectionWindow, ReadError, reader } from './providers/read.js';
import { collectSentry } from './providers/sentry.js';
import {
  configuredFeeds,
  type Feed,
  type EnabledFeed,
  type Environment,
  type RemoteFeed,
} from './providers/settings.js';
import { collectVercel } from './providers/vercel.js';

const MINUTE = 60_000;
const POLL = 5 * MINUTE;
const MAX_TARGETS_PER_TICK = 5;
const MAX_GCP_TARGETS_PER_TICK = 50;
const GCP_POLLS_AT_ONCE = 25;
const MAX_INVENTORIES_PER_TICK = 10;
// Longer than collectGcpInventory can take, so a second worker never lists the same project.
const INVENTORY_LEASE = 3 * MINUTE;
const INVENTORY_RETRY = 15 * MINUTE;
/** How soon after one listing of a project began a rescan request may start the next. */
const RESCAN_SPACING = 5 * MINUTE;
/** Delay before a post-deploy drift.hosted check runs so CDN headers/CSP propagate. */
export const DEPLOYMENT_DRIFT_DELAY_MS = 60_000;
const after = (now: Date, ms: number) => new Date(now.getTime() + ms);

async function resolveDeployedRepoName(
  tx: TransactionSql,
  feed: EnabledFeed,
  sha: string,
  previousSha: string | null,
  deployEnv: 'staging' | 'production'
): Promise<string> {
  if (feed.provider === 'github') {
    const httpsUrl = `https://github.com/${feed.resource}`;
    const [matched] = await tx<{ name: string }[]>`
      select name from repos
      where lower(name) = ${feed.resource}
         or lower(url) in (${httpsUrl}, ${httpsUrl + '.git'})
      order by enabled desc, name collate "C"
      limit 1`;
    return matched?.name ?? feed.resource;
  }
  if (feed.provider === 'gitlab') {
    const origin = 'origin' in feed && feed.origin ? feed.origin : 'https://gitlab.com';
    const httpsUrl = `${origin}/${feed.resource}`.toLowerCase();
    const [matched] = await tx<{ name: string }[]>`
      select name from repos
      where lower(name) = ${feed.resource}
         or lower(url) in (${httpsUrl}, ${httpsUrl + '.git'})
      order by enabled desc, name collate "C"
      limit 1`;
    return matched?.name ?? feed.resource;
  }
  const [fromSync] = await tx<{ name: string }[]>`
    select name from repos
    where exists (
      select 1 from jsonb_each(sync_state) kv where kv.value ->> 'commit' = ${sha}
    )
    order by enabled desc, name collate "C"
    limit 1`;
  if (fromSync?.name) return fromSync.name;
  const [fromReport] = await tx<{ name: string }[]>`
    select r.name
    from intake_reports ir
    join repos r on lower(r.name) = lower(ir.repository)
    where ir.commit_sha = ${sha}
    order by r.enabled desc, ir.created_at desc, ir.id desc
    limit 1`;
  if (fromReport?.name) return fromReport.name;
  if (previousSha !== null) {
    const [fromPriorDeploy] = await tx<{ repo_name: string }[]>`
      select repo_name from deployed_commits
      where environment = ${deployEnv} and commit_sha = ${previousSha}
      order by updated_at desc
      limit 1`;
    if (fromPriorDeploy?.repo_name) return fromPriorDeploy.repo_name;
    const [fromPriorSync] = await tx<{ name: string }[]>`
      select name from repos
      where exists (
        select 1 from jsonb_each(sync_state) kv where kv.value ->> 'commit' = ${previousSha}
      )
      order by enabled desc, name collate "C"
      limit 1`;
    if (fromPriorSync?.name) return fromPriorSync.name;
  }
  const [byLabel] = await tx<{ name: string }[]>`
    select name from repos
    where lower(name) = lower(${feed.label})
    order by enabled desc, name collate "C"
    limit 1`;
  if (byLabel?.name) return byLabel.name;
  const enabledRepos = await tx<{ name: string }[]>`
    select name from repos where enabled order by name collate "C" limit 2`;
  if (enabledRepos.length === 1 && enabledRepos[0] !== undefined) return enabledRepos[0].name;
  return feed.label.slice(0, 200);
}

async function take(db: Sql, now: Date, feeds: Feed[]): Promise<ProviderFeedRow[]> {
  return db.begin(async (tx) => {
    await tx`select pg_advisory_xact_lock(hashtextextended('provider_feeds.poll',0))`;
    // Keep history and resume points, but invalidate any in-flight read when
    // its operator removed this scope. Disabled sources are never live.
    await tx`update provider_feeds set current_scope=false,configured=false,lease_id=null
      where current_scope and not(source = any(${feeds.map((f) => f.source)}::text[]))`;
    const configured = feeds.map((f) => ({
      source: f.source,
      provider: f.provider,
      label: f.label,
      configured: f.configured,
      last_error: f.configured ? null : f.error,
      created_at: now,
      next_attempt_at: now,
    }));
    await tx`insert into provider_feeds ${tx(configured)}
      on conflict (source) do update set current_scope=true, configured=excluded.configured,
      label=excluded.label,
      last_error=case when excluded.configured
        then provider_feeds.last_error else excluded.last_error end,
      next_attempt_at=case when provider_feeds.current_scope then provider_feeds.next_attempt_at
        else excluded.next_attempt_at end
      where not provider_feeds.current_scope or provider_feeds.label<>excluded.label
        or provider_feeds.configured<>excluded.configured
        or (not excluded.configured and provider_feeds.last_error is distinct from excluded.last_error)`;
    const claim = (gcp: boolean, limit: number) => tx`
      with due as (
        select source from provider_feeds
        where configured and next_attempt_at<=${now} and (provider = 'gcp') = ${gcp}
        order by next_attempt_at,source limit ${limit} for update skip locked
      )
      update provider_feeds p set lease_id=${randomUUID()}, last_attempt_at=${now},
        next_attempt_at=${after(now, MINUTE)}
      from due where p.source=due.source returning p.*`;
    const claimed = [
      ...(await claim(false, MAX_TARGETS_PER_TICK)),
      ...(await claim(true, MAX_GCP_TARGETS_PER_TICK)),
    ];
    return claimed.map((row) => providerFeedRow.parse(row));
  });
}

export interface InventoryClaim {
  readonly source: string;
  readonly inventory_lease_id: string;
}

async function takeInventories(db: Sql, now: Date): Promise<InventoryClaim[]> {
  return db<InventoryClaim[]>`
    with due as (
      select source from provider_feeds
      where configured and provider = 'gcp'
        and (inventory_next_at is null or inventory_next_at <= ${now})
        and (inventory_retry_at is null or inventory_retry_at <= ${now})
      order by inventory_next_at nulls first, source
      limit ${MAX_INVENTORIES_PER_TICK} for update skip locked
    )
    update provider_feeds p set inventory_lease_id = gen_random_uuid(),
      inventory_next_at = ${after(now, INVENTORY_LEASE)}
    from due where p.source = due.source returning p.source, p.inventory_lease_id`;
}

/**
 * Claims projects ahead of their turn, in the order given. It leaves out one that is being listed,
 * was listed a moment ago, or whose provider asked to wait.
 */
export async function takeInventoriesNow(
  tx: TransactionSql,
  now: Date,
  sources: readonly string[]
): Promise<InventoryClaim[]> {
  return tx<InventoryClaim[]>`
    with due as (
      select source from provider_feeds
      where configured and provider = 'gcp' and source = any(${[...sources]}::text[])
        and (inventory_lease_id is null or inventory_next_at <= ${now})
        and (inventory_retry_at is null or inventory_retry_at <= ${now})
        and (inventory_listed_at is null or inventory_listed_at <= ${after(now, -RESCAN_SPACING)})
      order by array_position(${[...sources]}::text[], source)
      limit ${MAX_INVENTORIES_PER_TICK} for update skip locked
    )
    update provider_feeds p set inventory_lease_id = gen_random_uuid(),
      inventory_next_at = ${after(now, INVENTORY_LEASE)}
    from due where p.source = due.source returning p.source, p.inventory_lease_id`;
}

const RETRIED_SOON = new Set<ProviderError | null>([
  'rate_limited',
  'unreachable',
  'http_error',
  'window_full',
]);

export async function inventory(
  db: Sql,
  now: Date,
  feed: RemoteFeed,
  claim: InventoryClaim,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<void> {
  const snapshot = await collectGcpInventory(feed, now, fetcher, signal);
  if (signal?.aborted) return;
  const cadence = Number(feed.options?.inventoryMinutes) * MINUTE;
  const retry = Object.values(snapshot.sections ?? {}).some(({ error }) => RETRIED_SOON.has(error));
  const wait = Math.max(
    retry ? Math.min(cadence, INVENTORY_RETRY) : cadence,
    snapshot.retryAfterMs ?? 0
  );
  await db.begin(async (tx) => {
    const held = await tx`
      select 1 from provider_feeds
      where source = ${feed.source} and configured
        and inventory_lease_id = ${claim.inventory_lease_id} for update`;
    if (held.length === 0) return;
    const saved = await persistCloudSnapshot(tx, snapshot, now);
    await tx`update provider_feeds
      set inventory_lease_id = null, inventory_next_at = ${after(now, wait)},
        inventory_listed_at = ${now},
        inventory_retry_at = ${snapshot.retryAfterMs ? after(now, snapshot.retryAfterMs) : null}
      where source = ${feed.source}`;
    if (saved?.changed) {
      const sections = Object.fromEntries(
        Object.entries(snapshot.sections ?? {}).map(([name, { status, error, items }]) => [
          name,
          { status, error, items },
        ])
      );
      await tx`insert into audit_log (at,actor_kind,capability,outcome,target_kind,target_id,args)
        values (${now},'system','providers.inventory',${saved.status === 'ok' ? 'ok' : 'error'},
          'cloud_account',${`${snapshot.provider}:${snapshot.accountKey}`},
          ${tx.json({ status: saved.status, sections })})`;
    }
  });
}

type Batch<Events = Snapshot['events']> = {
  events: Events;
  through: Date;
  deployment?: Snapshot['deployment'];
  alerts?: DependabotAlert[];
  cloudSnapshot?: CloudAccountSnapshot;
  retryAfterMs?: number;
  logUnread?: boolean;
};

async function collect(
  feed: EnabledFeed,
  now: Date,
  previous: ProviderFeedRow,
  fetcher: typeof fetch,
  directory: string,
  signal?: AbortSignal
): Promise<Batch> {
  if ('local' in feed) {
    const { snapshot, through } = await localSnapshot(feed, directory, now);
    if (snapshot.provider === 'dependabot') return { through, alerts: snapshot.alerts, events: [] };
    return { ...netlifyPublication(feed, snapshot.site, through, previous), through };
  }
  switch (feed.provider) {
    case 'github': {
      const read = reader(feed, now, fetcher, signal);
      return { ...(await github(feed, read)), through: now };
    }
    case 'netlify': {
      const read = reader(feed, now, fetcher, signal);
      return { ...(await netlify(feed, read, now, previous)), through: now };
    }
    case 'supabase':
    case 'cloudflare':
    case 'stripe': {
      const read = reader(feed, now, fetcher, signal);
      return activity(feed, read, now, previous.collected_through, previous.created_at);
    }
    case 'aws':
      return collectAws(
        feed,
        now,
        previous.collected_through,
        previous.created_at,
        fetcher,
        signal
      );
    case 'gcp':
      return collectGcp(
        feed,
        now,
        previous.collected_through,
        previous.created_at,
        fetcher,
        signal
      );
    case 'azure':
      return collectAzure(
        feed,
        now,
        previous.collected_through,
        previous.created_at,
        fetcher,
        signal
      );
    case 'gitlab':
      return collectGitLab(
        feed,
        now,
        previous.collected_through,
        previous.created_at,
        fetcher,
        signal
      );
    case 'vercel':
      return collectVercel(
        feed,
        now,
        previous.collected_through,
        previous.created_at,
        fetcher,
        signal
      );
    case 'okta':
      return collectOkta(
        feed,
        now,
        previous.collected_through,
        previous.created_at,
        fetcher,
        signal
      );
    case 'auth0':
      return collectAuth0(
        feed,
        now,
        previous.collected_through,
        previous.created_at,
        fetcher,
        signal
      );
    case 'google_workspace':
      return collectGoogleWorkspace(
        feed,
        now,
        previous.collected_through,
        previous.created_at,
        fetcher,
        signal
      );
    case 'sentry':
      return collectSentry(
        feed,
        now,
        previous.collected_through,
        previous.created_at,
        fetcher,
        signal
      );
    case 'datadog':
      return collectDatadog(
        feed,
        now,
        previous.collected_through,
        previous.created_at,
        fetcher,
        signal
      );
  }
}

async function store(
  tx: TransactionSql,
  feed: EnabledFeed,
  batch: Batch<ReturnType<typeof eventInputSchema.parse>[]>,
  now: Date
) {
  const { alerts, cloudSnapshot } = batch;
  if (alerts === undefined) {
    if (cloudSnapshot !== undefined) {
      await persistCloudSnapshot(tx, cloudSnapshot, now);
    }
    return { ...batch, ...(await ingestEvents(tx, batch.events)) };
  }

  // A rejected alert can follow earlier writes. Keep the claim while reverting
  // those writes and recording the failed attempt in the same transaction.
  try {
    const inserted = await tx.savepoint((scope) =>
      saveDependabotSnapshot(scope, {
        source: feed.source,
        repository: feed.resource,
        checkedAt: batch.through,
        alerts,
      })
    );
    return { ...batch, received: alerts.length, inserted };
  } catch (error) {
    if (
      error instanceof PanoptesError &&
      ['invalid_input', 'conflict', 'not_found'].includes(error.code)
    )
      return new ReadError('malformed');
    throw error;
  }
}

async function poll(
  db: Sql,
  now: Date,
  feed: EnabledFeed,
  previous: ProviderFeedRow,
  fetcher: typeof fetch,
  directory: string,
  signal?: AbortSignal
): Promise<void> {
  if (signal?.aborted) return;
  let batch: Batch<ReturnType<typeof eventInputSchema.parse>[]> | ReadError;
  try {
    const raw = await collect(feed, now, previous, fetcher, directory, signal);
    batch = {
      ...raw,
      events: raw.events.map((e) => eventInputSchema.parse(e)),
    };
  } catch (error) {
    if (signal?.aborted) return;
    if (error instanceof ReadError) batch = error;
    else if (error instanceof z.ZodError) batch = new ReadError('malformed');
    else throw error;
  }
  if (signal?.aborted) return;
  await db.begin(async (tx) => {
    const held = await tx`select 1 from provider_feeds where source=${feed.source} and configured
        and lease_id=${previous.lease_id} for update`;
    if (held.length === 0) return;
    const observedAt =
      batch instanceof SnapshotFailure
        ? batch.observedAt
        : 'local' in feed && !(batch instanceof ReadError)
          ? batch.through
          : null;
    // A delayed file cannot replace a newer local failure, or a successful
    // direct Netlify read recorded while this same site used credentials.
    if (
      observedAt !== null &&
      ((previous.last_snapshot_at !== null && observedAt <= previous.last_snapshot_at) ||
        (previous.collected_through !== null && observedAt <= previous.collected_through))
    ) {
      await tx`update provider_feeds set lease_id=null,next_attempt_at=${after(now, POLL)}
        where source=${feed.source}`;
      return;
    }
    const lastSnapshotAt = observedAt ?? previous.last_snapshot_at;
    const result = batch instanceof ReadError ? batch : await store(tx, feed, batch, now);
    let inserted = 0;
    let received = 0;
    let change = false;
    // A provider that refused part of a read is shown as rate limited, also when rows were stored.
    const issue =
      result instanceof ReadError
        ? result.kind
        : result.retryAfterMs !== undefined
          ? 'rate_limited'
          : null;
    if (result instanceof ReadError) {
      // Failed or partial reads cannot replace a previously known revision,
      // cursor, or last successful counts.
      await tx`update provider_feeds set lease_id=null,last_error=${issue},
        last_snapshot_at=${lastSnapshotAt},
        next_attempt_at=${after(now, Math.max(POLL, result.retryMs))}
        where source=${feed.source}`;
    } else {
      inserted = result.inserted;
      received = result.received;
      const checkedAt = 'local' in feed ? result.through : now;
      // A log that stays down must still reach the inbox as a feed that does not update, although
      // the rest of the read is stored. Without a checkpoint, the first window is where it starts.
      const stuck =
        result.logUnread === true &&
        result.through <=
          (previous.collected_through ?? collectionWindow(now, null, previous.created_at).from);
      const lastOkAt = stuck ? previous.last_ok_at : checkedAt;
      const deployment = result.deployment;
      const sha = deployment?.commit_sha ?? null;
      const prior =
        previous.commit_sha !== null && sha !== previous.commit_sha
          ? previous.commit_sha
          : previous.previous_sha;
      change =
        sha !== previous.commit_sha ||
        (deployment?.deployment_state ?? null) !== previous.deployment_state ||
        (deployment?.deployment_environment ?? null) !== previous.deployment_environment ||
        deployment?.deployment_at?.getTime() !== previous.deployment_at?.getTime();
      let usable = 'local' in feed ? null : previous.last_usable_at;
      for (const event of result.events) {
        if (
          ((event.action === 'sign_in_failed' &&
            event.ip !== undefined &&
            event.target?.id !== undefined) ||
            (event.actor.kind === 'user' &&
              event.actor.id !== undefined &&
              event.outcome === 'success')) &&
          (usable === null || usable < event.at)
        )
          usable = event.at;
      }
      const behind = now.getTime() - result.through.getTime() > 10 * MINUTE;
      const next =
        result.retryAfterMs !== undefined
          ? Math.max(POLL, result.retryAfterMs)
          : behind
            ? MINUTE
            : POLL;
      await tx`update provider_feeds set lease_id=null,last_error=${issue},last_ok_at=${lastOkAt},
        last_snapshot_at=${lastSnapshotAt},
        next_attempt_at=${after(now, next)}, collected_through=${result.through},
        last_usable_at=${usable},last_received=${received},last_inserted=${inserted},
        inserted_total=inserted_total+${inserted},
        deployment_state=${deployment?.deployment_state ?? null},
        deployment_environment=${deployment?.deployment_environment ?? null},
        deployment_at=${deployment?.deployment_at ?? null},
        commit_sha=${sha},previous_sha=${prior}
        where source=${feed.source}`;
      const deployEnv = deployment?.deployment_environment ?? null;
      const isLiveDeploy =
        ((feed.provider === 'netlify' || feed.provider === 'vercel') &&
          deployment?.deployment_state === 'published') ||
        ((feed.provider === 'github' || feed.provider === 'gitlab') &&
          (deployment?.deployment_state === 'success' ||
            deployment?.deployment_state === 'published')) ||
        result.events.some((event) => event.action === 'deployment_published');
      if (
        (feed.provider === 'netlify' ||
          feed.provider === 'github' ||
          feed.provider === 'gitlab' ||
          feed.provider === 'vercel') &&
        sha !== null &&
        (deployEnv === 'staging' || deployEnv === 'production') &&
        isLiveDeploy &&
        change
      ) {
        const repoName = await resolveDeployedRepoName(
          tx,
          feed,
          sha,
          previous.commit_sha,
          deployEnv
        );
        const deployedAt = deployment?.deployment_at ?? checkedAt;
        if (feed.provider === 'netlify' || feed.provider === 'github') {
          await tx`
            insert into deployed_commits
              (repo_name, environment, commit_sha, provider, deployment_url, deployed_at, updated_at)
            values
              (${repoName}, ${deployEnv}, ${sha}, ${feed.provider}, null, ${deployedAt}, ${now})
            on conflict (repo_name, environment) do update set
              commit_sha = excluded.commit_sha,
              provider = excluded.provider,
              deployment_url = excluded.deployment_url,
              deployed_at = excluded.deployed_at,
              updated_at = excluded.updated_at
            where excluded.deployed_at >= deployed_commits.deployed_at
               or (
                 ${previous.commit_sha}::text is not null
                 and deployed_commits.provider = excluded.provider
                 and deployed_commits.commit_sha = ${previous.commit_sha}
               )`;
        }
        await enqueueScanJob(
          { db: tx, actor: { kind: 'system' }, now },
          {
            kind: HOSTED_DRIFT,
            payload: { trigger: 'deployment', repo: repoName, environment: deployEnv },
            dedupe_key: `${HOSTED_DRIFT}:deploy:${deployEnv}`,
            priority: -20,
            lease_seconds: SCAN_LEASE_SECONDS,
            run_after: after(now, DEPLOYMENT_DRIFT_DELAY_MS),
          }
        );
      }
    }
    // Like events.ingest, a retry or replay with no new information leaves no
    // audit noise. The first read and transitions into and out of errors do.
    if (
      inserted > 0 ||
      change ||
      // A complete result can lose alerts without adding or updating any.
      (feed.provider === 'dependabot' && issue === null && previous.last_received !== received) ||
      previous.last_error !== issue ||
      (previous.last_ok_at === null && issue === null)
    ) {
      const summary = {
        provider: feed.provider,
        inserted,
        received,
        error: issue,
        revision_changed: change,
      };
      await tx`insert into audit_log (at,actor_kind,capability,outcome,target_kind,target_id,args)
        values (${now},'system','providers.collect',${issue === null ? 'ok' : 'error'},
          'provider_feed',${feed.source},${tx.json(summary)})`;
    }
  });
}

/** Tests inject a local fixture reader and settings. No existing API token or
 * system setting can enable a managed feed by accident. */
export async function collectProviders(
  db: Sql,
  now: Date,
  env: Environment,
  fetcher: typeof fetch,
  directory = '/run/panoptes/providers',
  signal?: AbortSignal
): Promise<void> {
  if (signal?.aborted) return;
  try {
    const feeds = configuredFeeds(env);
    const claims = await take(db, now, feeds);
    const inventories = await takeInventories(db, now);
    if (signal?.aborted) return;
    const bySource = new Map(feeds.map((f) => [f.source, f]));
    const pollFeed = async (row: ProviderFeedRow) => {
      const feed = bySource.get(row.source);
      if (!feed?.configured) throw new Error('no configured feed');
      await poll(db, now, feed, row, fetcher, directory, signal);
    };
    const projects = claims.filter((row) => row.provider === 'gcp').values();
    const outcomes = (
      await Promise.all([
        Promise.allSettled(claims.filter((row) => row.provider !== 'gcp').map(pollFeed)),
        Promise.all(
          Array.from({ length: GCP_POLLS_AT_ONCE }, async () => {
            const settled: PromiseSettledResult<void>[] = [];
            for (const row of projects) {
              settled.push(...(await Promise.allSettled([pollFeed(row)])));
            }
            return settled;
          })
        ).then((lanes) => lanes.flat()),
        Promise.allSettled(
          inventories.map(async (claim) => {
            const feed = bySource.get(claim.source);
            if (!feed?.configured || !('credential' in feed)) throw new Error('no configured feed');
            await inventory(db, now, feed, claim, fetcher, signal);
          })
        ),
      ])
    ).flat();
    if (signal?.aborted) return;
    if (outcomes.some((result) => result.status === 'rejected')) throw new Error('checkpoint');
  } catch {
    if (signal?.aborted) return;
    throw new Error('could not store provider collection state');
  }
}

export async function providersCycle(db: Sql, now: Date, signal?: AbortSignal): Promise<void> {
  await collectProviders(db, now, process.env, fetch, undefined, signal);
}
