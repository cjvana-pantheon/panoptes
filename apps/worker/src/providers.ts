// The read-only provider cycle. Poll five scopes per tick so a large set cannot
// monopolize the worker. A claim expires if the process dies. No connection to
// Postgres is held while a provider answers.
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
  type ProviderFeedRow,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { activity } from './providers/activity.js';
import { collectAuth0 } from './providers/auth0.js';
import { collectAws } from './providers/aws.js';
import { collectAzure } from './providers/azure.js';
import type { CloudAccountSnapshot } from './providers/cloud-types.js';
import { collectDatadog } from './providers/datadog.js';
import { github, netlify, netlifyPublication, type Snapshot } from './providers/deployment.js';
import { collectGcp } from './providers/gcp.js';
import { collectGitLab } from './providers/gitlab.js';
import { collectGoogleWorkspace } from './providers/google-workspace.js';
import { localSnapshot, SnapshotFailure } from './providers/local.js';
import { collectOkta } from './providers/okta.js';
import { ReadError, reader } from './providers/read.js';
import { collectSentry } from './providers/sentry.js';
import {
  configuredFeeds,
  type Feed,
  type EnabledFeed,
  type Environment,
} from './providers/settings.js';
import { collectVercel } from './providers/vercel.js';

const MINUTE = 60_000;
const POLL = 5 * MINUTE;
const MAX_TARGETS_PER_TICK = 5;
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

async function persistCloudSnapshot(
  tx: TransactionSql,
  snapshot: CloudAccountSnapshot,
  now: Date
): Promise<void> {
  if (snapshot.resources.length === 0 && snapshot.checks.length === 0) return;
  const [account] = await tx<{ id: string }[]>`
    insert into cloud_accounts
      (provider, account_key, display_name, environment, enabled, last_scanned_at, last_status, updated_at)
    values
      (${snapshot.provider}, ${snapshot.accountKey}, ${snapshot.displayName.slice(0, 160)},
       'production', true, ${now}, 'ok', ${now})
    on conflict (provider, account_key) do update set
      display_name = excluded.display_name,
      last_scanned_at = excluded.last_scanned_at,
      last_status = excluded.last_status,
      updated_at = excluded.updated_at
    returning id`;
  const accountId = account?.id;
  if (!accountId) return;

  const resourceIds = new Map<string, string>();
  for (const res of snapshot.resources) {
    const [saved] = await tx<{ id: string }[]>`
      insert into cloud_resources
        (cloud_account_id, provider, resource_kind, resource_uid, name, region,
         exposure, crown_jewel, tags, posture_attrs, last_seen_at)
      values
        (${accountId}, ${snapshot.provider}, ${res.resourceKind}, ${res.resourceUid.slice(0, 400)},
         ${res.name.slice(0, 300)}, ${res.region ? res.region.slice(0, 80) : null},
         ${res.exposure}, ${res.crownJewel ?? false}, ${tx.json(res.tags ?? {})},
         ${tx.json(res.postureAttrs)}, ${now})
      on conflict (cloud_account_id, resource_kind, resource_uid) do update set
        name = excluded.name,
        region = excluded.region,
        exposure = excluded.exposure,
        crown_jewel = excluded.crown_jewel,
        tags = excluded.tags,
        posture_attrs = excluded.posture_attrs,
        last_seen_at = excluded.last_seen_at
      returning id`;
    if (saved?.id) resourceIds.set(res.resourceUid, saved.id);
  }

  for (const check of snapshot.checks) {
    const resourceId = check.resourceUid ? (resourceIds.get(check.resourceUid) ?? null) : null;
    await tx`
      insert into posture_checks
        (cloud_account_id, cloud_resource_id, engine, check_id, title, severity, status, evidence, checked_at)
      values
        (${accountId}, ${resourceId}, 'cspm', ${check.checkId}, ${check.title.slice(0, 300)},
         ${check.severity}, ${check.status}, ${tx.json(check.evidence)}, ${now})`;
  }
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
    const claimed = await tx`
      with due as (
        select source from provider_feeds
        where configured and next_attempt_at<=${now}
        order by next_attempt_at,source limit ${MAX_TARGETS_PER_TICK} for update skip locked
      )
      update provider_feeds p set lease_id=${randomUUID()}, last_attempt_at=${now},
        next_attempt_at=${after(now, MINUTE)}
      from due where p.source=due.source returning p.*`;
    return claimed.map((row) => providerFeedRow.parse(row));
  });
}

type Batch<Events = Snapshot['events']> = {
  events: Events;
  through: Date;
  deployment?: Snapshot['deployment'];
  alerts?: DependabotAlert[];
  cloudSnapshot?: CloudAccountSnapshot;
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
    const issue = result instanceof ReadError ? result.kind : null;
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
      const next = now.getTime() - result.through.getTime() > 10 * MINUTE ? MINUTE : POLL;
      await tx`update provider_feeds set lease_id=null,last_error=null,last_ok_at=${checkedAt},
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
    if (signal?.aborted) return;
    const outcomes = await Promise.allSettled(
      claims.map(async (row) => {
        const feed = feeds.find((f) => f.source === row.source);
        if (!feed?.configured) throw new Error('no configured feed');
        await poll(db, now, feed, row, fetcher, directory, signal);
      })
    );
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
