// Read-only Vercel collector (https://api.vercel.com).
// Reads project metadata, production/preview deployments (emitting Deployment snapshot for
// deployed_commits / drift.hosted), project domains, and team audit events.
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import type { Deployment } from './deployment.js';
import { currentDeployment } from './deployment-snapshot.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const VERCEL_ORIGIN = 'https://api.vercel.com';
const DEPLOYMENTS = 10;
const OLDER_DEPLOYMENTS = 100;

const shaSchema = z
  .string()
  .regex(/^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/)
  .transform((v) => v.toLowerCase());

const vercelProjectSchema = z.object({
  id: z.string().min(1).max(160),
  name: z.string().min(1).max(160),
});

const vercelDeploymentsSchema = z.object({
  deployments: z
    .array(
      z.object({
        uid: z.string().min(1).max(160),
        state: z.string().optional(),
        readyState: z.string().optional(),
        readySubstate: z.string().optional(),
        target: z.string().nullish(),
        created: z.number().int().positive(),
        ready: z.number().int().positive().optional(),
        creator: z.object({ uid: z.string().optional() }).optional(),
        meta: z
          .object({
            githubCommitSha: z.string().optional(),
            gitlabCommitSha: z.string().optional(),
          })
          .optional(),
      })
    )
    .max(OLDER_DEPLOYMENTS),
});

const vercelDomainsSchema = z.object({
  domains: z
    .array(
      z.object({
        name: z.string().min(1).max(255),
        verified: z.boolean().optional(),
        gitBranch: z.string().nullish(),
      })
    )
    .max(50),
});

const vercelEventsSchema = z.object({
  events: z
    .array(
      z.object({
        id: z.string().min(1).max(200),
        type: z.string().min(1).max(120),
        created: z.number().int().positive(),
        userId: z.string().optional(),
      })
    )
    .max(100),
});

type VercelDeployment = z.infer<typeof vercelDeploymentsSchema>['deployments'][number];

function mapVercelState(row: VercelDeployment): NonNullable<Deployment['deployment_state']> {
  switch ((row.readyState ?? row.state)?.toUpperCase()) {
    case 'READY':
      // A production build can be ready long before it gets any production traffic.
      return row.target?.toLowerCase() === 'production' &&
        row.readySubstate?.toUpperCase() === 'STAGED'
        ? 'pending'
        : 'published';
    case 'ERROR':
    case 'CANCELED':
      return 'failure';
    case 'BUILDING':
    case 'INITIALIZING':
    case 'QUEUED':
      return 'pending';
    default:
      return 'requested';
  }
}

function mapVercelEnv(
  target: string | null | undefined
): NonNullable<Deployment['deployment_environment']> {
  switch (target?.toLowerCase()) {
    case 'production':
      return 'production';
    case 'staging':
      return 'staging';
    case 'preview':
      return 'preview';
    default:
      return 'preview';
  }
}

function classifyVercelEvent(type: string): EventAction {
  const lower = type.toLowerCase();
  if (lower.includes('env')) return 'secret_rotated';
  if (lower.includes('team-member') || lower.includes('role')) return 'role_change';
  if (lower.includes('token')) return 'key_created';
  return 'provider_change';
}

export async function collectVercel(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const headers = { Authorization: 'Bearer ' + feed.credential };
  const teamParam = feed.options?.teamId
    ? `&teamId=${encodeURIComponent(feed.options.teamId)}`
    : '';
  const teamQuery = feed.options?.teamId
    ? `?teamId=${encodeURIComponent(feed.options.teamId)}`
    : '';
  const client = createProviderHttpClient({
    allowedOrigins: [VERCEL_ORIGIN],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });

  const events: EventInput[] = [];

  // 1. Project verification
  const project = await client.requestJson(
    `${VERCEL_ORIGIN}/v9/projects/${encodeURIComponent(feed.resource)}${teamQuery}`,
    { method: 'GET', headers },
    vercelProjectSchema
  );

  // 2. Deployments
  const listDeployments = async (filter = '', limit = DEPLOYMENTS) =>
    (
      await client.requestJson(
        `${VERCEL_ORIGIN}/v6/deployments?projectId=${encodeURIComponent(project.id)}&limit=${limit}${filter}${teamParam}`,
        { method: 'GET', headers },
        vercelDeploymentsSchema
      )
    ).deployments;
  const recent = await listDeployments();
  // A full page can hold nothing but previews, so ask for production by name as well. Vercel does
  // not document a filter for staging, so look for it in a longer list.
  const released =
    recent.length < DEPLOYMENTS
      ? []
      : [
          ...(await listDeployments('&target=production')),
          ...(await listDeployments('', OLDER_DEPLOYMENTS)).filter(
            (row) => mapVercelEnv(row.target) === 'staging'
          ),
        ];
  const deploys = [...new Map([...recent, ...released].map((row) => [row.uid, row])).values()].sort(
    (a, b) => b.created - a.created
  );
  const snapshots: Deployment[] = [];
  for (const row of deploys) {
    const state = mapVercelState(row);
    const envTier = mapVercelEnv(row.target);
    const rawSha = row.meta?.githubCommitSha ?? row.meta?.gitlabCommitSha;
    const parsedSha = rawSha ? shaSchema.safeParse(rawSha) : null;
    const commitSha = parsedSha?.success ? parsedSha.data : null;
    const atMs = row.ready ?? row.created;
    snapshots.push({
      deployment_at: new Date(atMs),
      deployment_state: state,
      deployment_environment: envTier,
      commit_sha: commitSha,
    });
    events.push({
      source: feed.source,
      event_id: digest(`vercel:deploy:${row.uid}:${state}`),
      at: new Date(atMs).toISOString(),
      action: state === 'published' ? 'deployment_published' : 'deployment_recorded',
      outcome: state === 'failure' ? 'failure' : 'success',
      actor: row.creator?.uid
        ? { kind: 'user', id: digest(`${feed.source}:${row.creator.uid}`) }
        : { kind: 'system' },
      target: commitSha
        ? { kind: 'commit', id: commitSha }
        : { kind: 'site', id: digest(project.id) },
      detail: { state, environment: envTier },
    });
  }

  // 3. Project domains posture check (unverified domains emit config warning event)
  try {
    const domains = await client.requestJson(
      `${VERCEL_ORIGIN}/v9/projects/${encodeURIComponent(project.id)}/domains?limit=25${teamParam}`,
      { method: 'GET', headers },
      vercelDomainsSchema
    );
    for (const domain of domains.domains) {
      if (domain.verified === false) {
        events.push({
          source: feed.source,
          event_id: digest(
            `vercel:domain-unverified:${project.id}:${domain.name}:${range.until.toISOString().slice(0, 10)}`
          ),
          at: range.until.toISOString(),
          action: 'cloud_config_changed',
          outcome: 'failure',
          actor: { kind: 'system' },
          target: { kind: 'domain', id: digest(domain.name) },
          detail: { verified: false },
        });
      }
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 4. Team / user audit events
  try {
    const audit = await client.requestJson(
      `${VERCEL_ORIGIN}/v3/events?since=${range.from.toISOString()}&until=${range.until.toISOString()}&limit=50${teamParam}`,
      { method: 'GET', headers },
      vercelEventsSchema
    );
    for (const row of audit.events) {
      events.push({
        source: feed.source,
        event_id: digest(`vercel:event:${row.id}`),
        at: new Date(row.created).toISOString(),
        action: classifyVercelEvent(row.type),
        outcome: 'success',
        actor: row.userId
          ? { kind: 'user', id: digest(`${feed.source}:${row.userId}`) }
          : { kind: 'system' },
        target: { kind: 'project', id: digest(project.id) },
        detail: { event_type: row.type.slice(0, 80) },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  return { events, through: range.until, deployment: currentDeployment(snapshots) };
}

export async function checkVercelHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const teamQuery = feed.options?.teamId
      ? `?teamId=${encodeURIComponent(feed.options.teamId)}`
      : '';
    const client = createProviderHttpClient({
      allowedOrigins: [VERCEL_ORIGIN],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${VERCEL_ORIGIN}/v9/projects/${encodeURIComponent(feed.resource)}${teamQuery}`,
      { method: 'GET', headers: { Authorization: 'Bearer ' + feed.credential } },
      vercelProjectSchema
    );
    return { ok: true, provider: 'vercel' };
  } catch (error) {
    return {
      ok: false,
      provider: 'vercel',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
