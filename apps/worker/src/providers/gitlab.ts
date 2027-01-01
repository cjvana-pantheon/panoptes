// Read-only GitLab REST + GraphQL collector.
// Reads project metadata, recent merge requests, deployments (emits Deployment snapshot for
// deployed_commits / drift.hosted), vulnerability/dependency findings, and group audit events.
import type { EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import type { Deployment } from './deployment.js';
import { currentDeployment } from './deployment-snapshot.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

// Review apps get a deployment on every push. A long list still reaches the last release.
const DEPLOYMENTS = 100;
// How many of them are recorded even if they are older than the poll's time range.
const PAST_DEPLOYMENTS = 10;

const shaSchema = z
  .string()
  .regex(/^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/)
  .transform((v) => v.toLowerCase());

const gitlabProjectSchema = z.object({
  id: z.int().positive(),
  path_with_namespace: z.string().min(1).max(200),
  visibility: z.string().optional(),
  default_branch: z.string().optional(),
});

const gitlabDeploymentsSchema = z
  .array(
    z.object({
      id: z.int().positive(),
      sha: shaSchema,
      status: z.string(),
      created_at: z.iso.datetime({ offset: true }),
      updated_at: z.iso.datetime({ offset: true }).optional(),
      environment: z.object({ name: z.string().optional() }).optional(),
      user: z.object({ id: z.int().positive().optional() }).optional(),
    })
  )
  .max(DEPLOYMENTS);

const gitlabMrsSchema = z
  .array(
    z.object({
      iid: z.int().positive(),
      state: z.string(),
      merged_at: z.iso.datetime({ offset: true }).nullish(),
      updated_at: z.iso.datetime({ offset: true }),
      sha: shaSchema.nullish(),
      author: z.object({ id: z.int().positive().optional() }).optional(),
    })
  )
  .max(20);

const gitlabVulnGraphqlSchema = z.object({
  data: z
    .object({
      project: z
        .object({
          vulnerabilities: z
            .object({
              nodes: z.array(
                z.object({
                  id: z.string(),
                  severity: z.string().optional(),
                  state: z.string().optional(),
                  detectedAt: z.iso.datetime({ offset: true }).nullish(),
                })
              ),
            })
            .nullish(),
        })
        .nullish(),
    })
    .nullish(),
});

const gitlabAuditEventsSchema = z
  .array(
    z.object({
      id: z.int().positive(),
      author_id: z.int().positive().nullish(),
      entity_type: z.string().optional(),
      entity_id: z.int().optional(),
      created_at: z.iso.datetime({ offset: true }),
      details: z
        .object({
          custom_message: z.string().optional(),
          add: z.string().optional(),
          remove: z.string().optional(),
        })
        .optional(),
    })
  )
  .max(50);

function mapGitLabEnv(name: string | undefined): NonNullable<Deployment['deployment_environment']> {
  const lower = name?.toLowerCase() ?? '';
  if (lower === 'production' || lower === 'prod') return 'production';
  if (lower === 'staging' || lower === 'stage') return 'staging';
  if (lower.startsWith('review') || lower === 'preview') return 'preview';
  return 'other';
}

function mapGitLabDeployState(status: string): NonNullable<Deployment['deployment_state']> {
  switch (status.toLowerCase()) {
    case 'success':
      return 'success';
    case 'failed':
    case 'canceled':
      return 'failure';
    case 'running':
    case 'created':
    case 'blocked':
      return 'pending';
    default:
      return 'requested';
  }
}

export async function collectGitLab(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const origin = feed.origin ?? 'https://gitlab.com';
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const headers = { 'PRIVATE-TOKEN': feed.credential };
  const client = createProviderHttpClient({
    allowedOrigins: [origin],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });

  const encodedProject = encodeURIComponent(feed.resource);
  const events: EventInput[] = [];

  // 1. Project metadata check
  const project = await client.requestJson(
    `${origin}/api/v4/projects/${encodedProject}`,
    { method: 'GET', headers },
    gitlabProjectSchema
  );

  // 2. Deployments
  const deployments = await client.requestJson(
    `${origin}/api/v4/projects/${encodedProject}/deployments?order_by=created_at&sort=desc&per_page=${DEPLOYMENTS}`,
    { method: 'GET', headers },
    gitlabDeploymentsSchema
  );
  const snapshots: Deployment[] = [];
  for (const [index, row] of deployments.entries()) {
    const state = mapGitLabDeployState(row.status);
    const envTier = mapGitLabEnv(row.environment?.name);
    const at = row.updated_at ?? row.created_at;
    snapshots.push({
      deployment_at: new Date(at),
      deployment_state: state,
      deployment_environment: envTier,
      commit_sha: row.sha,
    });
    if (index >= PAST_DEPLOYMENTS && Date.parse(at) < range.from.getTime()) continue;
    events.push({
      source: feed.source,
      event_id: digest(`gitlab:deploy:${project.id}:${row.id}:${state}`),
      at,
      action: state === 'success' ? 'deployment_published' : 'deployment_recorded',
      outcome: state === 'failure' ? 'failure' : 'success',
      actor: row.user?.id
        ? { kind: 'user', id: digest(`${feed.source}:${row.user.id}`) }
        : { kind: 'system' },
      target: { kind: 'commit', id: row.sha },
      detail: { state, environment: envTier },
    });
  }

  // 3. Recently merged MRs
  try {
    const mrs = await client.requestJson(
      `${origin}/api/v4/projects/${encodedProject}/merge_requests?state=merged&updated_after=${encodeURIComponent(range.from.toISOString())}&per_page=10`,
      { method: 'GET', headers },
      gitlabMrsSchema
    );
    for (const mr of mrs) {
      events.push({
        source: feed.source,
        event_id: digest(`gitlab:mr:${project.id}:${mr.iid}:${mr.updated_at}`),
        at: mr.merged_at ?? mr.updated_at,
        action: 'provider_change',
        outcome: 'success',
        actor: mr.author?.id
          ? { kind: 'user', id: digest(`${feed.source}:${mr.author.id}`) }
          : { kind: 'system' },
        target: { kind: 'pull_request', id: digest(`${project.id}:mr:${mr.iid}`) },
        detail: { change: 'merge', state: mr.state.slice(0, 32) },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 4. Vulnerability / dependency findings via GitLab GraphQL (best-effort; tier-gated on some plans)
  try {
    const gqlBody = JSON.stringify({
      query:
        'query($fullPath: ID!) { project(fullPath: $fullPath) { vulnerabilities(first: 20, state: DETECTED) { nodes { id severity state detectedAt } } } }',
      variables: { fullPath: feed.resource },
    });
    const gql = await client.requestJson(
      `${origin}/api/graphql`,
      {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/json' },
        body: gqlBody,
      },
      gitlabVulnGraphqlSchema
    );
    for (const vuln of gql.data?.project?.vulnerabilities?.nodes ?? []) {
      events.push({
        source: feed.source,
        event_id: digest(`gitlab:vuln:${vuln.id}`),
        at: vuln.detectedAt ?? range.until.toISOString(),
        action: 'provider_change',
        outcome: 'failure',
        actor: { kind: 'system' },
        target: { kind: 'vulnerability', id: digest(vuln.id) },
        detail: {
          severity: (vuln.severity ?? 'unknown').toLowerCase().slice(0, 20),
          state: (vuln.state ?? 'detected').toLowerCase().slice(0, 20),
        },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 5. Optional Group Audit Events
  if (feed.options?.group) {
    try {
      const encodedGroup = encodeURIComponent(feed.options.group);
      const audits = await client.requestJson(
        `${origin}/api/v4/groups/${encodedGroup}/audit_events?created_after=${encodeURIComponent(range.from.toISOString())}&created_before=${encodeURIComponent(range.until.toISOString())}&per_page=25`,
        { method: 'GET', headers },
        gitlabAuditEventsSchema
      );
      for (const row of audits) {
        const isRole = Boolean(row.details?.add || row.details?.remove);
        events.push({
          source: feed.source,
          event_id: digest(`gitlab:audit:${row.id}`),
          at: row.created_at,
          action: isRole ? 'role_change' : 'provider_change',
          outcome: 'success',
          actor: row.author_id
            ? { kind: 'user', id: digest(`${feed.source}:${row.author_id}`) }
            : { kind: 'system' },
          target: {
            kind: (row.entity_type ?? 'group').toLowerCase().slice(0, 40),
            ...(row.entity_id !== undefined ? { id: digest(String(row.entity_id)) } : {}),
          },
          detail: { change: isRole ? 'membership' : 'audit' },
        });
      }
    } catch (error) {
      if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
    }
  }

  return { events, through: range.until, deployment: currentDeployment(snapshots) };
}

export async function checkGitLabHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const origin = feed.origin ?? 'https://gitlab.com';
    const client = createProviderHttpClient({
      allowedOrigins: [origin],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${origin}/api/v4/projects/${encodeURIComponent(feed.resource)}`,
      { method: 'GET', headers: { 'PRIVATE-TOKEN': feed.credential } },
      gitlabProjectSchema
    );
    return { ok: true, provider: 'gitlab' };
  } catch (error) {
    return {
      ok: false,
      provider: 'gitlab',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
