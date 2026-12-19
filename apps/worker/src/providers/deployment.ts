// Deployment observations can miss changes between polls. GitHub accepts a
// request before publication. Netlify's published_deploy records what the site serves.
import type { EventInput, ProviderFeedRow } from '@panoptes/core';
import { z } from 'zod';
import { ReadError, type Read } from './read.js';
import { digest, type EnabledFeed } from './settings.js';

export type Deployment = Pick<
  ProviderFeedRow,
  'commit_sha' | 'deployment_state' | 'deployment_environment' | 'deployment_at'
>;
export interface Snapshot {
  events: EventInput[];
  deployment: Deployment;
}

const date = z.iso.datetime({ offset: true });
const sha = z
  .string()
  .regex(/^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/)
  .transform((v) => v.toLowerCase());
const blank: Deployment = {
  deployment_at: null,
  deployment_state: null,
  deployment_environment: null,
  commit_sha: null,
};

function environment(name: string | undefined): NonNullable<Deployment['deployment_environment']> {
  switch (name?.toLowerCase()) {
    case 'production':
    case 'prod':
      return 'production';
    case 'staging':
    case 'stage':
      return 'staging';
    case 'preview':
    case 'deploy-preview':
    case 'branch-deploy':
      return 'preview';
    default:
      return 'other';
  }
}

// https://docs.github.com/en/rest/deployments/deployments
// https://docs.github.com/en/rest/deployments/statuses
const deployments = z
  .array(
    z.object({
      id: z.int().positive(),
      created_at: date,
      sha,
      environment: z.string().optional(),
      production_environment: z.boolean().optional(),
      transient_environment: z.boolean().optional(),
    })
  )
  .max(5);
const statuses = z
  .array(
    z.object({
      id: z.int().positive(),
      created_at: date,
      state: z.enum([
        'pending',
        'in_progress',
        'queued',
        'error',
        'failure',
        'success',
        'inactive',
      ]),
    })
  )
  .max(1);

/** Snapshot the five latest requests and the newest status of each. Never use statuses_url. */
export async function github(feed: EnabledFeed, read: Read): Promise<Snapshot> {
  const path = '/repos/' + feed.resource + '/deployments';
  const records = await read(path, new URLSearchParams({ per_page: '5' }), deployments);
  records.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || b.id - a.id);
  const events: EventInput[] = [];
  let deployment = blank;
  for (const row of records) {
    const [latest] = await read(
      path + '/' + String(row.id) + '/statuses',
      new URLSearchParams({ per_page: '1' }),
      statuses
    );
    const status = latest?.state;
    const state =
      status === undefined
        ? 'requested'
        : status === 'failure' || status === 'error'
          ? 'failure'
          : status === 'pending' || status === 'in_progress' || status === 'queued'
            ? 'pending'
            : status;
    const at = latest?.created_at ?? row.created_at;
    const tier =
      row.production_environment === true
        ? 'production'
        : row.transient_environment === true
          ? 'preview'
          : environment(row.environment);
    events.push({
      source: feed.source,
      event_id: digest(String(row.id) + ':' + String(latest?.id ?? 0)),
      actor: { kind: 'system' },
      at,
      action: 'deployment_recorded',
      outcome: state === 'failure' ? 'failure' : 'success',
      target: { kind: 'commit', id: row.sha },
      detail: { state, environment: tier },
    });
    // Never replace the current head with a later status update on an older request.
    if (row === records[0])
      deployment = {
        deployment_at: new Date(at),
        deployment_environment: tier,
        deployment_state: state,
        commit_sha: row.sha,
      };
  }
  return { events, deployment };
}

// https://open-api.netlify.com/#tag/site/operation/getSite
const site = z.object({
  id: z.guid(),
  published_deploy: z
    .object({
      site_id: z.guid(),
      user_id: z.string().max(160).nullish(),
      id: z.string().min(1).max(100),
      state: z.literal('ready'),
      commit_ref: z.union([sha, z.literal('')]).nullish(),
      published_at: date,
      context: z.string().optional(),
    })
    .nullable(),
});

/** Record publication changes, including a rollback to a previously observed deploy. */
export async function netlify(
  feed: EnabledFeed,
  read: Read,
  now: Date,
  previous: ProviderFeedRow
): Promise<Snapshot> {
  const value = await read('/api/v1/sites/' + feed.resource, new URLSearchParams(), site);
  return netlifyPublication(feed, value, now, previous);
}

export function netlifyPublication(
  feed: EnabledFeed,
  value: z.output<typeof site>,
  now: Date,
  previous: ProviderFeedRow
): Snapshot {
  const current = value.published_deploy;
  if (value.id !== feed.resource || (current !== null && current.site_id !== feed.resource))
    throw new ReadError('malformed');
  if (current === null) {
    const events: EventInput[] =
      previous.deployment_state === 'published'
        ? [
            {
              source: feed.source,
              event_id: 'unpublished-' + previous.inserted_total,
              actor: { kind: 'system' },
              at: now.toISOString(),
              action: 'deployment_recorded',
              target: { kind: 'netlify_site' },
              detail: { state: 'unpublished' },
            },
          ]
        : [];
    return { events, deployment: { ...blank, deployment_state: 'unpublished' } };
  }
  const commit = current.commit_ref || null;
  const published = new Date(current.published_at);
  const tier = environment(current.context);
  const deployment: Deployment = {
    deployment_state: 'published',
    deployment_environment: tier,
    commit_sha: commit,
    deployment_at: published,
  };
  if (
    previous.deployment_state === 'published' &&
    previous.commit_sha === commit &&
    previous.deployment_at?.getTime() === published.getTime()
  )
    return { events: [], deployment };
  const event: EventInput = {
    source: feed.source,
    event_id: digest(current.id + ':' + previous.inserted_total),
    // The deployment owner may differ from the person selecting a rollback.
    actor: current.user_id
      ? { kind: 'user', id: digest(feed.source + ':' + current.user_id) }
      : { kind: 'system' },
    // This is when we observed the publication. The provider's own timestamp
    // can predate collection by months or move backward on rollback.
    at: now.toISOString(),
    action: 'deployment_published',
    target: commit === null ? { kind: 'netlify_site' } : { kind: 'commit', id: commit },
    detail: { state: 'published', environment: tier, published_at: published.toISOString() },
  };
  return { events: [event], deployment };
}
