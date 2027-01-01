import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { collectProviders } from '../providers.js';
import { collectGitLab } from './gitlab.js';
import type { RemoteFeed } from './settings.js';
import { collectVercel } from './vercel.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const minutesAgo = (n: number) => new Date(NOW.getTime() - n * 60_000);
const sha = (letter: string) => letter.repeat(40);

interface Release {
  env: 'production' | 'staging' | 'preview';
  commit: string;
  minutesAgo: number;
  state?: 'live' | 'failed' | 'building' | 'staged' | 'rolling';
}
const urlOf = (input: Parameters<typeof fetch>[0]): URL =>
  new URL(input instanceof Request ? input.url : input);
const newestFirst = (releases: readonly Release[]) =>
  [...releases].sort((a, b) => a.minutesAgo - b.minutesAgo);

const vercel = (releases: readonly Release[]): typeof fetch => {
  const rows = newestFirst(releases).map((release) => ({
    uid: `dpl_${release.commit}`,
    readyState: {
      live: 'READY',
      staged: 'READY',
      rolling: 'READY',
      failed: 'ERROR',
      building: 'BUILDING',
    }[release.state ?? 'live'],
    ...(release.env === 'production' && release.state !== 'failed' && release.state !== 'building'
      ? {
          readySubstate: { live: 'PROMOTED', staged: 'STAGED', rolling: 'ROLLING' }[
            release.state ?? 'live'
          ],
        }
      : {}),
    target: release.env === 'preview' ? null : release.env,
    created: minutesAgo(release.minutesAgo).getTime(),
    meta: { githubCommitSha: sha(release.commit) },
  }));
  return (input) => {
    const { pathname, searchParams } = urlOf(input);
    if (pathname.endsWith('/domains')) return Promise.resolve(Response.json({ domains: [] }));
    if (pathname.endsWith('/events')) return Promise.resolve(Response.json({ events: [] }));
    if (!pathname.endsWith('/deployments'))
      return Promise.resolve(Response.json({ id: 'prj_1', name: 'northwind-ledger' }));
    const target = searchParams.get('target');
    return Promise.resolve(
      Response.json({
        deployments: rows
          .filter((row) => target === null || row.target === target)
          .slice(0, Number(searchParams.get('limit'))),
      })
    );
  };
};

const gitlab = (releases: readonly Release[]): typeof fetch => {
  const rows = newestFirst(releases).map((release, index) => ({
    id: 1_000 - index,
    sha: sha(release.commit),
    status: {
      live: 'success',
      staged: 'blocked',
      rolling: 'running',
      failed: 'failed',
      building: 'running',
    }[release.state ?? 'live'],
    created_at: minutesAgo(release.minutesAgo).toISOString(),
    environment: { name: release.env === 'preview' ? `review/${release.commit}` : release.env },
  }));
  return (input) => {
    const { pathname, searchParams } = urlOf(input);
    if (pathname.endsWith('/deployments'))
      return Promise.resolve(
        Response.json(rows.slice(0, Number(searchParams.get('per_page') ?? 20)))
      );
    if (pathname.endsWith('/graphql'))
      return Promise.resolve(Response.json({ data: { project: null } }));
    if (pathname.endsWith('/projects/acme%2Fledger'))
      return Promise.resolve(Response.json({ id: 7, path_with_namespace: 'acme/ledger' }));
    return Promise.resolve(Response.json([]));
  };
};

const feedOf = (provider: RemoteFeed['provider'], resource: string): RemoteFeed => ({
  provider,
  source: `provider-${provider}-0123456789abcdef`,
  label: 'Northwind Ledger',
  configured: true,
  resource,
  credential: 'fixture-token-123',
});
const providers = {
  vercel: {
    api: vercel,
    collect: collectVercel,
    feed: feedOf('vercel', 'prj_1'),
    env: {
      PANOPTES_PROVIDER_VERCEL_PROJECTS: 'Site=prj_1',
      PANOPTES_PROVIDER_VERCEL_TOKEN: 'fixture-token-123',
    },
  },
  gitlab: {
    api: gitlab,
    collect: collectGitLab,
    feed: feedOf('gitlab', 'acme/ledger'),
    env: {
      PANOPTES_PROVIDER_GITLAB_PROJECTS: 'Ledger=acme/ledger',
      PANOPTES_PROVIDER_GITLAB_TOKEN: 'fixture-token-123',
    },
  },
};

async function snapshot(db: Sql, provider: keyof typeof providers) {
  const [feed] = await db<{ environment: string; commit: string; error: string | null }[]>`
    select deployment_environment as environment, left(commit_sha, 1) as commit, last_error as error
    from provider_feeds where provider = ${provider} and configured`;
  const jobs = await db<{ dedupe_key: string }[]>`
    select dedupe_key from scan_jobs where kind = 'drift.hosted' order by id`;
  return { ...feed, jobs: jobs.map((job) => job.dedupe_key) };
}

const production: Release = { env: 'production', commit: 'a', minutesAgo: 20 };
const preview: Release = { env: 'preview', commit: 'b', minutesAgo: 10 };

describe.each(['vercel', 'gitlab'] as const)('%s deployment snapshot', (provider) => {
  const { api, env, collect, feed } = providers[provider];
  const poll = (releases: readonly Release[], polls = 1) =>
    withRuntimeTestDb(async (db) => {
      for (let i = 0; i < polls; i += 1)
        await collectProviders(db, new Date(NOW.getTime() + i * 300_000), env, api(releases));
      return snapshot(db, provider);
    });
  const current = async (releases: readonly Release[]) => {
    const { deployment } = await collect(feed, NOW, null, NOW, api(releases));
    return `${deployment?.deployment_environment} ${deployment?.commit_sha?.[0]}`;
  };

  it('keeps the production release when a newer preview exists', async () => {
    // The second, identical poll must not queue the check again.
    expect(await poll([production, preview], 2)).toEqual({
      environment: 'production',
      commit: 'a',
      error: null,
      jobs: ['drift.hosted:deploy:production'],
    });
  });

  it('checks a staging release that is newer than production', async () => {
    const staging: Release = { env: 'staging', commit: 'c', minutesAgo: 15 };
    expect(await poll([production, staging, preview])).toEqual({
      environment: 'staging',
      commit: 'c',
      error: null,
      jobs: ['drift.hosted:deploy:staging'],
    });
  });

  it('finds production and staging behind twelve previews', async () => {
    const previews = Array.from({ length: 12 }, (_, i) => ({
      ...preview,
      commit: 'bcdef0123456'[i]!,
      minutesAgo: 5 + i,
    }));
    expect(await current([production, ...previews])).toBe('production a');
    const staging: Release = { env: 'staging', commit: 'a', minutesAgo: 18 };
    expect(await current([{ ...production, commit: '9' }, staging, ...previews])).toBe('staging a');
  });

  it('shows the preview when nothing is released', async () => {
    expect(await current([preview, { ...preview, commit: 'c', minutesAgo: 12 }])).toBe('preview b');
  });

  it.each(['failed', 'building', 'staged'] as const)(
    'does not take a %s production deployment for the release',
    async (state) => {
      const next: Release = { env: 'production', commit: 'c', minutesAgo: 5, state };
      expect(await current([production, preview, next])).toBe('production a');
      // A preview that succeeded says nothing about the production deployment that did not.
      expect(await current([preview, next])).toBe('preview b');
      expect(await current([next])).toBe('production c');
    }
  );
});

it('records at most ten GitLab deployments from before the poll', async () => {
  const old = Array.from({ length: 12 }, (_, i) => ({ ...preview, minutesAgo: 90 + i }));
  const { api, collect, feed } = providers.gitlab;
  const { events } = await collect(feed, NOW, null, NOW, api([preview, ...old]));
  expect(events).toHaveLength(10);
});

it('takes a Vercel release for live as soon as it gets production traffic', async () => {
  const next: Release = { env: 'production', commit: 'c', minutesAgo: 5, state: 'rolling' };
  const { api, collect, feed } = providers.vercel;
  const { deployment } = await collect(feed, NOW, null, NOW, api([production, next]));
  expect(deployment).toMatchObject({ commit_sha: sha('c'), deployment_state: 'published' });
});

it('records no old Vercel previews that it only reads to find a staging release', async () => {
  const old = Array.from({ length: 30 }, (_, i) => ({
    ...preview,
    commit: `b${i}`,
    minutesAgo: 9 + i,
  }));
  const { api, collect, feed } = providers.vercel;
  const { events } = await collect(feed, NOW, null, NOW, api([production, ...old]));
  expect(events).toHaveLength(11);
});
