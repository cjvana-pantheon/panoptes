import { createHash } from 'node:crypto';
import { expect, it } from 'vitest';
import {
  cliFailure,
  type Pauses,
  cliEnvironment,
  readSnapshots,
  syncConfig,
  sourceFor,
} from './provider-source.js';
import { providerSnapshotSchema } from '@panoptes/core/providers';

const clock = () => new Date('2026-03-08T05:00:00Z');
const siteId = 'd315215c-c6c5-428a-b5b5-c5a0ad570f1b';
const target = {
  alias: 'Beta',
  repository: 'demo/shop',
  site_id: siteId,
  site_name: 'demo-site',
  environment: 'staging',
  branch: 'staging',
  team_sha256: createHash('sha256').update('team').digest('hex'),
};
const selection = { alias: 'Store', repository: 'demo/shop', repository_id: 18 };
const config = syncConfig.parse({
  version: 1,
  github_account_id: 15,
  dependabot: [selection],
  netlify: [target],
});
const githubOnly = { ...config, netlify: [] };
const revision = 'a'.repeat(40);
const raw = {
  name: 'demo-site',
  account_id: 'team',
  id: siteId,
  owner: 'excluded',
  build_settings: {
    provider: 'github',
    repo_url: 'https://github.com/demo/shop.git',
    repo_branch: 'staging',
    env: { arbitrary: 'excluded' },
  },
  published_deploy: {
    site_id: siteId,
    id: 'publish-1',
    state: 'ready',
    context: 'production',
    branch: 'staging',
    user_id: 'excluded',
    commit_ref: revision,
    published_at: '2026-03-04T03:00:00Z',
  },
};
const alert = {
  number: 7,
  package_name: '@sample/widgets',
  ecosystem: 'npm',
  manifest_path: '/pnpm-lock.yaml',
  severity: 'medium',
  state: 'open',
  created_at: '2026-03-01T05:00:00Z',
  updated_at: '2026-03-05T05:00:00Z',
};
const meta = { full_name: 'Demo/Shop', private: true, id: 18 };
const next =
  'https://api.github.com/repositories/18/dependabot/alerts?after=abc%3D&sort=created&direction=asc&per_page=100';
function response(data: unknown, link = '') {
  const header = link ? 'Link: <' + link + '>; rel="next"\r\n' : '';
  return 'HTTP/2.0 200 OK\r\n' + header + '\r\n' + JSON.stringify(data) + '\n';
}
function fake(pages: string[], site: unknown = raw, account = 15, repository: unknown = meta) {
  const calls: string[][] = [];
  const read = (cli: string, args: string[]) => {
    calls.push([cli, ...args]);
    if (cli === 'netlify') return JSON.stringify(site);
    const route = args[args.indexOf('--include') + 1];
    if (route === '/user') return response({ id: account });
    if (route === '/repos/demo/shop') return response(repository);
    const result = pages.shift();
    if (!result) throw new Error('excluded');
    return result;
  };
  return { calls, read };
}
it('uses only CLI-owned authentication, fixed commands and the verified private resources', () => {
  const { calls, read } = fake([
    response([alert], next),
    response([{ ...alert, number: 8, state: 'fixed' }]),
  ]);
  const records = [...readSnapshots(config, read, clock)];
  expect(records).toMatchObject([
    {
      provider: 'netlify',
      site: { published_deploy: { context: 'staging', commit_ref: revision } },
    },
    {
      provider: 'dependabot',
      alerts: [
        { number: 7, manifest_path: 'pnpm-lock.yaml' },
        { number: 8, state: 'fixed' },
      ],
    },
  ]);
  expect(records[1]?.source).toEqual(sourceFor('dependabot', 'demo/shop'));
  expect(JSON.stringify(records)).not.toContain('excluded');
  expect(calls).toHaveLength(5);
  expect(calls[0]).toEqual([
    'netlify',
    'api',
    'getSite',
    '--data',
    JSON.stringify({ site_id: siteId }),
  ]);
  for (const call of calls.slice(1)) {
    expect(call.slice(0, 6)).toEqual(['gh', 'api', '--method', 'GET', '--hostname', 'github.com']);
    expect(call).not.toContain(next);
  }
  expect(calls[4]).toContain(
    '/repos/demo/shop/dependabot/alerts?per_page=100&direction=asc&sort=created&after=abc%3D'
  );
  expect(Object.keys(cliEnvironment('/home/demo')).sort()).toEqual([
    'BROWSER',
    'CI',
    'GH_NO_UPDATE_NOTIFIER',
    'GH_PROMPT_DISABLED',
    'HOME',
    'LC_ALL',
    'NETLIFY_CLI_DISABLE_TELEMETRY',
    'PATH',
  ]);
});

it('treats a valid empty list and an unpublished site as successful observations', () => {
  const { read } = fake([response([])], { ...raw, published_deploy: null });
  expect([...readSnapshots(config, read, clock)]).toMatchObject([
    { site: { id: siteId, published_deploy: null } },
    { alerts: [] },
  ]);
});
it('reads exactly one hundred rows even when there is no next page', () => {
  const rows = Array.from({ length: 100 }, (_, i) => ({ ...alert, number: i + 1 }));
  const { read, calls } = fake([response(rows)]);
  const [saved] = [...readSnapshots(githubOnly, read, clock)];
  expect(saved && 'alerts' in saved && saved.alerts.length).toBe(100);
  expect(calls).toHaveLength(3);
});
it('checks the site, branch, repository and team independently of each GitHub read', () => {
  for (const bad of [
    { id: 'different' },
    { name: 'different' },
    { account_id: 'different' },
    { build_settings: { ...raw.build_settings, repo_url: 'https://github.com/demo/other' } },
    { build_settings: { ...raw.build_settings, repo_branch: 'other' } },
    { published_deploy: { ...raw.published_deploy, site_id: 'different' } },
    { published_deploy: { ...raw.published_deploy, branch: 'main' } },
    { published_deploy: { ...raw.published_deploy, state: 'building' } },
    { published_deploy: { ...raw.published_deploy, published_at: '2026-03-08T05:01:01Z' } },
    { published_deploy: { ...raw.published_deploy, context: 'deploy-preview' } },
  ]) {
    const { read } = fake([response([])], { ...raw, ...bad });
    expect([...readSnapshots(config, read, clock)]).toMatchObject([
      { provider: 'netlify', error: expect.any(String) as string },
      { alerts: [] },
    ]);
  }
});
it('rejects the wrong reader, changed repo or a public repository before requesting alerts', () => {
  for (const { calls, read } of [
    fake([], raw, 16),
    fake([], raw, 15, { ...meta, id: 21 }),
    fake([], raw, 15, { ...meta, full_name: 'demo/other' }),
    fake([], raw, 15, { ...meta, private: false }),
  ]) {
    expect([...readSnapshots(githubOnly, read, clock)]).toMatchObject([{ error: 'not_permitted' }]);
    expect(JSON.stringify(calls)).not.toContain('/dependabot/alerts');
  }
});
it('never publishes a partial result, a provider message or a repeated alert identity', () => {
  const first = response([alert], next);
  for (const pages of [
    [first],
    [first, 'HTTP/2.0 403 Forbidden\n\nexcluded'],
    [first, 'not an answer'],
    [first, response([alert])],
    [first, response([{ ...alert, number: 8 }], next)],
    [response([], next)],
    [first, response(null)],
    [response({})],
    [response(Array(101).fill(alert))],
  ]) {
    const [result] = [...readSnapshots(githubOnly, fake(pages).read, clock)];
    expect(result).toHaveProperty('error');
    expect(result).not.toHaveProperty('alerts');
    expect(JSON.stringify(result)).not.toContain('excluded');
  }
});
it('never follows a service-supplied destination or changes query scope', () => {
  for (const bad of [
    next.replace('.com', '.invalid'),
    next.replace('/18/', '/92/'),
    next.replace('sort=created', 'sort=updated'),
    next.replace('after=', 'page='),
    next + '&unexpected=1',
    next + '&after=def',
    next.replace('100', '1'),
    next + '#fragment',
    'bad',
  ]) {
    const { read, calls } = fake([response([alert], bad), response([])]);
    expect([...readSnapshots(githubOnly, read, clock)]).toMatchObject([{ error: 'malformed' }]);
    expect(calls).toHaveLength(3);
  }
});
it('validates timestamps, text, states, paths and bounded projected fields before publication', () => {
  for (const bad of [
    { created_at: '0000-01-01T00:00:00Z' },
    { updated_at: '2027-01-01T00:00:00Z' },
    { updated_at: '2025-01-02T15:00:00Z' },
    { manifest_path: '../other' },
    { manifest_path: '//other' },
    { manifest_path: 'docs/file?query' },
    { manifest_path: 'docs/\ud800' },
    { number: 0 },
    { state: 'unknown' },
    { package_name: '\n' },
    { ecosystem: 'x'.repeat(65) },
    { raw: 'excluded' },
    { severity: 'unknown' },
  ]) {
    const [result] = [
      ...readSnapshots(githubOnly, fake([response([{ ...alert, ...bad }])]).read, clock),
    ];
    expect(result).toMatchObject({ error: 'malformed' });
    expect(JSON.stringify(result)).not.toContain('excluded');
  }
  const [saved] = [...readSnapshots(githubOnly, fake([response([alert])]).read, clock)];
  expect(providerSnapshotSchema.safeParse({ ...saved, extra: 'excluded' }).success).toBe(false);
});
it('rejects ambiguous, broad, unbound or empty target lists', () => {
  for (const bad of [
    { unknown: true },
    { github_account_id: undefined },
    { netlify: [], dependabot: [], github_account_id: undefined },
    { dependabot: [selection, selection] },
    { dependabot: [{ ...selection, repository: '../owner' }] },
    { netlify: [target, { ...target, alias: 'Other' }] },
    { netlify: [{ ...target, alias: 'bad=target' }] },
    { dependabot: [{ ...selection, alias: 'bad,label' }] },
    { netlify: [{ ...target, environment: 'preview' }] },
  ])
    expect(syncConfig.safeParse({ ...config, ...bad }).success).toBe(false);
});

it('waits for the stronger GitHub deadline across targets and records no failure text', () => {
  const two = syncConfig.parse({
    ...config,
    dependabot: [
      selection,
      { ...selection, repository_id: 19, repository: 'demo/desk', alias: 'Desk' },
    ],
  });
  let requests = 0;
  const reset = clock().getTime() + 3600000;
  const pauses: Pauses = {};
  const io = (cli: string) => {
    if (cli === 'netlify') return JSON.stringify(raw);
    requests++;
    throw cliFailure(
      'HTTP/2.0 403 Forbidden\r\nRetry-After: 600\r\nX-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: ' +
        String(reset / 1000) +
        '\r\n\r\nrate limited excluded',
      clock().getTime()
    );
  };
  const first = [...readSnapshots(two, io, clock, pauses)];
  expect(first).toMatchObject([
    { provider: 'netlify', site: { id: siteId } },
    { error: 'rate_limited' },
    { error: 'rate_limited' },
  ]);
  expect(requests).toBe(1);
  expect(JSON.stringify(first)).not.toContain('excluded');
  expect(pauses).toEqual({ dependabot: { attempts: 1, until: reset } });
  const again = [...readSnapshots(two, io, () => new Date(reset - 1), pauses)];
  expect(again[0]).toHaveProperty('site');
  expect(requests).toBe(1);
  const fresh = fake([response([])]);
  expect([...readSnapshots(githubOnly, fresh.read, () => new Date(reset), pauses)]).toMatchObject([
    { alerts: [] },
  ]);
  expect(pauses).toEqual({});
});

it('stops even between pages if the previous response consumed the remaining quota', () => {
  const reset = clock().getTime() + 2000000;
  const pauses: Pauses = {};
  const { read, calls } = fake([
    response([alert], next).replace(
      'Link:',
      'X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: ' + reset / 1000 + '\r\nLink:'
    ),
    response([]),
  ]);
  expect([...readSnapshots(githubOnly, read, clock, pauses)]).toMatchObject([
    { error: 'rate_limited' },
  ]);
  expect(calls).toHaveLength(3);
  expect(pauses.dependabot?.until).toBe(reset);
});
it('uses bounded exponential waits without a deadline and retries the other provider normally', () => {
  const pauses: Pauses = {};
  let time = clock().getTime();
  for (const minutes of [15, 30, 60, 120, 240, 480, 960, 1440, 1440]) {
    const { read } = fake([response([])]);
    const records = [
      ...readSnapshots(
        config,
        (cli, args) => {
          if (cli === 'netlify') throw cliFailure('HTTP 429', time);
          return read(cli, args);
        },
        () => new Date(time),
        pauses
      ),
    ];
    expect(records).toMatchObject([{ error: 'rate_limited' }, { alerts: [] }]);
    time += minutes * 60000;
    expect(pauses.netlify?.until).toBe(time);
  }
});
