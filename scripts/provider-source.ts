// Read-only Mac companion. Use only CLI-owned authentication and a fixed command set.
// No inherited API tokens, shell, project hooks, provider links or payload logs.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import {
  dependabotAlertSchema,
  providerSnapshotSchema,
  PROVIDER_SNAPSHOT_LIMIT,
  type DependabotAlert,
  type ProviderSnapshot,
} from '@panoptes/core/providers';
import { z } from 'zod';

const repository = z
  .string()
  .regex(/^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}$/)
  .refine((s) => !s.includes('..') && !s.endsWith('/.'));
const alias = z.string().regex(/^[A-Za-z][A-Za-z0-9._-]{0,47}$/);
const githubTarget = z.strictObject({
  alias,
  repository,
  repository_id: z.int().positive(),
});
const netlifyTarget = z.strictObject({
  alias,
  repository,
  site_id: z.guid().lowercase(),
  site_name: z.string().regex(/^[a-z0-9-]{1,100}$/),
  team_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  environment: z.enum(['staging', 'production']),
  branch: z.string().regex(/^[A-Za-z0-9._/-]{1,200}$/),
});

export const syncConfig = z
  .strictObject({
    version: z.literal(1),
    github_account_id: z.int().positive().optional(),
    dependabot: z.array(githubTarget).max(10),
    netlify: z.array(netlifyTarget).max(10),
  })
  .refine(({ github_account_id, dependabot, netlify }) => {
    const unique = (keys: (string | number)[]) => new Set(keys).size === keys.length;
    return (
      (dependabot.length > 0 || netlify.length > 0) &&
      dependabot.length > 0 === (github_account_id !== undefined) &&
      unique(dependabot.map((t) => t.alias.toLowerCase())) &&
      unique(dependabot.map((t) => t.repository_id)) &&
      unique(dependabot.map((t) => t.repository)) &&
      unique(netlify.map((t) => t.alias.toLowerCase())) &&
      unique(netlify.map((t) => t.site_id))
    );
  });
export type SyncConfig = z.infer<typeof syncConfig>;
type Repo = SyncConfig['dependabot'][number];
type Site = SyncConfig['netlify'][number];
type Failure = Extract<ProviderSnapshot, { error: string }>['error'];
type Family = ProviderSnapshot['provider'];
type Read = (cli: 'gh' | 'netlify', args: string[]) => string;
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
export const sourceFor = (provider: Family, scope: string) =>
  'provider-' + provider + '-' + sha256(scope).slice(0, 16);

class FailedRead extends Error {
  constructor(readonly code: Failure) {
    super(code);
  }
}

const paused = z.strictObject({
  until: z.int().positive(),
  attempts: z.int().min(1).max(8),
});
export const pausesSchema = z.strictObject({
  dependabot: paused.optional(),
  netlify: paused.optional(),
});
export type Pauses = z.infer<typeof pausesSchema>;
const minute = 60_000;
class RateLimit extends FailedRead {
  constructor(readonly deadline: number) {
    super('rate_limited');
  }
}

// Only the deadline survives. Never store CLI diagnostics or request headers.
export function cliFailure(message: string, at = Date.now()): Error {
  const retry = /^retry-after:[ \t]*([^\r\n]+)$/im.exec(message)?.[1]?.trim();
  const reset = /^x-ratelimit-reset:[ \t]*(\d+)[ \t]*$/im.exec(message)?.[1];
  const exhausted = /^x-ratelimit-remaining:[ \t]*0[ \t]*$/im.test(message);
  if (/\b429\b|rate limit/i.test(message) || retry || exhausted) {
    const after =
      retry && /^\d+$/.test(retry) ? at + Number(retry) * 1000 : Date.parse(retry ?? '');
    const deadline = Math.max(
      Number.isFinite(after) ? after : 0,
      exhausted && reset ? Number(reset) * 1000 : 0
    );
    return new RateLimit(Math.min(deadline, at + 24 * 60 * minute));
  }
  if (/\b40[13]\b|not authorized|not logged in|auth login/i.test(message))
    return new FailedRead('not_permitted');
  if (/\b404\b/.test(message)) return new FailedRead('not_found');
  return new FailedRead('http_error');
}

export function cliEnvironment(home: string) {
  return {
    HOME: home,
    PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin',
    LC_ALL: 'en_US.UTF-8',
    CI: '1',
    BROWSER: 'none',
    GH_PROMPT_DISABLED: '1',
    GH_NO_UPDATE_NOTIFIER: '1',
    NETLIFY_CLI_DISABLE_TELEMETRY: '1',
  };
}

const systemRead: Read = (cli, args) => {
  const home = homedir();
  const command = ['/opt/homebrew/bin/', '/usr/local/bin/']
    .map((dir) => dir + cli)
    .find(existsSync);
  if (!command) throw new FailedRead('unreachable');
  const result = spawnSync(command, args, {
    cwd: home,
    env: cliEnvironment(home),
    timeout: 25_000,
    killSignal: 'SIGKILL',
    stdio: ['ignore', 'pipe', 'pipe'],
    encoding: 'utf8',
    maxBuffer: PROVIDER_SNAPSHOT_LIMIT,
  });
  if (result.error) {
    throw new FailedRead(
      'code' in result.error && result.error.code === 'ENOBUFS' ? 'too_large' : 'unreachable'
    );
  }
  if (result.status !== 0) throw cliFailure(result.stderr + '\n' + result.stdout);
  return result.stdout;
};

function github(read: Read, route: string, select: string) {
  const text = read('gh', [
    'api',
    '--method',
    'GET',
    '--hostname',
    'github.com',
    '-H',
    'Accept: application/vnd.github+json',
    '-H',
    'X-GitHub-Api-Version: 2026-03-10',
    '--include',
    route,
    '--jq',
    select,
  ]).replaceAll('\r\n', '\n');
  const boundary = text.indexOf('\n\n');
  if (boundary < 0 || !/^HTTP\/[\d.]+ 200(?: |\n)/.test(text)) throw new FailedRead('http_error');
  const headers = text.slice(0, boundary).split('\n');
  const links = headers.filter((line) => /^link:/i.test(line)).map((line) => line.slice(5).trim());
  const body: unknown = JSON.parse(text.slice(boundary + 2));
  return { body, links };
}

// Parse just the cursor. Never request a URL returned by the service, or accept
// a Link for another repository, order, API, page size or paging scheme.
function afterCursor(links: string[], repo: Repo, route: string) {
  let after: string | undefined;
  for (const header of links) {
    for (const part of header.split(/,\s*(?=<)/)) {
      const match = /^<([^>]+)>;\s*rel="(prev|first|next|last)"$/.exec(part);
      if (!match?.[1]) throw new FailedRead('malformed');
      if (match[2] !== 'next') continue;
      const link = new URL(match[1]);
      const query = link.searchParams;
      const cursor = query.get('after');
      if (
        after ||
        !cursor ||
        !/^[A-Za-z0-9_+/=.:-]{1,512}$/.test(cursor) ||
        link.origin !== 'https://api.github.com' ||
        link.hash ||
        link.username ||
        link.password ||
        ![route, '/repositories/' + repo.repository_id + '/dependabot/alerts'].includes(
          link.pathname
        ) ||
        query.size !== 4 ||
        query.get('sort') !== 'created' ||
        query.get('direction') !== 'asc' ||
        query.get('per_page') !== '100'
      )
        throw new FailedRead('malformed');
      after = cursor;
    }
  }
  return after;
}

const selected =
  'if type == "array" then map({number,state,created_at,updated_at,' +
  'package_name:.dependency.package.name,ecosystem:.dependency.package.ecosystem,' +
  'manifest_path:.dependency.manifest_path,severity:.security_advisory.severity}) else null end';
const page = z
  .array(
    z.preprocess((input) => {
      if (
        typeof input !== 'object' ||
        input === null ||
        !('manifest_path' in input) ||
        typeof input.manifest_path !== 'string'
      )
        return input;
      return { ...input, manifest_path: input.manifest_path.replace(/^\//, '') };
    }, dependabotAlertSchema)
  )
  .max(100);

function alertsFor(read: Read, target: Repo, account: number | undefined): DependabotAlert[] {
  const accountId = github(read, '/user', '{id}').body;
  if (z.object({ id: z.int().positive() }).parse(accountId).id !== account)
    throw new FailedRead('not_permitted');
  const path = '/repos/' + target.repository;
  const repo = z
    .object({ id: z.int().positive(), full_name: z.string(), private: z.boolean() })
    .parse(github(read, path, '{id,full_name,private}').body);
  if (
    !repo.private ||
    repo.id !== target.repository_id ||
    repo.full_name.toLowerCase() !== target.repository
  )
    throw new FailedRead('not_permitted');
  const route = path + '/dependabot/alerts';
  const query = new URLSearchParams({ per_page: '100', direction: 'asc', sort: 'created' });
  const alerts: DependabotAlert[] = [];
  const cursors = new Set<string>();
  const numbers = new Set<number>();
  const started = Date.now();
  for (let i = 0; i < 100; i++) {
    if (Date.now() - started > 90_000) throw new FailedRead('unreachable');
    const response = github(read, route + '?' + query.toString(), selected);
    const rows = page.parse(response.body);
    for (const row of rows) {
      if (numbers.has(row.number)) throw new FailedRead('malformed');
      numbers.add(row.number);
      alerts.push(row);
    }
    const next = afterCursor(response.links, target, route);
    if (!next) return alerts;
    if (!rows.length || cursors.has(next)) throw new FailedRead('malformed');
    cursors.add(next);
    query.set('after', next);
  }
  throw new FailedRead('window_full');
}

const siteResponse = z.object({
  id: z.string(),
  account_id: z.string().min(1),
  name: z.string(),
  build_settings: z.object({
    provider: z.literal('github'),
    repo_url: z.string(),
    repo_branch: z.string(),
  }),
  published_deploy: z
    .object({
      site_id: z.string(),
      id: z.string(),
      state: z.literal('ready'),
      context: z.literal('production'),
      branch: z.string(),
      commit_ref: z.string().nullish(),
      published_at: z.string(),
    })
    .nullable(),
});

function siteFor(read: Read, target: Site) {
  const body = read('netlify', [
    'api',
    'getSite',
    '--data',
    JSON.stringify({ site_id: target.site_id }),
  ]);
  const site = siteResponse.parse(JSON.parse(body));
  const deployment = site.published_deploy;
  const settings = site.build_settings;
  if (
    site.id !== target.site_id ||
    site.name !== target.site_name ||
    sha256(site.account_id) !== target.team_sha256 ||
    settings.repo_url.replace(/\.git$/, '').toLowerCase() !==
      'https://github.com/' + target.repository ||
    settings.repo_branch !== target.branch ||
    (deployment && (deployment.site_id !== site.id || deployment.branch !== target.branch))
  )
    throw new FailedRead('not_permitted');
  // Two independent projects can each call their live context "production".
  // Use the operator's environment only after checking the site and branch.
  return {
    id: site.id,
    published_deploy:
      deployment === null
        ? null
        : {
            id: deployment.id,
            site_id: deployment.site_id,
            state: deployment.state,
            commit_ref: deployment.commit_ref?.toLowerCase() || null,
            published_at: deployment.published_at,
            context: target.environment,
          },
  };
}

export function* readSnapshots(
  config: SyncConfig,
  read: Read = systemRead,
  now = () => new Date(),
  pauses: Pauses = {}
): Generator<ProviderSnapshot> {
  // Requests are serial. Once the provider announces a limit, even a
  // following page or second repository must wait until the reset.
  const guarded: Read = (cli, args) => {
    const family = cli === 'gh' ? 'dependabot' : 'netlify';
    const at = now().getTime();
    if ((pauses[family]?.until ?? 0) > at) throw new FailedRead('rate_limited');
    let output: string;
    try {
      output = read(cli, args);
    } catch (error) {
      if (error instanceof RateLimit) {
        const attempts = Math.min((pauses[family]?.attempts ?? 0) + 1, 8);
        pauses[family] = {
          attempts,
          until: Math.max(
            error.deadline,
            now().getTime() + Math.min(24 * 60 * minute, 15 * minute * 2 ** (attempts - 1))
          ),
        };
      }
      throw error;
    }
    if (cli === 'gh') {
      const headers = output.split(/\r?\n\r?\n/, 1)[0] ?? '';
      if (/^x-ratelimit-remaining:[ \t]*0[ \t]*$/im.test(headers)) {
        const exhausted = cliFailure(headers, at);
        if (exhausted instanceof RateLimit)
          pauses[family] = { attempts: 1, until: Math.max(exhausted.deadline, at + 5 * minute) };
      }
    }
    return output;
  };
  const targets = [
    ...config.netlify.map((target) => ({
      provider: 'netlify' as const,
      resource: target.site_id,
      load: () => ({ site: siteFor(guarded, target) }),
    })),
    ...config.dependabot.map((target) => ({
      provider: 'dependabot' as const,
      resource: target.repository,
      load: () => ({
        repository: target.repository,
        alerts: alertsFor(guarded, target, config.github_account_id),
      }),
    })),
  ];
  for (const { provider, resource, load } of targets) {
    const source = sourceFor(provider, resource);
    const header = () => ({
      version: 1 as const,
      provider,
      source,
      observed_at: now().toISOString(),
    });
    let snapshot: ProviderSnapshot;
    try {
      const fields = load();
      if ((pauses[provider]?.until ?? Infinity) <= now().getTime()) delete pauses[provider];
      snapshot = providerSnapshotSchema.parse({ ...header(), ...fields });
      if (Buffer.byteLength(JSON.stringify(snapshot)) > PROVIDER_SNAPSHOT_LIMIT)
        throw new FailedRead('too_large');
    } catch (e) {
      snapshot = { ...header(), error: e instanceof FailedRead ? e.code : 'malformed' };
    }
    yield snapshot;
  }
}
