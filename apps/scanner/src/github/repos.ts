// The `repos.discover` job: every repository the scanner's GitHub token can see, read daily
// through githubGet (GET only), so the desk knows what exists beside what it watches. Off by
// default unless PANOPTES_SCANNER_DISCOVERY_ENABLED=true.
//
// Owners are those of the enabled watched repositories on github.com. For each, GitHub's "List
// organization repositories" (GET /orgs/{org}/repos, type all, 100 a page) is read page by page
// (at most PAGES_MAX); an owner GitHub does not know as an organisation (404) is read as a user
// account (GET /users/{username}/repos, type owner). Without a token no request is made: each
// owner is recorded not run, no_token. A listing that does not complete records its class and
// changes nothing else.
//
// A repository listed, not archived and not watched (no enabled watched repository with its
// owner/name, compared without letter case) is a posture finding on `github:<owner>/<name>`:
// medium when its last push is within 90 days, low otherwise. It is closed by exact fingerprint
// when the repository is watched, archived or no longer listed.

import { REPO_NOT_WATCHED_RULE, fileFinding, githubRepoOf } from '@panoptes/capabilities';
import { fingerprint } from '@panoptes/core';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import type { JobHandler } from '../loop.js';
import { TokenUnavailable } from '../token.js';
import { type Fetch, type GithubClass, type GithubReader, githubGet, nextPath } from './read.js';

/** The rule repos.discovered reads the finding by (capabilities, repos.ts). */
export const REPOS_NOT_WATCHED_RULE = REPO_NOT_WATCHED_RULE;

/** At most this many pages of 100 are read per owner (1,000 repositories). */
export const PAGES_MAX = 10;
const PAGE_BYTES = 16 * 1024 * 1024;
const RECENT_MS = 90 * 86_400_000;
const NAME = /^[A-Za-z0-9-]{1,100}\/[A-Za-z0-9._-]{1,100}$/;
const VISIBILITIES = new Set(['public', 'private', 'internal']);

const listedSchema = z.object({
  full_name: z.string(),
  name: z.string(),
  owner: z.object({ login: z.string() }),
  private: z.boolean().nullish(),
  visibility: z.string().nullish(),
  archived: z.boolean().nullish(),
  default_branch: z.string().nullish(),
  pushed_at: z.string().nullish(),
  html_url: z.string().nullish(),
});

interface Listed {
  fullName: string;
  owner: string;
  name: string;
  visibility: string | null;
  archived: boolean;
  defaultBranch: string | null;
  pushedAt: Date | null;
  url: string | null;
}

type Listing =
  { ok: true; repos: Listed[]; complete: boolean } | { ok: false; class: GithubClass | 'no_token' };

function parsed(raw: unknown): Listed | undefined {
  const one = listedSchema.safeParse(raw);
  if (!one.success || !NAME.test(one.data.full_name)) return undefined;
  const pushed = one.data.pushed_at == null ? null : new Date(one.data.pushed_at);
  const visibility = one.data.visibility ?? (one.data.private === false ? 'public' : null);
  const defaultBranch =
    one.data.default_branch === undefined || one.data.default_branch === null
      ? null
      : cutText(one.data.default_branch, 300) || null;
  return {
    fullName: one.data.full_name,
    owner: cutText(one.data.owner.login, 100),
    name: cutText(one.data.name, 100),
    visibility: visibility !== null && VISIBILITIES.has(visibility) ? visibility : null,
    archived: one.data.archived === true,
    defaultBranch,
    pushedAt: pushed === null || Number.isNaN(pushed.getTime()) ? null : pushed,
    url:
      one.data.html_url === undefined || one.data.html_url === null
        ? null
        : cutText(one.data.html_url, 2_000),
  };
}

async function listFrom(
  reader: GithubReader,
  first: string,
  signal: AbortSignal
): Promise<Listing> {
  const repos: Listed[] = [];
  let path: string | undefined = first;
  for (let page = 0; page < PAGES_MAX && path !== undefined; page += 1) {
    const answer = await githubGet(reader, path, PAGE_BYTES, signal);
    if (!answer.ok) return answer;
    const list = z.array(z.unknown()).safeParse(answer.value);
    if (!list.success) return { ok: false, class: 'malformed' };
    for (const raw of list.data) {
      const one = parsed(raw);
      if (one !== undefined) repos.push(one);
    }
    path = nextPath(answer.link, reader.apiUrl);
  }
  return { ok: true, repos, complete: path === undefined };
}

/** Every repository of `owner` the token may see: as an organisation, else as a user account. */
async function listOwner(
  reader: GithubReader,
  owner: string,
  signal: AbortSignal
): Promise<Listing> {
  const as = encodeURIComponent(owner);
  const org = await listFrom(reader, `/orgs/${as}/repos?type=all&per_page=100`, signal);
  if (org.ok || org.class !== 'not_found') return org;
  return listFrom(reader, `/users/${as}/repos?type=owner&per_page=100`, signal);
}

export interface DiscoverConfig {
  /** Reads the current read-only GitHub token from the secret file (or undefined when unset). */
  token: () => Promise<string | undefined>;
  apiUrl: string;
  fetch?: Fetch;
  timeoutMs?: number;
  now?: () => Date;
}

export function reposDiscover(config: DiscoverConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  const fetcher = config.fetch ?? fetch;
  return async (_job, ctx) => {
    const at = now();
    const counts: Record<string, number> = {
      owners: 0,
      repositories: 0,
      not_watched: 0,
      findings_open: 0,
      findings_closed: 0,
      gone: 0,
    };
    const watchedRows = await ctx.db<{ url: string }[]>`select url from repos where enabled`;
    const watched = new Set<string>();
    const owners = new Map<string, string>();
    for (const row of watchedRows) {
      const slug = githubRepoOf(row.url);
      if (slug === undefined) continue;
      watched.add(`${slug.owner}/${slug.name}`.toLowerCase());
      if (!owners.has(slug.owner.toLowerCase())) owners.set(slug.owner.toLowerCase(), slug.owner);
    }
    let token: string | undefined;
    try {
      token = await config.token();
    } catch (error) {
      if (error instanceof TokenUnavailable) token = undefined;
      else throw error;
    }
    const reader: GithubReader = {
      apiUrl: config.apiUrl,
      fetch: fetcher,
      ...(config.timeoutMs === undefined ? {} : { timeoutMs: config.timeoutMs }),
      ...(token === undefined ? {} : { token }),
    };
    for (const owner of [...owners.values()].sort()) {
      const listing: Listing =
        reader.token === undefined
          ? { ok: false, class: 'no_token' }
          : await listOwner(reader, owner, ctx.signal);
      if (!listing.ok) {
        const cls = listing.class;
        counts[`not_run_${cls}`] = (counts[`not_run_${cls}`] ?? 0) + 1;
        await ctx.db`
          insert into discovery_runs (kind, scope, checked_at, outcome, not_run_class, seen)
          values ('github_repos', ${owner}, ${at}, 'not_run', ${cls}, null)
          on conflict (kind, scope) do update set checked_at = excluded.checked_at,
            outcome = excluded.outcome, not_run_class = excluded.not_run_class`;
        continue;
      }
      counts.owners = (counts.owners ?? 0) + 1;
      counts.repositories = (counts.repositories ?? 0) + listing.repos.length;
      if (!listing.complete) counts.capped = (counts.capped ?? 0) + 1;
      await ctx.db.begin(async (tx) => {
        for (const repo of listing.repos) {
          await tx`
            insert into discovered_repos (full_name, owner, name, visibility, archived,
                                          default_branch, pushed_at, url, seen_at, gone_at)
            values (${repo.fullName}, ${repo.owner}, ${repo.name}, ${repo.visibility},
                    ${repo.archived}, ${repo.defaultBranch}, ${repo.pushedAt}, ${repo.url}, ${at},
                    null)
            on conflict (full_name) do update set owner = excluded.owner, name = excluded.name,
              visibility = excluded.visibility, archived = excluded.archived,
              default_branch = excluded.default_branch, pushed_at = excluded.pushed_at,
              url = excluded.url, seen_at = excluded.seen_at, gone_at = null`;
        }
        if (listing.complete) {
          const gone = await tx`
            update discovered_repos set gone_at = ${at}
            where lower(owner) = lower(${owner}) and gone_at is null
              and full_name <> all(${listing.repos.map((repo) => repo.fullName)}::text[])
            returning full_name`;
          counts.gone = (counts.gone ?? 0) + gone.length;
        }
        await tx`
          insert into discovery_runs (kind, scope, checked_at, outcome, not_run_class, seen)
          values ('github_repos', ${owner}, ${at}, 'ok', null, ${listing.repos.length})
          on conflict (kind, scope) do update set checked_at = excluded.checked_at,
            outcome = excluded.outcome, not_run_class = null, seen = excluded.seen`;

        // The findings of this owner's repositories.
        const rows = await tx<
          {
            full_name: string;
            visibility: string | null;
            archived: boolean;
            default_branch: string | null;
            pushed_at: Date | null;
            gone_at: Date | null;
          }[]
        >`
          select full_name, visibility, archived, default_branch, pushed_at, gone_at
          from discovered_repos where lower(owner) = lower(${owner})`;
        for (const row of rows) {
          const key = `github:${row.full_name}`;
          const isWatched = watched.has(row.full_name.toLowerCase());
          if (row.gone_at !== null || row.archived || isWatched) {
            const ownKey = fingerprint({
              source: 'posture',
              ruleId: REPOS_NOT_WATCHED_RULE,
              assetKey: key,
              anchor: row.full_name,
            });
            const open = await tx<{ id: string }[]>`
              select id from findings
              where fingerprint = ${ownKey} and status in ('open', 'awaiting_promotion')`;
            const why =
              row.gone_at !== null
                ? 'the token no longer lists it'
                : row.archived
                  ? 'it is archived'
                  : 'the platform watches it now';
            for (const finding of open) {
              if (await closeFinding(tx, finding.id, at, `Closed by the platform: ${why}.`))
                counts.findings_closed = (counts.findings_closed ?? 0) + 1;
            }
            continue;
          }
          counts.not_watched = (counts.not_watched ?? 0) + 1;
          const recent =
            row.pushed_at !== null && at.getTime() - row.pushed_at.getTime() <= RECENT_MS;
          await tx`
            insert into assets as a (kind, key, name, first_seen_at, last_seen_at)
            values ('repo', ${key}, ${row.full_name}, ${at}, ${at})
            on conflict (key) do update set last_seen_at = excluded.last_seen_at, retired_at = null`;
          await fileFinding(
            tx,
            at,
            {
              source: 'posture',
              rule_id: REPOS_NOT_WATCHED_RULE,
              asset_key: key,
              anchor: row.full_name,
              title: cutText(`Repository ${row.full_name} is not watched by the platform`, 500),
              severity: recent ? 'medium' : 'low',
              description:
                'The organisation has this repository and the platform does not watch it, so no ' +
                'code, secret, dependency, supply chain, image or pull request scan reads it: ' +
                'what it exposes is not known.' +
                (recent
                  ? ' It was pushed to in the last 90 days.'
                  : ' It has had no push in the last 90 days.'),
              remediation:
                'Watch it with repos.add (on its default branch), or archive it on GitHub if it ' +
                'is no longer used.',
              evidence: {
                full_name: row.full_name,
                visibility: row.visibility,
                default_branch: row.default_branch,
                pushed_at: row.pushed_at?.toISOString() ?? null,
                recent_push: recent,
              },
            },
            true
          );
          counts.findings_open = (counts.findings_open ?? 0) + 1;
        }
      });
      await ctx.heartbeat();
    }
    return counts;
  };
}
