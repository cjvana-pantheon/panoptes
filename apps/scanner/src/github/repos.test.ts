// The repository discovery (repos.ts) against a stand-in of GitHub's REST API and a real database
// as the runtime role: every repository the token sees is recorded and counted; one the platform
// does not watch is a posture finding (medium with a push in the last 90 days, low otherwise, none
// when archived), closed when it is watched, archived or no longer listed; no token means no
// request.

import { jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { JobContext } from '../loop.js';
import { TokenUnavailable } from '../token.js';
import { REPOS_NOT_WATCHED_RULE, reposDiscover } from './repos.js';

const NOW = new Date('2026-12-11T12:00:00Z');
const DAY = 86_400_000;
const API = 'https://api.test';

interface Listed {
  name: string;
  pushed?: Date | null;
  archived?: boolean;
  visibility?: string;
}

function repo(owner: string, one: Listed) {
  return {
    name: one.name,
    full_name: `${owner}/${one.name}`,
    owner: { login: owner },
    private: one.visibility !== 'public',
    visibility: one.visibility ?? 'private',
    archived: one.archived ?? false,
    default_branch: 'main',
    pushed_at: one.pushed === null ? null : (one.pushed ?? NOW).toISOString(),
    html_url: `https://github.com/${owner}/${one.name}`,
  };
}

function github(answers: Record<string, { status?: number; body?: unknown; link?: string }>) {
  const asked: { path: string; auth: boolean; method: string | undefined }[] = [];
  const fetcher = (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const path = url.slice(API.length);
    asked.push({
      path,
      auth: new Headers(init?.headers).has('authorization'),
      method: init?.method,
    });
    const answer = answers[path];
    if (answer === undefined)
      return Promise.resolve(new Response('{"message":"Not Found"}', { status: 404 }));
    return Promise.resolve(
      new Response(JSON.stringify(answer.body ?? []), {
        status: answer.status ?? 200,
        headers: answer.link === undefined ? {} : { link: answer.link },
      })
    );
  };
  return { fetcher, asked };
}

const ORG_PAGE_1 = '/orgs/acme/repos?type=all&per_page=100';
const ORG_PAGE_2 = '/orgs/acme/repos?type=all&per_page=100&page=2';

async function run(
  db: Sql,
  fetcher: typeof fetch,
  token: string | undefined | (() => Promise<string | undefined>),
  now = NOW
) {
  const ctx: JobContext = {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
  const job = jobFromRow({
    id: '00000000-0000-4000-8000-0000000000e6',
    kind: 'repos.discover',
    payload: {},
    state: 'claimed',
    priority: 0,
    run_after: now,
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 900,
    claimed_by: null,
    claimed_at: now,
    heartbeat_at: now,
    result: null,
    error: null,
    dedupe_key: null,
    created_at: now,
    finished_at: null,
  });
  const readToken = typeof token === 'function' ? token : () => Promise.resolve(token);
  return z
    .record(z.string(), z.unknown())
    .parse(
      await reposDiscover({ apiUrl: API, fetch: fetcher, token: readToken, now: () => now })(
        job,
        ctx
      )
    );
}

async function watch(db: Sql, name: string, url: string, enabled = true): Promise<void> {
  await db`
    insert into repos (name, url, branches, enabled) values (${name}, ${url}, array['main'], ${enabled})
    on conflict (name) do update set url = excluded.url, enabled = excluded.enabled`;
}

async function findings(db: Sql): Promise<Record<string, string>> {
  const rows = await db<{ key: string; severity: string; status: string }[]>`
    select a.key, f.severity, f.status from findings f join assets a on a.id = f.asset_id
    where f.rule_id = ${REPOS_NOT_WATCHED_RULE} order by a.key`;
  return Object.fromEntries(rows.map((row) => [row.key, `${row.severity} ${row.status}`]));
}

describe('repos.discover', () => {
  it('records every repository the token sees and files the ones the platform does not watch', () =>
    withRuntimeTestDb(async (db) => {
      await watch(db, 'acme.example', 'https://github.com/acme/app.git');
      await watch(db, 'plugins-old', 'https://github.com/acme/acme-plugins', false);
      const { fetcher, asked } = github({
        [ORG_PAGE_1]: {
          body: [
            repo('acme', { name: 'app' }),
            repo('acme', { name: 'acme-plugins' }),
            repo('acme', { name: 'northwind', pushed: new Date(NOW.getTime() - 200 * DAY) }),
          ],
          link: `<${API}${ORG_PAGE_2}>; rel="next"`,
        },
        [ORG_PAGE_2]: {
          body: [
            repo('acme', { name: 'archive-demo', archived: true }),
            repo('acme', { name: 'relay-demo', pushed: null, visibility: 'public' }),
          ],
        },
      });
      const result = await run(db, fetcher, 'held');
      expect(result).toMatchObject({
        owners: 1,
        repositories: 5,
        not_watched: 3,
        findings_open: 3,
      });
      expect(asked.every((one) => one.method === 'GET' && one.auth)).toBe(true);
      const runs = await db`select kind, scope, outcome, seen from discovery_runs`;
      expect(runs.map((row) => ({ ...row }))).toEqual([
        { kind: 'github_repos', scope: 'acme', outcome: 'ok', seen: 5 },
      ]);
      expect(await findings(db)).toEqual({
        'github:acme/relay-demo': 'low open',
        'github:acme/acme-plugins': 'medium open',
        'github:acme/northwind': 'low open',
      });
    }));

  it('closes a finding when the repository is watched, archived or no longer listed', () =>
    withRuntimeTestDb(async (db) => {
      await watch(db, 'acme.example', 'https://github.com/acme/app');
      const first = github({
        [ORG_PAGE_1]: {
          body: ['northwind', 'northwind-cloud', 'acme'].map((name) => repo('acme', { name })),
        },
      });
      await run(db, first.fetcher, 'held');
      expect(Object.values(await findings(db))).toEqual([
        'medium open',
        'medium open',
        'medium open',
      ]);
      await watch(db, 'northwind', 'https://github.com/ACME/Northwind');
      const later = github({
        [ORG_PAGE_1]: {
          body: [
            repo('acme', { name: 'northwind' }),
            repo('acme', { name: 'northwind-cloud', archived: true }),
          ],
        },
      });
      const result = await run(db, later.fetcher, 'held', new Date(NOW.getTime() + DAY));
      expect(result).toMatchObject({ findings_closed: 3, gone: 1 });
      expect(await findings(db)).toEqual({
        'github:acme/acme': 'medium fixed',
        'github:acme/northwind': 'medium fixed',
        'github:acme/northwind-cloud': 'medium fixed',
      });
      const gone = await db<{ full_name: string }[]>`
        select full_name from discovered_repos where gone_at is not null`;
      expect(gone.map((row) => row.full_name)).toEqual(['acme/acme']);
    }));

  it('makes no request without a token or unusable token file, and a failed listing closes nothing', () =>
    withRuntimeTestDb(async (db) => {
      await watch(db, 'acme.example', 'https://github.com/acme/app');
      const none = github({});
      expect(await run(db, none.fetcher, undefined)).toMatchObject({ not_run_no_token: 1 });
      expect(
        await run(db, none.fetcher, () => Promise.reject(new TokenUnavailable()))
      ).toMatchObject({ not_run_no_token: 1 });
      expect(none.asked).toEqual([]);
      const listed = github({
        [ORG_PAGE_1]: { body: [repo('acme', { name: 'northwind' })] },
      });
      await run(db, listed.fetcher, 'held');
      const limited = github({
        [ORG_PAGE_1]: { status: 429, body: { message: 'slow down' } },
      });
      expect(await run(db, limited.fetcher, 'held')).toMatchObject({ not_run_rate_limited: 1 });
      expect(await findings(db)).toEqual({ 'github:acme/northwind': 'medium open' });
      const runs = await db`select outcome, not_run_class, seen from discovery_runs`;
      expect(runs.map((row) => ({ ...row }))).toEqual([
        { outcome: 'not_run', not_run_class: 'rate_limited', seen: 1 },
      ]);
      const gone =
        await db`select count(*)::int as n from discovered_repos where gone_at is not null`;
      expect(gone[0]?.n).toBe(0);
    }));

  it('lists a user account through its own route when the owner is not an organisation', () =>
    withRuntimeTestDb(async (db) => {
      await watch(db, 'tool', 'https://github.com/alex-ops/tool');
      const { fetcher, asked } = github({
        '/users/alex-ops/repos?type=owner&per_page=100': {
          body: [repo('alex-ops', { name: 'tool' }), repo('alex-ops', { name: 'other' })],
        },
      });
      expect(await run(db, fetcher, 'held')).toMatchObject({ repositories: 2, not_watched: 1 });
      expect(asked.map((one) => one.path)).toEqual([
        '/orgs/alex-ops/repos?type=all&per_page=100',
        '/users/alex-ops/repos?type=owner&per_page=100',
      ]);
    }));
});
