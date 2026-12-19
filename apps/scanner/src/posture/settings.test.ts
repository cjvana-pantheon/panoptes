// The GitHub repository settings checks against a stand-in for the GitHub REST API on loopback,
// built from the documented answers (docs.github.com, read 2026-12-11): 200 with the documented
// fields, 404 "Resource not found", and 403 "Resource not accessible by personal access token"
// for a token without the permission. Each check passes, fails, or does not run; through the
// dependabot.check job a failed one is filed, a passed one closes its finding, and one that did
// not run neither files nor closes anything.

import { createServer } from 'node:http';
import { type Job, jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { JobContext } from '../loop.js';
import { dependabotCheck } from './dependabot.js';
import { GITHUB_SETTINGS_CHECKS, checkGithubSettings } from './settings.js';

const NOW = new Date('2026-12-11T12:00:00.000Z');
// A stand-in, not a token of any service.
const TOKEN = 'test-only-github-token-Zx4';
const DEMO = '/repos/acme/demo';
const NO_PERMISSION = { message: 'Resource not accessible by personal access token' };
const NOT_FOUND = { message: 'Not Found' };

type Reply = [number, unknown];
let routes: Record<string, Reply> = {};
let base = '';
let server: ReturnType<typeof createServer>;

beforeAll(async () => {
  server = createServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://stub');
    const key = `${url.pathname}${url.search}`;
    const [status, body] = routes[key] ?? routes[url.pathname] ?? [404, NOT_FOUND];
    response.writeHead(status, { 'content-type': 'application/json' });
    response.end(body === undefined ? '' : JSON.stringify(body));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('the stand-in has no port');
  base = `http://127.0.0.1:${String(address.port)}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

const REPO_PRIVATE = {
  default_branch: 'main',
  private: true,
  visibility: 'private',
  owner: { login: 'acme', type: 'Organization' },
  permissions: { admin: true, push: true, pull: true },
  security_and_analysis: {
    secret_scanning: { status: 'enabled' },
    secret_scanning_push_protection: { status: 'enabled' },
  },
};

const PROTECTED = {
  required_pull_request_reviews: {
    dismiss_stale_reviews: true,
    require_code_owner_reviews: false,
    required_approving_review_count: 1,
  },
  allow_force_pushes: { enabled: false },
  allow_deletions: { enabled: false },
};

function passing(): Record<string, Reply> {
  return {
    [DEMO]: [200, REPO_PRIVATE],
    // main by classic protection; staging by a ruleset alone (classic protection absent).
    [`${DEMO}/branches/main/protection`]: [200, PROTECTED],
    [`${DEMO}/rules/branches/main`]: [200, []],
    [`${DEMO}/branches/staging/protection`]: [404, NOT_FOUND],
    [`${DEMO}/rules/branches/staging`]: [
      200,
      [
        { type: 'pull_request', parameters: {} },
        { type: 'non_fast_forward' },
        { type: 'deletion' },
      ],
    ],
    [`${DEMO}/actions/permissions/workflow`]: [
      200,
      { default_workflow_permissions: 'read', can_approve_pull_request_reviews: false },
    ],
    [`${DEMO}/actions/permissions`]: [
      200,
      { enabled: true, allowed_actions: 'selected', sha_pinning_required: false },
    ],
    [`${DEMO}/keys`]: [200, [{ id: 1, title: 'mirror', read_only: true, key: 'ssh-ed25519 AAA' }]],
    [`${DEMO}/collaborators`]: [200, []],
  };
}

function failing(): Record<string, Reply> {
  return {
    [DEMO]: [
      200,
      {
        ...REPO_PRIVATE,
        private: false,
        visibility: 'public',
        security_and_analysis: {
          secret_scanning: { status: 'disabled' },
          secret_scanning_push_protection: { status: 'disabled' },
        },
      },
    ],
    // main: no classic protection (and the token provably reads Administration), no rules.
    [`${DEMO}/branches/main/protection`]: [404, NOT_FOUND],
    [`${DEMO}/rules/branches/main`]: [200, []],
    // staging: protected, but force pushes allowed and no pull request needed.
    [`${DEMO}/branches/staging/protection`]: [200, { allow_force_pushes: { enabled: true } }],
    [`${DEMO}/rules/branches/staging`]: [200, [{ type: 'deletion' }]],
    [`${DEMO}/actions/permissions/workflow`]: [
      200,
      { default_workflow_permissions: 'write', can_approve_pull_request_reviews: true },
    ],
    [`${DEMO}/actions/permissions`]: [200, { enabled: true, allowed_actions: 'all' }],
    [`${DEMO}/keys`]: [
      200,
      [
        { id: 7, title: 'deploy bot', read_only: false, key: 'ssh-ed25519 AAA' },
        { id: 8, title: 'mirror', read_only: true, key: 'ssh-ed25519 BBB' },
      ],
    ],
    [`${DEMO}/collaborators`]: [200, [{ login: 'outsider-one', id: 3 }]],
  };
}

function withoutAdministration(): Record<string, Reply> {
  return {
    [DEMO]: [
      200,
      {
        default_branch: 'main',
        private: true,
        owner: { login: 'someone', type: 'User' },
        permissions: { admin: true, push: true, pull: true },
      },
    ],
    [`${DEMO}/branches/main/protection`]: [403, NO_PERMISSION],
    [`${DEMO}/rules/branches/main`]: [200, []],
    // A 404 for protection is not trusted when the token is not shown to read Administration.
    [`${DEMO}/branches/staging/protection`]: [404, NOT_FOUND],
    [`${DEMO}/rules/branches/staging`]: [200, [{ type: 'deletion' }]],
    [`${DEMO}/actions/permissions/workflow`]: [403, NO_PERMISSION],
    [`${DEMO}/actions/permissions`]: [403, NO_PERMISSION],
    [`${DEMO}/keys`]: [403, NO_PERMISSION],
  };
}

async function outcomes(
  replies: Record<string, Reply>,
  branches: readonly string[] = ['main', 'staging']
): Promise<Record<string, string>> {
  routes = replies;
  const ask = async (url: string) => {
    const response = await fetch(url);
    return { status: response.status, text: await response.text(), link: null };
  };
  const repoAnswer = await ask(`${base}${DEMO}`);
  const result = await checkGithubSettings({
    ask,
    base: `${base}${DEMO}`,
    repo: JSON.parse(repoAnswer.text),
    branches,
  });
  return Object.fromEntries(
    [...result.entries()].map(([check, outcome]) => [check, outcome.result])
  );
}

describe('GitHub repository settings', () => {
  it('passes every check on a repository set up well, a ruleset counting as protection', async () => {
    expect(await outcomes(passing())).toEqual(
      Object.fromEntries(GITHUB_SETTINGS_CHECKS.map((check) => [check, 'passed']))
    );
  });

  it('fails every check on a repository set up badly, saying what is missing', async () => {
    expect(await outcomes(failing())).toEqual(
      Object.fromEntries(GITHUB_SETTINGS_CHECKS.map((check) => [check, 'failed']))
    );
    routes = failing();
    const ask = async (url: string) => {
      const response = await fetch(url);
      return { status: response.status, text: await response.text(), link: null };
    };
    const result = await checkGithubSettings({
      ask,
      base: `${base}${DEMO}`,
      repo: failing()[DEMO]?.[1],
      branches: ['main', 'staging'],
    });
    const evidence = (check: (typeof GITHUB_SETTINGS_CHECKS)[number]) => {
      const outcome = result.get(check);
      return outcome?.result === 'failed' ? outcome.evidence : undefined;
    };
    expect(evidence('main_protected')).toMatchObject({
      branch: 'main',
      missing: ['pull_request', 'block_force_push', 'block_deletion'],
    });
    expect(evidence('staging_protected')).toMatchObject({
      missing: ['pull_request', 'block_force_push'],
    });
    expect(evidence('deploy_keys_write')).toMatchObject({ write_keys: 1, key_ids: [7] });
    expect(evidence('outside_collaborators')).toMatchObject({
      outside: 1,
      logins: ['outsider-one'],
    });
    expect(JSON.stringify([...result.values()])).not.toContain('ssh-ed25519');
  });

  it('does not run what the token may not read, and never reads a 404 as "off" then', async () => {
    expect(await outcomes(withoutAdministration())).toEqual({
      main_protected: 'not_run',
      staging_protected: 'not_run',
      actions_token: 'not_run',
      actions_allowed: 'not_run',
      deploy_keys_write: 'not_run',
      visibility: 'passed',
      secret_scanning: 'not_run',
      outside_collaborators: 'not_run',
    });
    // A branch that is not watched is not checked.
    expect(await outcomes(passing(), ['main'])).toMatchObject({
      main_protected: 'passed',
      staging_protected: 'not_run',
    });
  });

  it('does not run the visibility check when GitHub does not say whether the repository is private', async () => {
    const replies = passing();
    const silent: Record<string, unknown> = { ...REPO_PRIVATE };
    delete silent.private;
    delete silent.visibility;
    replies[DEMO] = [200, silent];
    routes = replies;
    const ask = async (url: string) => {
      const response = await fetch(url);
      return { status: response.status, text: await response.text(), link: null };
    };
    const result = await checkGithubSettings({
      ask,
      base: `${base}${DEMO}`,
      repo: silent,
      branches: ['main', 'staging'],
    });
    expect(result.get('visibility')).toEqual({ result: 'not_run', reason: 'GitHub did not say' });
    // The other checks it reads elsewhere still run.
    expect(result.get('main_protected')?.result).toBe('passed');
  });
});

function jobOf(): Job {
  return jobFromRow({
    id: '00000000-0000-4000-8000-0000000000bc',
    kind: 'dependabot.check',
    payload: { repo: 'demo' },
    state: 'claimed',
    priority: 0,
    run_after: NOW,
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 900,
    claimed_by: null,
    claimed_at: NOW,
    heartbeat_at: NOW,
    result: null,
    error: null,
    dedupe_key: null,
    created_at: NOW,
    finished_at: null,
  });
}

async function run(db: Sql): Promise<Record<string, unknown>> {
  const handler = dependabotCheck({
    token: () => Promise.resolve(TOKEN),
    apiUrl: base,
    now: () => NOW,
  });
  const ctx: JobContext = {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
  return z.record(z.string(), z.unknown()).parse(await handler(jobOf(), ctx));
}

async function githubFindings(db: Sql): Promise<string[]> {
  const rows = await db`
    select rule_id, status from findings where rule_id like 'github:%' order by rule_id`;
  return rows.map((row) => `${String(row.rule_id)} ${String(row.status)}`);
}

describe('GitHub settings through dependabot.check', () => {
  it('files failed checks, closes them once they pass, and leaves them when they do not run', () =>
    withRuntimeTestDb(async (db) => {
      await db`
        insert into repos (name, url, branches, created_at, updated_at)
        values ('demo', 'https://github.com/acme/demo.git',
                ${['main', 'staging']}, ${NOW}, ${NOW})`;
      expect(await run(db)).toMatchObject({ settings_failed: 0 });
      routes = failing();
      expect(await run(db)).toMatchObject({ settings_failed: GITHUB_SETTINGS_CHECKS.length });
      const all = GITHUB_SETTINGS_CHECKS.map((check) => `github:${check} open`).sort();
      expect(await githubFindings(db)).toEqual(all);
      // Nothing could be read: every finding stays as it was.
      routes = withoutAdministration();
      expect(await run(db)).toMatchObject({ settings_not_run: 7, settings_passed: 1 });
      expect(await githubFindings(db)).toEqual(
        all.map((row) => (row === 'github:visibility open' ? 'github:visibility fixed' : row))
      );
      routes = passing();
      expect(await run(db)).toMatchObject({ settings_passed: GITHUB_SETTINGS_CHECKS.length });
      expect(await githubFindings(db)).toEqual(all.map((row) => row.replace(' open', ' fixed')));
    }));
});
