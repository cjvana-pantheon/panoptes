// The dependabot.check job against a stand-in for the GitHub REST API on loopback (no live GitHub
// call), a real database as the runtime role, inventory written as a sync would write it, and
// the desk's own advisory matches handed in (this desk stores none yet): failed checks filed as posture findings, fixed ones closed, and with no
// token, or a permission missing, the checks that could not run named and nothing filed for them.

import { createServer } from 'node:http';
import { type Job, jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { JobContext } from '../loop.js';
import {
  CONFIG_MAX_CHARACTERS,
  CONFIG_MAX_PATTERNS,
  CONFIG_TOO_LARGE,
  COVERAGE_TOO_LARGE,
  PATTERN_MAX_CHARACTERS,
  type PlatformMatch,
  dependabotCheck,
  directoryCovers,
  requiredDirectories,
} from './dependabot.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
// A stand-in, not a token of any service.
const TOKEN = 'test-only-github-token-Kq7';

interface StubState {
  alerts: 'enabled' | 'disabled' | 'forbidden';
  fixes: { enabled: boolean; paused: boolean } | 'forbidden';
  config: string | null;
  alertPages: unknown[][];
  pulls: unknown[];
  admin: boolean;
}

let state: StubState;
// What the desk's own advisory match would hold for the repository.
let platformMatches: PlatformMatch[] = [];
let base = '';
let server: ReturnType<typeof createServer>;
const seenAuth: string[] = [];

const DEMO = '/repos/acme/demo';

beforeAll(async () => {
  server = createServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://stub');
    seenAuth.push(request.headers.authorization ?? '');
    const send = (status: number, value?: unknown, headers: Record<string, string> = {}): void => {
      response.writeHead(status, { 'content-type': 'application/json', ...headers });
      response.end(value === undefined ? '' : JSON.stringify(value));
    };
    expect(request.headers['x-github-api-version']).toBe('2022-11-28');
    if (url.pathname === DEMO) {
      send(200, { default_branch: 'main', permissions: { admin: state.admin, push: true } });
    } else if (url.pathname === `${DEMO}/vulnerability-alerts`) {
      send(state.alerts === 'enabled' ? 204 : state.alerts === 'disabled' ? 404 : 403);
    } else if (url.pathname === `${DEMO}/automated-security-fixes`) {
      if (state.fixes === 'forbidden') send(403, { message: 'Resource not accessible' });
      else send(200, state.fixes);
    } else if (url.pathname === `${DEMO}/contents/.github/dependabot.yml`) {
      expect(url.searchParams.get('ref')).toBe('main');
      expect(request.headers.accept).toBe('application/vnd.github.raw+json');
      if (state.config === null) send(404, { message: 'Not Found' });
      else {
        response.writeHead(200, { 'content-type': 'text/plain' });
        response.end(state.config);
      }
    } else if (url.pathname === `${DEMO}/contents/.github/dependabot.yaml`) {
      send(404, { message: 'Not Found' });
    } else if (url.pathname === `${DEMO}/dependabot/alerts`) {
      expect(url.searchParams.get('state')).toBe('open');
      const page = Number(url.searchParams.get('after') ?? '0');
      const next = page + 1 < state.alertPages.length;
      send(
        200,
        state.alertPages[page] ?? [],
        next
          ? {
              link: `<${base}${DEMO}/dependabot/alerts?state=open&per_page=100&after=${page + 1}>; rel="next"`,
            }
          : {}
      );
    } else if (url.pathname === `${DEMO}/pulls`) {
      expect(url.searchParams.get('base')).toBe('main');
      send(200, url.searchParams.get('page') === '1' ? state.pulls : []);
    } else {
      send(404, { message: 'Not Found' });
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('the stand-in has no port');
  base = `http://127.0.0.1:${String(address.port)}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

const CONFIG_GOOD = `version: 2
updates:
  - package-ecosystem: "npm"
    directories: ["/"]
    target-branch: "staging"
    schedule: { interval: "weekly" }
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule: { interval: "weekly" }
  - package-ecosystem: "docker"
    directories: ["/containers/*"]
    schedule: { interval: "weekly" }
`;

const CONFIG_NO_DOCKER = CONFIG_GOOD.split('  - package-ecosystem: "docker"')[0] ?? '';

function alert(number: number, ghsa: string, ecosystem: string, name: string) {
  return {
    number,
    state: 'open',
    dependency: { package: { ecosystem, name }, manifest_path: 'pnpm-lock.yaml', scope: 'runtime' },
    security_advisory: {
      ghsa_id: ghsa,
      cve_id: null,
      identifiers: [{ type: 'GHSA', value: ghsa }],
      severity: 'high',
    },
  };
}

function jobOf(payload: Record<string, unknown>): Job {
  return jobFromRow({
    id: '00000000-0000-4000-8000-0000000000bb',
    kind: 'dependabot.check',
    payload,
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

async function check(db: Sql, token: string | undefined): Promise<Record<string, unknown>> {
  const handler = dependabotCheck({
    token: () => Promise.resolve(token),
    apiUrl: base,
    now: () => NOW,
    matches: () => Promise.resolve(platformMatches),
  });
  const ctx: JobContext = {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
  return z.record(z.string(), z.unknown()).parse(await handler(jobOf({ repo: 'demo' }), ctx));
}

async function postureFindings(db: Sql): Promise<string[]> {
  const rows = await db`
    select rule_id, status from findings where source = 'posture' order by rule_id`;
  return rows.map((row) => `${String(row.rule_id)} ${String(row.status)}`);
}

async function seed(db: Sql, owner: Sql): Promise<void> {
  await db`
    insert into repos (name, url, branches, created_at, updated_at)
    values ('demo', 'https://github.com/acme/demo.git', ${['main', 'staging']},
            ${NOW}, ${NOW})`;
  const repo = z
    .object({ id: z.string() })
    .parse((await owner`select id from repos where name = 'demo'`)[0]);
  // Both branches synced, and the advisory match has read the inventory at those commits.
  await owner`
    update repos set
      sync_state = '{"main": {"commit": "m1", "complete": true},
                     "staging": {"commit": "abc", "complete": true}}'::jsonb,
      match_state = '{"main": {"commit": "m1"}, "staging": {"commit": "abc"}}'::jsonb
    where id = ${repo.id}`;
  const items = [
    ['npm', 'dependency', 'lodash', '4.17.20', 'pnpm-lock.yaml'],
    ['github_actions', 'action', 'actions/checkout', 'v6.0.1', '.github/workflows/ci.yml'],
    ['docker', 'image', 'node', '24', 'containers/api/Dockerfile'],
    ['runtime', 'runtime', 'node', '24', 'package.json'],
  ];
  for (const [ecosystem, kind, pkg, version, source] of items) {
    await owner`
      insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package, version,
                                   source_path, attrs, synced_at)
      values (${repo.id}, 'staging', 'abc', ${ecosystem ?? ''}, ${kind ?? ''}, ${pkg ?? ''},
              ${version ?? ''}, ${source ?? ''}, '{}'::jsonb, ${NOW})`;
  }
  // Two platform matches on main: lodash (which Dependabot also alerts on) and minimist (which it
  // does not).
  platformMatches = (
    [
      ['GHSA-aaaa-bbbb-cccc', 'lodash'],
      ['GHSA-dddd-eeee-ffff', 'minimist'],
    ] as const
  ).map(([key, pkg]) => ({
    ecosystem: 'npm',
    package: pkg,
    state: 'open',
    versions: { main: ['1.0.0'] },
    key,
    identifiers: [key],
  }));
}

describe('Dependabot health', () => {
  it('names the directories that need an entry and matches dependabot.yml patterns', () => {
    expect(
      requiredDirectories([
        'pnpm-lock.yaml',
        'apps/x/package-lock.json',
        '.github/workflows/ci.yml',
        'containers/api/Dockerfile',
        'containers/k6/Containerfile',
        'containers/dev/tools.Containerfile',
        'containers/ci/Containerfile.ci',
        'tools/ml/uv.lock',
        'package.json',
      ])
    ).toEqual([
      { ecosystems: ['npm'], directory: '/' },
      { ecosystems: ['github-actions'], directory: '/' },
      { ecosystems: ['npm'], directory: '/apps/x' },
      { ecosystems: ['docker'], directory: '/containers/api' },
      { ecosystems: ['docker'], directory: '/containers/ci' },
      { ecosystems: ['docker'], directory: '/containers/dev' },
      { ecosystems: ['docker'], directory: '/containers/k6' },
      { ecosystems: ['uv', 'pip'], directory: '/tools/ml' },
    ]);
    expect(directoryCovers('/containers/*', '/containers/api')).toBe(true);
    expect(directoryCovers('containers/*', '/containers/api/deep')).toBe(false);
    expect(directoryCovers('/apps/**', '/apps/a/b')).toBe(true);
    expect(directoryCovers('/', '/')).toBe(true);
    expect(directoryCovers('/apps/', '/apps')).toBe(true);
  });

  // The matcher directoryCovers replaced: a regular expression built from the pattern. It is the
  // reference for what a pattern covers, and is only ever run here, on tiny inputs.
  function coveredByExpression(pattern: string, directory: string): boolean {
    const withSlash = pattern.startsWith('/') ? pattern : `/${pattern}`;
    const trimmed = withSlash.replace(/\/+$/, '');
    const normal = trimmed === '' ? '/' : trimmed.replace(/\/{2,}/g, '/');
    if (!normal.includes('*')) return normal === directory;
    const escape = (text: string): string => text.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
    const source = normal
      .split('/')
      .map((segment) => (segment === '**' ? '.*' : segment.split('*').map(escape).join('[^/]*')))
      .join('/');
    return new RegExp(`^${source}$`).test(directory);
  }

  it('covers what the pattern expression covered, for every small pattern and path', () => {
    const parts = ['a', 'b', '*', '**', 'a*', '*b', 'a*b', 'a.b', '**b'];
    const names = ['a', 'b', 'ab', 'a.b', 'aXb'];
    const grow = (from: string[], steps: readonly string[]): string[] =>
      from.flatMap((prefix) => steps.map((step) => `${prefix}/${step}`));
    const one = grow([''], parts);
    const two = grow(one, parts);
    const patterns = ['/', ...one, ...two, ...grow(two, parts)];
    const first = grow([''], names);
    const second = grow(first, names);
    const directories = ['/', ...first, ...second, ...grow(second, names)];
    const differing: string[] = [];
    for (const pattern of patterns) {
      for (const directory of directories) {
        if (directoryCovers(pattern, directory) !== coveredByExpression(pattern, directory))
          differing.push(`${pattern} against ${directory}`);
      }
    }
    expect(patterns.length * directories.length).toBe(820 * 156);
    expect(differing).toEqual([]);
  });

  it('answers a deep pattern a repository can commit without stalling', () => {
    // The shape that took a pattern expression 30 seconds: twelve ** segments, forty levels.
    const stars = Array.from({ length: 12 }, () => '**').join('/');
    const directory = `/${Array.from({ length: 40 }, () => 'a').join('/')}`;
    const started = performance.now();
    expect(directoryCovers(`/${stars}/zz`, directory)).toBe(false);
    expect(directoryCovers(`/${stars}/a`, directory)).toBe(true);
    expect(performance.now() - started).toBeLessThan(1_000);
  });

  it('reads a dependabot.yml within its bounds and says not run past them', () =>
    withRuntimeTestDb(async (db, owner) => {
      await seed(db, owner);
      const healthy: StubState = {
        alerts: 'enabled',
        fixes: { enabled: true, paused: false },
        config: CONFIG_GOOD,
        alertPages: [
          [
            alert(1, 'GHSA-aaaa-bbbb-cccc', 'npm', 'lodash'),
            alert(4, 'GHSA-dddd-eeee-ffff', 'npm', 'minimist'),
          ],
        ],
        pulls: [],
        admin: true,
      };
      const reasonsOf = (result: Record<string, unknown>): Record<string, unknown> =>
        z.record(z.string(), z.unknown()).parse(result.not_run_reasons);
      const entry = (directories: readonly string[]): string =>
        'version: 2\nupdates:\n  - package-ecosystem: "npm"\n    directories: ' +
        `${JSON.stringify(directories)}\n    schedule: { interval: "weekly" }\n`;

      // A file larger than the check parses.
      state = { ...healthy, config: `${CONFIG_GOOD}#${'x'.repeat(CONFIG_MAX_CHARACTERS)}\n` };
      const large = await check(db, TOKEN);
      expect(large).toMatchObject({ not_run_config_parses: 1, not_run_manifests_covered: 1 });
      expect(reasonsOf(large)).toMatchObject({
        config_parses: CONFIG_TOO_LARGE,
        manifests_covered: CONFIG_TOO_LARGE,
      });

      // More directory patterns than the check keeps, and one longer than it keeps.
      const many = Array.from({ length: CONFIG_MAX_PATTERNS + 1 }, (_, n) => `/p${String(n)}`);
      state = { ...healthy, config: entry(many) };
      expect(reasonsOf(await check(db, TOKEN))).toMatchObject({ config_parses: CONFIG_TOO_LARGE });
      state = { ...healthy, config: entry([`/${'p'.repeat(PATTERN_MAX_CHARACTERS)}`]) };
      expect(reasonsOf(await check(db, TOKEN))).toMatchObject({ config_parses: CONFIG_TOO_LARGE });

      // Patterns within those bounds whose comparison with the inventory would cost more than the
      // check spends: 200 deep patterns against 100 deep lockfile folders.
      const repo = z
        .object({ id: z.string() })
        .parse((await owner`select id from repos where name = 'demo'`)[0]);
      const deep = Array.from({ length: 40 }, () => 'a').join('/');
      for (let n = 0; n < 100; n += 1) {
        await owner`
          insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package,
                                       version, source_path, attrs, synced_at)
          values (${repo.id}, 'staging', 'abc', 'npm', 'dependency', ${`deep-${String(n)}`}, '1.0.0',
                  ${`d${String(n)}/${deep}/package-lock.json`}, '{}'::jsonb, ${NOW})`;
      }
      const stars = Array.from({ length: 12 }, () => '**').join('/');
      const costly = Array.from({ length: 200 }, (_, n) => `/${stars}/zz${String(n)}`);
      state = { ...healthy, config: entry(costly) };
      const started = performance.now();
      const spent = await check(db, TOKEN);
      expect(performance.now() - started).toBeLessThan(5_000);
      expect(spent).toMatchObject({ not_run_manifests_covered: 1, findings_created: 0 });
      expect(spent).not.toHaveProperty('not_run_config_parses');
      expect(reasonsOf(spent)).toMatchObject({ manifests_covered: COVERAGE_TOO_LARGE });
      // A check that did not run files nothing and closes nothing.
      expect(await postureFindings(db)).toEqual([]);
    }));

  it('files each failed check, closes it once it passes, and pages the alerts', () =>
    withRuntimeTestDb(async (db, owner) => {
      await seed(db, owner);
      state = {
        alerts: 'enabled',
        fixes: { enabled: false, paused: false },
        config: CONFIG_NO_DOCKER,
        alertPages: [
          [alert(1, 'GHSA-aaaa-bbbb-cccc', 'npm', 'lodash')],
          [
            alert(2, 'GHSA-zzzz-yyyy-xxxx', 'npm', 'left-pad'),
            alert(3, 'GHSA-gggg-hhhh-iiii', 'go', 'x'),
          ],
        ],
        pulls: [
          { number: 7, user: { login: 'dependabot[bot]' }, base: { ref: 'main' } },
          { number: 8, user: { login: 'someone' }, base: { ref: 'main' } },
        ],
        admin: true,
      };
      const first = await check(db, TOKEN);
      expect(first).toMatchObject({
        checks_passed: 2,
        checks_failed: 5,
        checks_not_run: 0,
        findings_created: 5,
        alerts_open: 3,
      });
      expect(await postureFindings(db)).toEqual([
        'dependabot:alerts_not_matched open',
        'dependabot:manifests_covered open',
        'dependabot:matches_not_alerted open',
        'dependabot:prs_against_main open',
        'dependabot:security_updates open',
      ]);
      const evidence = async (rule: string) =>
        z
          .object({ evidence: z.record(z.string(), z.unknown()) })
          .parse((await db`select evidence from findings where rule_id = ${rule}`)[0]).evidence;
      expect(await evidence('dependabot:manifests_covered')).toMatchObject({
        branch: 'staging',
        uncovered: 1,
        directories: ['docker:/containers/api'],
      });
      expect(await evidence('dependabot:alerts_not_matched')).toMatchObject({
        alerts_open: 3,
        not_matched: 1,
        not_inventoried_ecosystems: 1,
        sample: ['#2 GHSA-zzzz-yyyy-xxxx npm/left-pad'],
      });
      expect(await evidence('dependabot:matches_not_alerted')).toMatchObject({
        not_alerted: 1,
        sample: ['GHSA-dddd-eeee-ffff npm/minimist'],
      });
      expect(await evidence('dependabot:prs_against_main')).toMatchObject({ pull_requests: [7] });
      expect(seenAuth.every((header) => header === `Bearer ${TOKEN}`)).toBe(true);

      // Everything fixed: each check passes and its finding is closed as fixed.
      state = {
        ...state,
        fixes: { enabled: true, paused: false },
        config: CONFIG_GOOD,
        alertPages: [
          [
            alert(1, 'GHSA-aaaa-bbbb-cccc', 'npm', 'lodash'),
            alert(4, 'GHSA-dddd-eeee-ffff', 'npm', 'minimist'),
          ],
        ],
        pulls: [],
      };
      const second = await check(db, TOKEN);
      expect(second).toMatchObject({ checks_passed: 7, findings_closed: 5, findings_created: 0 });
      expect((await postureFindings(db)).every((line) => line.endsWith(' fixed'))).toBe(true);
    }));

  it('ends the cross-checks not run, filing nothing, until a match has read the synced commit', () =>
    withRuntimeTestDb(async (db, owner) => {
      await seed(db, owner);
      // main moved since the last match: the first real run filed "113 of 113 not matched" here.
      await owner`
        update repos set sync_state = jsonb_set(sync_state, '{main,commit}', '"m2"')
        where name = 'demo'`;
      state = {
        alerts: 'enabled',
        fixes: { enabled: true, paused: false },
        config: CONFIG_GOOD,
        alertPages: [[alert(2, 'GHSA-zzzz-yyyy-xxxx', 'npm', 'left-pad')]],
        pulls: [],
        admin: true,
      };
      const reason = 'no advisory match has run for the commit the inventory holds';
      const early = await check(db, TOKEN);
      expect(early).toMatchObject({
        not_run_alerts_not_matched: 1,
        not_run_matches_not_alerted: 1,
        not_run_reasons: { alerts_not_matched: reason, matches_not_alerted: reason },
      });
      expect(await postureFindings(db)).toEqual([]);

      // No sync of main has finished at all.
      await owner`update repos set sync_state = sync_state - 'main' where name = 'demo'`;
      expect(await check(db, TOKEN)).toMatchObject({
        not_run_reasons: { alerts_not_matched: 'no inventory sync of the branch has finished' },
      });

      // Once the match has read main at m2, the cross-check runs and files its result.
      await owner`
        update repos set
          sync_state = sync_state || '{"main": {"commit": "m2", "complete": true}}'::jsonb,
          match_state = match_state || '{"main": {"commit": "m2"}}'::jsonb
        where name = 'demo'`;
      expect(await check(db, TOKEN)).toMatchObject({ checks_failed: 2 });
      expect(await postureFindings(db)).toEqual([
        'dependabot:alerts_not_matched open',
        'dependabot:matches_not_alerted open',
      ]);
    }));

  it('runs nothing without a token, and only what a token without admin may ask', () =>
    withRuntimeTestDb(async (db, owner) => {
      await seed(db, owner);
      seenAuth.length = 0;
      const none = await check(db, undefined);
      expect(none).toMatchObject({ checks_passed: 0, checks_failed: 0, checks_not_run: 7 });
      for (const name of [
        'alerts_enabled',
        'security_updates',
        'config_parses',
        'manifests_covered',
        'alerts_not_matched',
        'matches_not_alerted',
        'prs_against_main',
      ]) {
        expect(none[`not_run_${name}`]).toBe(1);
      }
      expect(seenAuth).toEqual([]);
      expect(await postureFindings(db)).toEqual([]);

      // Not an admin: the two Administration checks are not asked; the rest run.
      state = {
        alerts: 'forbidden',
        fixes: 'forbidden',
        config: null,
        alertPages: [[alert(1, 'GHSA-aaaa-bbbb-cccc', 'npm', 'lodash')]],
        pulls: [],
        admin: false,
      };
      const partial = await check(db, TOKEN);
      expect(partial).toMatchObject({
        not_run_alerts_enabled: 1,
        not_run_security_updates: 1,
        checks_not_run: 2,
        not_run_reasons: {
          alerts_enabled: 'the token is not an admin of the repository',
          security_updates: 'the token is not an admin of the repository',
        },
      });
      expect(await postureFindings(db)).toEqual([
        'dependabot:config_parses open',
        'dependabot:manifests_covered open',
        'dependabot:matches_not_alerted open',
      ]);
    }));

  it('lowers fixture-manifest Dependabot cross-checks to low with fixture_manifest evidence and honors workspace suppressions', () =>
    withRuntimeTestDb(async (db, owner) => {
      await seed(db, owner);
      const [sup] = await owner<{ id: string }[]>`
        insert into finding_suppressions
          (name, repo_name, source, rule_pattern, action, reason, expires_at)
        values
          ('Suppress PRs against main', 'demo', 'posture', 'dependabot:prs_against_main',
           'auto_false_positive', 'Temporary release freeze', ${new Date(NOW.getTime() + 86_400_000)})
        returning id`;
      const fixtureAlert = {
        ...alert(77, 'GHSA-1111-2222-3333', 'pip', 'django'),
        dependency: {
          package: { ecosystem: 'pip', name: 'django' },
          manifest_path: 'apps/scanner/src/inventory/fixtures/requirements-dev.txt',
          scope: 'runtime',
        },
      };
      state = {
        alerts: 'enabled',
        fixes: { enabled: true, paused: false },
        config: CONFIG_GOOD,
        alertPages: [[alert(1, 'GHSA-aaaa-bbbb-cccc', 'npm', 'lodash'), fixtureAlert]],
        pulls: [{ number: 9, user: { login: 'dependabot[bot]' }, base: { ref: 'main' } }],
        admin: true,
      };
      await check(db, TOKEN);
      const rows = await db<
        { rule_id: string; severity: string; status: string; evidence: Record<string, unknown> }[]
      >`select rule_id, severity, status, evidence from findings where source = 'posture' order by rule_id`;
      const fixtureRow = rows.find((r) => r.rule_id === 'dependabot:alerts_not_matched');
      expect(fixtureRow).toMatchObject({
        rule_id: 'dependabot:alerts_not_matched',
        severity: 'low',
        status: 'open',
      });
      expect(fixtureRow?.evidence).toMatchObject({ fixture_manifest: true, fixture_alerts: 1 });
      const suppressedRow = rows.find((r) => r.rule_id === 'dependabot:prs_against_main');
      expect(suppressedRow).toMatchObject({
        rule_id: 'dependabot:prs_against_main',
        status: 'false_positive',
      });
      expect(suppressedRow?.evidence).toMatchObject({
        suppressed_by: 'workspace_rule',
        suppression_rule_id: sup!.id,
      });
      const [hit] = await owner<{ hit_count: number; last_hit_at: Date | null }[]>`
        select hit_count, last_hit_at from finding_suppressions where id = ${sup!.id}`;
      expect(hit).toEqual({ hit_count: 1, last_hit_at: NOW });

      // Revoking the auto_false_positive rule reopens the posture finding on the next check!
      await owner`update finding_suppressions set revoked_at = ${NOW} where id = ${sup!.id}`;
      await check(db, TOKEN);
      const [reopened] = await db<{ status: string }[]>`
        select status from findings where rule_id = 'dependabot:prs_against_main'`;
      expect(reopened?.status).toBe('open');

      // A human false_positive must NEVER be overwritten with suppressed_by='workspace_rule'
      // and must NEVER be reopened when a matching auto_false_positive rule is later revoked!
      const [fpRow] = await owner<{ id: string }[]>`
        select id from findings where rule_id = 'dependabot:prs_against_main'`;
      await owner`
        update findings
        set status = 'false_positive',
            evidence = evidence - 'suppressed_by' - 'suppression_rule_id'
        where id = ${fpRow!.id}`;
      await owner`
        insert into finding_comments (finding_id, author_kind, body, created_at)
        values (${fpRow!.id}, 'account', 'false_positive - intentional main PRs', ${NOW})`;
      const [secondSup] = await owner<{ id: string }[]>`
        insert into finding_suppressions
          (name, repo_name, source, rule_pattern, action, reason, expires_at)
        values
          ('Temp rule over human FP', 'demo', 'posture', 'dependabot:prs_against_main',
           'auto_false_positive', 'Should not clobber human FP', ${new Date(NOW.getTime() + 86_400_000)})
        returning id`;
      await check(db, TOKEN);
      const [afterSecondSup] = await db<{ status: string; evidence: Record<string, unknown> }[]>`
        select status, evidence from findings where id = ${fpRow!.id}`;
      expect(afterSecondSup?.status).toBe('false_positive');
      expect(afterSecondSup?.evidence.suppressed_by).toBeUndefined();

      await owner`update finding_suppressions set revoked_at = ${NOW} where id = ${secondSup!.id}`;
      await check(db, TOKEN);
      const [afterSecondRevoke] = await db<{ status: string }[]>`
        select status from findings where id = ${fpRow!.id}`;
      expect(afterSecondRevoke?.status).toBe('false_positive');
    }));
});
