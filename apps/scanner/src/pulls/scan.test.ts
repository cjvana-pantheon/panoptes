// The pulls.scan job against a real database as the runtime role, with one stand-in on loopback
// answering as GitHub's REST API, and a stand-in gitleaks. No test reaches the internet, and
// nothing a pull request holds is run.

import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileFinding, repositoryAsset } from '@panoptes/capabilities';
import { jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { redactedPrefix } from '../code/gitleaks.js';
import type { JobContext } from '../loop.js';
import { type PullsConfig, pullsScan } from './scan.js';

const NL = String.fromCharCode(10);
const NOW = new Date('2026-12-11T12:00:00.000Z');
const REPO = '00000000-0000-4000-8000-0000000000f1';
const HEAD_1 = 'a'.repeat(40);
const HEAD_1B = 'b'.repeat(40);
const HEAD_2 = 'c'.repeat(40);

/** A stand-in gitleaks: every client_secret = "..." is a generic-api-key leak, secret in full. */
const GITLEAKS_STAND_IN = [
  '#!/usr/bin/env node',
  "import { readFileSync, readdirSync, writeFileSync } from 'node:fs';",
  "import path from 'node:path';",
  'const args = process.argv.slice(2);',
  'const root = args[1];',
  "const report = args[args.indexOf('--report-path') + 1];",
  'const leaks = [];',
  'const walk = (dir) => {',
  '  for (const entry of readdirSync(dir, { withFileTypes: true })) {',
  '    const full = path.join(dir, entry.name);',
  '    if (entry.isDirectory()) walk(full);',
  "    else readFileSync(full, 'utf8').split(String.fromCharCode(10)).forEach((text, index) => {",
  '      const match = /client_secret = "([^"]+)"/.exec(text);',
  '      if (match === null) return;',
  "      leaks.push({ RuleID: 'generic-api-key', Description: 'Detected a Generic API Key.',",
  '        StartLine: index + 1, EndLine: index + 1, StartColumn: 1, EndColumn: text.length,',
  "        Match: text, Secret: match[1], File: full, SymlinkFile: '', Commit: '', Entropy: 4.5,",
  "        Author: '', Email: '', Date: '', Message: '', Tags: [], Fingerprint: full });",
  '    });',
  '  }',
  '};',
  'walk(root);',
  'writeFileSync(report, JSON.stringify(leaks));',
].join(NL);

const OLD_SECRET = 'oldoldoldoldoldoldold1';
const NEW_SECRET = 'newnewnewnewnewnewnew2';
const MOVED_SECRET = 'movedmovedmovedmoved3';

const lockfile = (version: string) =>
  JSON.stringify({
    name: 'app',
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', dependencies: { lodash: `^${version}` } },
      'node_modules/lodash': { version, license: 'MIT' },
    },
  });

let answers = new Map<
  string,
  { status: number; body: unknown; headers?: Record<string, string> }
>();
const requests: { method: string; url: string }[] = [];
let server: ReturnType<typeof createServer>;
let base = '';

const blob = (text: string) => ({
  status: 200,
  body: { content: Buffer.from(text).toString('base64'), encoding: 'base64', size: text.length },
});

function roundOne(): void {
  answers = new Map();
  answers.set('/gh/repos/o/r/pulls?state=open&per_page=100', {
    status: 200,
    body: [
      {
        number: 1,
        title: 'Add the new client',
        user: { login: 'outsider' },
        html_url: 'https://github.com/o/r/pull/1',
        draft: false,
        created_at: '2026-12-10T10:00:00Z',
        updated_at: '2026-12-11T10:00:00Z',
        head: { ref: 'feature/client', sha: HEAD_1, repo: { full_name: 'outsider/r' } },
        base: { ref: 'main', repo: { full_name: 'o/r' } },
      },
      {
        number: 2,
        title: 'Docs',
        user: { login: 'member' },
        html_url: 'https://github.com/o/r/pull/2',
        created_at: '2026-12-10T09:00:00Z',
        updated_at: '2026-12-10T09:00:00Z',
        head: { ref: 'docs', sha: HEAD_2, repo: { full_name: 'o/r' } },
        base: { ref: 'main', repo: { full_name: 'o/r' } },
      },
    ],
  });
  answers.set('/gh/repos/o/r/pulls/1/files?per_page=100', {
    status: 200,
    body: [
      {
        filename: 'config/app.py',
        status: 'modified',
        sha: '1'.repeat(40),
        patch: [
          '@@ -1,1 +1,3 @@',
          ` client_secret = "${OLD_SECRET}"`,
          '+x = 1',
          `+client_secret = "${NEW_SECRET}"`,
        ].join(NL),
      },
      {
        filename: 'deploy/move.py',
        status: 'modified',
        sha: '2'.repeat(40),
        patch: [
          '@@ -1,2 +1,1 @@',
          `+client_secret = "${MOVED_SECRET}"`,
          '-y = 0',
          `-client_secret = "${MOVED_SECRET}"`,
        ].join(NL),
      },
      {
        filename: 'supabase/migrations/20260101000000_t.sql',
        status: 'added',
        sha: '3'.repeat(40),
        patch: '@@ -0,0 +1 @@' + NL + '+create table public.t (id int);',
      },
      { filename: 'package-lock.json', status: 'modified', sha: '4'.repeat(40), patch: null },
      { filename: 'old.txt', status: 'removed', sha: null, patch: null },
    ],
  });
  answers.set(
    `/gh/repos/o/r/git/blobs/${'1'.repeat(40)}`,
    blob([`client_secret = "${OLD_SECRET}"`, 'x = 1', `client_secret = "${NEW_SECRET}"`].join(NL))
  );
  answers.set(
    `/gh/repos/o/r/git/blobs/${'2'.repeat(40)}`,
    blob(`client_secret = "${MOVED_SECRET}"`)
  );
  answers.set(`/gh/repos/o/r/git/blobs/${'3'.repeat(40)}`, blob('create table public.t (id int);'));
  answers.set(`/gh/repos/o/r/git/blobs/${'4'.repeat(40)}`, blob(lockfile('4.17.20')));
  answers.set('/gh/repos/o/r/pulls/2/files?per_page=100', {
    status: 200,
    body: [
      {
        filename: 'README.md',
        status: 'modified',
        sha: '5'.repeat(40),
        patch: '@@ -1 +1 @@' + NL + '+docs',
      },
    ],
  });
  answers.set(`/gh/repos/o/r/git/blobs/${'5'.repeat(40)}`, blob('docs'));
  answers.set('/gh/repos/o/r/pulls/1/reviews?per_page=100', { status: 200, body: [] });
  answers.set('/gh/repos/o/r/pulls/1/comments?per_page=100', {
    status: 200,
    body: [
      {
        user: { login: 'codex-bot' },
        body: 'P1: this commits a client secret',
        path: 'config/app.py',
        line: 3,
        html_url: 'https://github.com/o/r/pull/1#discussion_r1',
        created_at: '2026-12-11T10:05:00Z',
      },
    ],
  });
  answers.set('/gh/repos/o/r/issues/1/comments?per_page=100', {
    status: 200,
    body: [{ user: { login: 'member' }, body: 'looks fine', created_at: '2026-12-11T10:06:00Z' }],
  });
  for (const kind of ['reviews', 'comments']) {
    answers.set(`/gh/repos/o/r/pulls/2/${kind}?per_page=100`, { status: 200, body: [] });
  }
  answers.set('/gh/repos/o/r/issues/2/comments?per_page=100', { status: 200, body: [] });
}

function roundTwo(): void {
  const listed = answers.get('/gh/repos/o/r/pulls?state=open&per_page=100');
  const first = z.array(z.record(z.string(), z.unknown())).parse(listed?.body)[0] ?? {};
  answers.set('/gh/repos/o/r/pulls?state=open&per_page=100', {
    status: 200,
    body: [
      {
        ...first,
        updated_at: '2026-12-11T11:00:00Z',
        head: { ref: 'feature/client', sha: HEAD_1B, repo: { full_name: 'outsider/r' } },
      },
    ],
  });
  answers.set('/gh/repos/o/r/pulls/1/files?per_page=100', {
    status: 200,
    body: [
      {
        filename: 'config/app.py',
        status: 'modified',
        sha: '6'.repeat(40),
        patch: ['@@ -1,1 +1,2 @@', ` client_secret = "${OLD_SECRET}"`, '+x = 2'].join(NL),
      },
      { filename: 'package-lock.json', status: 'modified', sha: '7'.repeat(40), patch: null },
    ],
  });
  answers.set(
    `/gh/repos/o/r/git/blobs/${'6'.repeat(40)}`,
    blob([`client_secret = "${OLD_SECRET}"`, 'x = 2'].join(NL))
  );
  answers.set(`/gh/repos/o/r/git/blobs/${'7'.repeat(40)}`, blob(lockfile('4.17.21')));
}

beforeAll(async () => {
  server = createServer((request, response) => {
    const url = request.url ?? '';
    requests.push({ method: request.method ?? '', url });
    const answer = answers.get(url) ?? { status: 404, body: { message: 'Not Found' } };
    response.writeHead(answer.status, { 'content-type': 'application/json', ...answer.headers });
    response.end(JSON.stringify(answer.body));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('the stand-in has no port');
  base = `http://127.0.0.1:${String(address.port)}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

async function runJob(db: Sql, config: PullsConfig): Promise<Record<string, unknown>> {
  const ctx: JobContext = {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
  const job = jobFromRow({
    id: '00000000-0000-4000-8000-0000000000f2',
    kind: 'pulls.scan',
    payload: { repo: 'hosted' },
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
  return z.record(z.string(), z.unknown()).parse(await pullsScan(config)(job, ctx));
}

async function findingsOf(db: Sql, number: number): Promise<string[]> {
  const rows = await db<{ rule_id: string; status: string; path: string | null }[]>`
    select f.rule_id, f.status, coalesce(f.evidence ->> 'path', f.evidence ->> 'package') as path
    from findings f join assets a on a.id = f.asset_id
    where a.key = ${`pull:hosted#${String(number)}`} order by 1, 3`;
  return rows.map((row) => `${row.rule_id} ${row.status} ${row.path ?? ''}`);
}

describe('pulls.scan', () => {
  let work = '';
  let config: PullsConfig;
  let osvDown = false;

  beforeAll(async () => {
    work = await mkdtemp(path.join(tmpdir(), 'pulls-test-'));
    await mkdir(path.join(work, 'engines'));
    await writeFile(path.join(work, 'engines', 'gitleaks'), GITLEAKS_STAND_IN);
    await chmod(path.join(work, 'engines', 'gitleaks'), 0o755);
    await mkdir(path.join(work, 'scratch'));
    config = {
      scratchDir: path.join(work, 'scratch'),
      github: { apiUrl: `${base}/gh`, fetch },
      scan: { gitleaks: { command: path.join(work, 'engines', 'gitleaks') } },
      matchVersions: (_db, deps) => {
        if (osvDown) return Promise.resolve({ ok: false });
        return Promise.resolve({
          ok: true,
          matched: deps.map((dep) =>
            dep.package === 'lodash' && dep.version === '4.17.20'
              ? [
                  {
                    key: 'GHSA-test-lodash',
                    aliases: ['CVE-2021-23337'],
                    severity: 'high',
                    title: 'Command injection in lodash template',
                    summary: 'Command injection in lodash template',
                    kev: false,
                    exploitSources: [],
                    rangeChecked: true,
                    fixed: ['4.17.21'],
                  },
                ]
              : []
          ),
        });
      },
      reviewerLogin: 'codex-bot',
      now: () => NOW,
    };
  });

  afterAll(async () => {
    await rm(work, { recursive: true, force: true });
  });

  it('scans open pull requests with parented assets, deduplicates against repo, closes on new head and PR close, and uses GET only', () =>
    withRuntimeTestDb(async (db) => {
      osvDown = false;
      roundOne();
      requests.length = 0;
      await db`
        insert into repos (id, name, url, branches, enabled)
        values (${REPO}, 'hosted', 'https://github.com/o/r.git', array['main'], true)`;
      // MOVED_SECRET is already on the repository, so pull 1 must not re-file it.
      await db.begin(async (tx) => {
        await repositoryAsset(tx, 'hosted', NOW);
        await fileFinding(
          tx,
          NOW,
          {
            source: 'scanner',
            rule_id: 'gitleaks:generic-api-key',
            asset_key: 'repo:hosted',
            title: 'A generic-api-key secret is in deploy/move.py',
            severity: 'medium',
            anchor: `deploy/move.py#${redactedPrefix(MOVED_SECRET)}#${MOVED_SECRET.length}#0`,
            ref: 'main',
          },
          true
        );
      });

      const first = await runJob(db, config);
      expect(first).toMatchObject({
        pulls_open: 2,
        pulls_closed: 0,
        pulls_scanned: 2,
        findings_created: 2,
        reviews_read: 2,
      });
      // Every GitHub request used GET.
      expect(
        requests.filter((r) => r.url.startsWith('/gh/')).every((r) => r.method === 'GET')
      ).toBe(true);
      // Child asset pull:hosted#1 is parented to repo:hosted.
      const parentRows = await db<{ parent_key: string | null }[]>`
        select p.key as parent_key
        from assets a left join assets p on p.id = a.parent_id
        where a.key = 'pull:hosted#1'`;
      expect(parentRows[0]?.parent_key).toBe('repo:hosted');

      // Pull 1 files only NEW_SECRET (added line) and lodash 4.17.20 (advisory);
      // OLD_SECRET (context line), MOVED_SECRET (already on repo) and whole-tree RLS check are excluded.
      expect(await findingsOf(db, 1)).toEqual([
        'GHSA-test-lodash open lodash',
        'gitleaks:generic-api-key open config/app.py',
      ]);
      // Reviewer comments filtered to codex-bot only.
      const [pr1] = await db<{ review_state: string; review_comments: unknown[] }[]>`
        select review_state, review_comments from pull_requests where number = 1`;
      expect(pr1?.review_state).toBe('read');
      expect(pr1?.review_comments).toHaveLength(1);

      // Re-running on unchanged heads scans nothing new.
      const repeat = await runJob(db, config);
      expect(repeat).toMatchObject({ pulls_open: 2, pulls_scanned: 0 });

      // Round two: PR 1 removes secret & bumps lodash; PR 2 is closed.
      roundTwo();
      const second = await runJob(db, config);
      expect(second).toMatchObject({
        pulls_open: 1,
        pulls_closed: 1,
        pulls_scanned: 1,
        findings_closed: 2,
      });
      expect(await findingsOf(db, 1)).toEqual([
        'GHSA-test-lodash fixed lodash',
        'gitleaks:generic-api-key fixed config/app.py',
      ]);
      const [pr2] = await db<{ state: string }[]>`
        select state from pull_requests where number = 2`;
      expect(pr2?.state).toBe('closed');
    }));

  it('leaves scanned_sha unset when a dependency matcher fails so the head retries', () =>
    withRuntimeTestDb(async (db) => {
      osvDown = true;
      roundOne();
      await db`
        insert into repos (id, name, url, branches, enabled)
        values (${REPO}, 'hosted', 'https://github.com/o/r.git', array['main'], true)`;
      const res = await runJob(db, config);
      expect(res).toMatchObject({ pulls_open: 2, scan_not_run_partial_retry: 1 });
      const [pr1] = await db<{ scanned_sha: string | null }[]>`
        select scanned_sha from pull_requests where number = 1`;
      expect(pr1?.scanned_sha).toBeNull();
    }));

  it('files and auto-closes supply:intent-drift-* findings on modified lockfiles and workflows', () =>
    withRuntimeTestDb(async (db) => {
      osvDown = false;
      const baseSha = '0'.repeat(40);
      const headBad = 'd'.repeat(40);
      const headGood = 'e'.repeat(40);
      const baseLock = JSON.stringify({
        name: 'northwind-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'northwind-app', dependencies: { lodash: '^4.17.21' } },
          'node_modules/lodash': {
            version: '4.17.21',
            license: 'MIT',
            resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
            integrity: 'sha512-clean==',
          },
        },
      });
      const badLock = JSON.stringify({
        name: 'northwind-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'northwind-app', dependencies: { loadsh: '^4.17.21' } },
          'node_modules/loadsh': {
            version: '4.17.21',
            license: 'MIT',
            resolved: 'https://evil.example/loadsh-4.17.21.tgz',
            integrity: 'sha512-typo==',
          },
        },
      });
      const goodLock = JSON.stringify({
        name: 'northwind-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'northwind-app', dependencies: { lodash: '^4.17.21' } },
          'node_modules/lodash': {
            version: '4.17.21',
            license: 'MIT',
            resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
            integrity: 'sha512-clean==',
          },
        },
      });
      const badWorkflow = [
        'name: CI',
        'permissions: {}',
        'jobs:',
        '  test:',
        '    steps:',
        '      - uses: acme/unpinned-tool@main',
      ].join(NL);
      const goodWorkflow = [
        'name: CI',
        'permissions: {}',
        'jobs:',
        '  test:',
        '    steps:',
        `      - uses: actions/checkout@${'f'.repeat(40)} # v4.1.1`,
      ].join(NL);

      answers = new Map();
      answers.set('/gh/repos/o/r/pulls?state=open&per_page=100', {
        status: 200,
        body: [
          {
            number: 9,
            title: 'Update dependencies and workflow',
            user: { login: 'dev' },
            html_url: 'https://github.com/o/r/pull/9',
            draft: false,
            created_at: '2026-12-10T10:00:00Z',
            updated_at: '2026-12-11T10:00:00Z',
            head: { ref: 'feat/deps', sha: headBad, repo: { full_name: 'o/r' } },
            base: { ref: 'main', sha: baseSha, repo: { full_name: 'o/r' } },
          },
        ],
      });
      answers.set('/gh/repos/o/r/pulls/9/files?per_page=100', {
        status: 200,
        body: [
          { filename: 'package-lock.json', status: 'modified', sha: '8'.repeat(40), patch: null },
          {
            filename: '.github/workflows/ci.yml',
            status: 'added',
            sha: '9'.repeat(40),
            patch: null,
          },
        ],
      });
      answers.set(`/gh/repos/o/r/contents/package-lock.json?ref=${baseSha}`, {
        status: 200,
        body: {
          type: 'file',
          size: Buffer.byteLength(baseLock, 'utf8'),
          encoding: 'base64',
          content: Buffer.from(baseLock, 'utf8').toString('base64'),
          sha: '5'.repeat(40),
        },
      });
      answers.set(`/gh/repos/o/r/git/blobs/${'8'.repeat(40)}`, blob(badLock));
      answers.set(`/gh/repos/o/r/git/blobs/${'9'.repeat(40)}`, blob(badWorkflow));
      for (const kind of ['reviews', 'comments']) {
        answers.set(`/gh/repos/o/r/pulls/9/${kind}?per_page=100`, { status: 200, body: [] });
      }
      answers.set('/gh/repos/o/r/issues/9/comments?per_page=100', { status: 200, body: [] });

      await db`
        insert into repos (id, name, url, branches, enabled)
        values (${REPO}, 'hosted', 'https://github.com/o/r.git', array['main'], true)`;

      const first = await runJob(db, config);
      expect(first).toMatchObject({ pulls_open: 1, pulls_scanned: 1 });
      const opened = (await findingsOf(db, 9)).filter((f) => f.startsWith('supply:intent-drift-'));
      expect(opened).toEqual([
        'supply:intent-drift-action-floating-or-retargeted open acme/unpinned-tool',
        'supply:intent-drift-registry-or-provenance-regression open loadsh',
        'supply:intent-drift-typosquat-dependency open loadsh',
      ]);

      // Fix the PR head: replace typosquat + non-canonical tarball + floating action -> auto-closed!
      answers.set('/gh/repos/o/r/pulls?state=open&per_page=100', {
        status: 200,
        body: [
          {
            number: 9,
            title: 'Update dependencies and workflow',
            user: { login: 'dev' },
            html_url: 'https://github.com/o/r/pull/9',
            draft: false,
            created_at: '2026-12-10T10:00:00Z',
            updated_at: '2026-12-11T11:00:00Z',
            head: { ref: 'feat/deps', sha: headGood, repo: { full_name: 'o/r' } },
            base: { ref: 'main', sha: baseSha, repo: { full_name: 'o/r' } },
          },
        ],
      });
      answers.set('/gh/repos/o/r/pulls/9/files?per_page=100', {
        status: 200,
        body: [
          { filename: 'package-lock.json', status: 'modified', sha: 'a'.repeat(40), patch: null },
          {
            filename: '.github/workflows/ci.yml',
            status: 'added',
            sha: 'b'.repeat(40),
            patch: null,
          },
        ],
      });
      answers.set(`/gh/repos/o/r/git/blobs/${'a'.repeat(40)}`, blob(goodLock));
      answers.set(`/gh/repos/o/r/git/blobs/${'b'.repeat(40)}`, blob(goodWorkflow));

      const second = await runJob(db, config);
      expect(second).toMatchObject({ pulls_open: 1, pulls_scanned: 1 });
      const closed = (await findingsOf(db, 9)).filter((f) => f.startsWith('supply:intent-drift-'));
      expect(closed).toEqual([
        'supply:intent-drift-action-floating-or-retargeted fixed acme/unpinned-tool',
        'supply:intent-drift-registry-or-provenance-regression fixed loadsh',
        'supply:intent-drift-typosquat-dependency fixed loadsh',
      ]);
    }));

  it('survives fork-PR unpaired surrogates, reads >2 MB lockfiles, withholds closure on too_large, and isolates multi-lockfile anchors', () =>
    withRuntimeTestDb(async (db) => {
      osvDown = false;
      const baseSha = '1'.repeat(40);
      const headOne = '2'.repeat(40);
      const headTwo = '3'.repeat(40);
      const bigPadding = 'x'.repeat(2_200_000);
      const bigLock = JSON.stringify({
        name: 'fork-app',
        lockfileVersion: 3,
        description: bigPadding,
        packages: {
          '': { name: 'fork-app' },
          'node_modules/loadsh': {
            version: '4.17.21',
            resolved: `https://evil.example/\uD800/loadsh-4.17.21.tgz`,
            integrity: 'sha512-bad==',
          },
        },
      });
      const smallLock = JSON.stringify({
        name: 'sub-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'sub-app' },
          'node_modules/loadsh': {
            version: '4.17.21',
            resolved: 'https://registry.npmjs.org/loadsh/-/loadsh-4.17.21.tgz',
            integrity: 'sha512-bad2==',
          },
        },
      });

      answers = new Map();
      answers.set('/gh/repos/o/r/pulls?state=open&per_page=100', {
        status: 200,
        body: [
          {
            number: 11,
            title: 'Fork PR with huge lockfile and surrogate',
            user: { login: 'external' },
            html_url: 'https://github.com/o/r/pull/11',
            draft: false,
            created_at: '2026-12-10T10:00:00Z',
            updated_at: '2026-12-11T10:00:00Z',
            head: { ref: 'fork-branch', sha: headOne, repo: { full_name: 'attacker/r' } },
            base: { ref: 'main', sha: baseSha, repo: { full_name: 'o/r' } },
          },
        ],
      });
      answers.set('/gh/repos/o/r/pulls/11/files?per_page=100', {
        status: 200,
        body: [
          {
            filename: 'apps/a/package-lock.json',
            status: 'added',
            sha: 'c'.repeat(40),
            patch: null,
          },
          {
            filename: 'apps/b/package-lock.json',
            status: 'added',
            sha: 'd'.repeat(40),
            patch: null,
          },
        ],
      });
      answers.set(`/gh/repos/o/r/git/blobs/${'c'.repeat(40)}`, blob(bigLock));
      answers.set(`/gh/repos/o/r/git/blobs/${'d'.repeat(40)}`, blob(smallLock));
      for (const kind of ['reviews', 'comments']) {
        answers.set(`/gh/repos/o/r/pulls/11/${kind}?per_page=100`, { status: 200, body: [] });
      }
      answers.set('/gh/repos/o/r/issues/11/comments?per_page=100', { status: 200, body: [] });

      await db`
        insert into repos (id, name, url, branches, enabled)
        values (${REPO}, 'hosted', 'https://github.com/o/r.git', array['main'], true)`;

      const first = await runJob(db, config);
      expect(first).toMatchObject({ pulls_open: 1, pulls_scanned: 1 });

      const opened = (await findingsOf(db, 11)).filter(
        (f) => f === 'supply:intent-drift-typosquat-dependency open loadsh'
      );
      expect(opened).toHaveLength(2);

      // Next commit: oversized >16 MB lockfile fails too_large -> MUST NOT auto-close open findings!
      answers.set('/gh/repos/o/r/pulls?state=open&per_page=100', {
        status: 200,
        body: [
          {
            number: 11,
            title: 'Fork PR with huge lockfile and surrogate',
            user: { login: 'external' },
            html_url: 'https://github.com/o/r/pull/11',
            draft: false,
            created_at: '2026-12-10T10:00:00Z',
            updated_at: '2026-12-11T11:00:00Z',
            head: { ref: 'fork-branch', sha: headTwo, repo: { full_name: 'attacker/r' } },
            base: { ref: 'main', sha: baseSha, repo: { full_name: 'o/r' } },
          },
        ],
      });
      answers.set('/gh/repos/o/r/pulls/11/files?per_page=100', {
        status: 200,
        body: [
          {
            filename: 'apps/a/package-lock.json',
            status: 'added',
            sha: 'e'.repeat(40),
            patch: null,
          },
        ],
      });
      answers.set(`/gh/repos/o/r/git/blobs/${'e'.repeat(40)}`, {
        status: 200,
        body: { size: 20 * 1024 * 1024, encoding: 'base64', content: '' },
      });

      const second = await runJob(db, config);
      expect(second).toMatchObject({ pulls_open: 1, pulls_scanned: 1 });
      const stillOpen = (await findingsOf(db, 11)).filter((f) =>
        f.startsWith('supply:intent-drift-')
      );
      expect(stillOpen.every((f) => f.includes(' open '))).toBe(true);
      expect(stillOpen.length).toBeGreaterThanOrEqual(2);
    }));

  it('suppresses false same-version hash alerts on verified Dependabot moving-tag pins while flagging unverified and exact-semver mutations', () =>
    withRuntimeTestDb(async (db) => {
      osvDown = false;
      const baseSha = '1'.repeat(40);
      const depHead = '2'.repeat(40);
      const manualHead = '3'.repeat(40);
      const exactHead = '4'.repeat(40);
      const oldCheckout = 'a'.repeat(40);
      const newCheckout = 'b'.repeat(40);
      const oldSetup = 'c'.repeat(40);
      const newSetup = 'd'.repeat(40);

      const baseWorkflow = [
        'name: CI',
        'permissions: {}',
        'jobs:',
        '  test:',
        '    steps:',
        `      - uses: actions/checkout@${oldCheckout} # v7`,
        `      - uses: actions/setup-node@${oldSetup} # v8`,
      ].join(NL);
      const bumpedMovingWorkflow = [
        'name: CI',
        'permissions: {}',
        'jobs:',
        '  test:',
        '    steps:',
        `      - uses: actions/checkout@${newCheckout} # v7`,
        `      - uses: actions/setup-node@${newSetup} # v8`,
      ].join(NL);
      const baseExactWorkflow = [
        'name: Release',
        'permissions: {}',
        'jobs:',
        '  release:',
        '    steps:',
        `      - uses: actions/checkout@${oldCheckout} # v7.2.1`,
      ].join(NL);
      const mutatedExactWorkflow = [
        'name: Release',
        'permissions: {}',
        'jobs:',
        '  release:',
        '    steps:',
        `      - uses: actions/checkout@${newCheckout} # v7.2.1`,
      ].join(NL);

      answers = new Map();
      answers.set('/gh/repos/o/r/pulls?state=open&per_page=100', {
        status: 200,
        body: [
          {
            number: 12,
            title: 'Bump actions/checkout from 7.0.1 to 7.0.2',
            user: { login: 'dependabot[bot]' },
            html_url: 'https://github.com/o/r/pull/12',
            draft: false,
            created_at: '2026-12-10T10:00:00Z',
            updated_at: '2026-12-11T10:00:00Z',
            head: {
              ref: 'dependabot/github_actions/actions/checkout-7',
              sha: depHead,
              repo: { full_name: 'o/r' },
            },
            base: { ref: 'main', sha: baseSha, repo: { full_name: 'o/r' } },
          },
          {
            number: 13,
            title: 'Tweak workflow checkout pin',
            user: { login: 'contributor' },
            html_url: 'https://github.com/o/r/pull/13',
            draft: false,
            created_at: '2026-12-10T10:00:00Z',
            updated_at: '2026-12-11T10:00:00Z',
            head: { ref: 'chore/ci-pin', sha: manualHead, repo: { full_name: 'o/r' } },
            base: { ref: 'main', sha: baseSha, repo: { full_name: 'o/r' } },
          },
          {
            number: 14,
            title: 'Bump actions/checkout',
            user: { login: 'dependabot[bot]' },
            html_url: 'https://github.com/o/r/pull/14',
            draft: false,
            created_at: '2026-12-10T10:00:00Z',
            updated_at: '2026-12-11T10:00:00Z',
            head: {
              ref: 'dependabot/github_actions/actions/checkout-7.2.1',
              sha: exactHead,
              repo: { full_name: 'o/r' },
            },
            base: { ref: 'main', sha: baseSha, repo: { full_name: 'o/r' } },
          },
        ],
      });

      answers.set('/gh/repos/o/r/pulls/12/files?per_page=100', {
        status: 200,
        body: [
          {
            filename: '.github/workflows/ci.yml',
            status: 'modified',
            sha: '5'.repeat(40),
            patch: null,
          },
        ],
      });
      answers.set('/gh/repos/o/r/pulls/13/files?per_page=100', {
        status: 200,
        body: [
          {
            filename: '.github/workflows/ci.yml',
            status: 'modified',
            sha: '5'.repeat(40),
            patch: null,
          },
        ],
      });
      answers.set('/gh/repos/o/r/pulls/14/files?per_page=100', {
        status: 200,
        body: [
          {
            filename: '.github/workflows/release.yml',
            status: 'modified',
            sha: '6'.repeat(40),
            patch: null,
          },
        ],
      });

      answers.set(`/gh/repos/o/r/contents/.github/workflows/ci.yml?ref=${baseSha}`, {
        status: 200,
        body: {
          type: 'file',
          size: Buffer.byteLength(baseWorkflow, 'utf8'),
          encoding: 'base64',
          content: Buffer.from(baseWorkflow, 'utf8').toString('base64'),
          sha: '7'.repeat(40),
        },
      });
      answers.set(`/gh/repos/o/r/contents/.github/workflows/release.yml?ref=${baseSha}`, {
        status: 200,
        body: {
          type: 'file',
          size: Buffer.byteLength(baseExactWorkflow, 'utf8'),
          encoding: 'base64',
          content: Buffer.from(baseExactWorkflow, 'utf8').toString('base64'),
          sha: '8'.repeat(40),
        },
      });
      answers.set(`/gh/repos/o/r/git/blobs/${'5'.repeat(40)}`, blob(bumpedMovingWorkflow));
      answers.set(`/gh/repos/o/r/git/blobs/${'6'.repeat(40)}`, blob(mutatedExactWorkflow));
      for (const n of [12, 13, 14]) {
        for (const kind of ['reviews', 'comments']) {
          answers.set(`/gh/repos/o/r/pulls/${n}/${kind}?per_page=100`, { status: 200, body: [] });
        }
        answers.set(`/gh/repos/o/r/issues/${n}/comments?per_page=100`, { status: 200, body: [] });
      }

      await db`
        insert into repos (id, name, url, branches, enabled)
        values (${REPO}, 'hosted', 'https://github.com/o/r.git', array['main'], true)`;

      const result = await runJob(db, config);
      expect(result).toMatchObject({ pulls_open: 3, pulls_scanned: 3 });

      const depFindings = (await findingsOf(db, 12)).filter((f) =>
        f.startsWith('supply:intent-drift-same-version-hash-mutation')
      );
      expect(depFindings).toEqual([]);

      const manualFindings = (await findingsOf(db, 13)).filter((f) =>
        f.startsWith('supply:intent-drift-same-version-hash-mutation')
      );
      expect(manualFindings).toEqual([
        'supply:intent-drift-same-version-hash-mutation open actions/checkout',
        'supply:intent-drift-same-version-hash-mutation open actions/setup-node',
      ]);

      const exactFindings = (await findingsOf(db, 14)).filter((f) =>
        f.startsWith('supply:intent-drift-same-version-hash-mutation')
      );
      expect(exactFindings).toEqual([
        'supply:intent-drift-same-version-hash-mutation open actions/checkout',
      ]);
    }));

  it('judges the licences a pull request brings in by the stored policy', () =>
    withRuntimeTestDb(async (db) => {
      roundOne();
      const lock = JSON.stringify({
        name: 'app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'app' },
          'node_modules/gpl-lib': { version: '1.0.0', license: 'GPL-3.0-only' },
          'node_modules/mpl-lib': { version: '1.0.0', license: 'MPL-2.0' },
        },
      });
      answers.set('/gh/repos/o/r/pulls/2/files?per_page=100', {
        status: 200,
        body: [
          { filename: 'package-lock.json', status: 'added', sha: 'd'.repeat(40), patch: null },
        ],
      });
      answers.set(`/gh/repos/o/r/git/blobs/${'d'.repeat(40)}`, blob(lock));
      await db`
        insert into repos (id, name, url, branches, enabled)
        values (${REPO}, 'hosted', 'https://github.com/o/r.git', array['main'], true)`;
      await db`
        insert into license_policies (
          scope_kind, scope_target, distribution_context, permissive_action,
          weak_copyleft_action, strong_copyleft_action, network_copyleft_action,
          prohibited_action, unknown_action, deny_licenses)
        values ('repo', 'hosted', 'saas_internal', 'allow', 'allow', 'allow', 'deny', 'deny',
                'warn', array['MPL-2.0'])`;
      const judged: string[] = [];
      await runJob(db, {
        ...config,
        checkSupply: (deps, _at, _signal, licences) => {
          for (const dep of deps) {
            const problem = licences.judge(
              { name: dep.package, version: dep.version, ecosystem: dep.ecosystem },
              'MPL-2.0'
            );
            judged.push(`${dep.package} ${problem?.evidence.policy_action ?? 'allowed'}`);
          }
          return Promise.resolve({ signals: [], reads: 0, notRun: 0, capped: false });
        },
      });
      const filed = await db<{ package: string; action: string }[]>`
        select f.evidence ->> 'package' as package, f.evidence ->> 'policy_action' as action
        from findings f join assets a on a.id = f.asset_id
        where a.key = 'pull:hosted#2' and f.rule_id = 'panoptes:licence-copyleft'`;
      expect(filed).toEqual([{ package: 'mpl-lib', action: 'deny' }]);
      expect(judged).toContain('mpl-lib deny');

      // A new head that still brings the package in under a waived licence doesn't fix it.
      const list = '/gh/repos/o/r/pulls?state=open&per_page=100';
      const [, docs] = z.array(z.record(z.string(), z.unknown())).parse(answers.get(list)?.body);
      const head = { ref: 'docs', sha: 'e'.repeat(40), repo: { full_name: 'o/r' } };
      answers.set(list, {
        status: 200,
        body: [{ ...docs, updated_at: '2026-12-11T11:30:00Z', head }],
      });
      await db`
        insert into license_ignore_rules (package_pattern, rationale, created_at, expires_at)
        values ('mpl-lib', 'Reviewed', ${NOW}, ${new Date(NOW.getTime() + 86_400_000)})`;
      await runJob(db, config);
      expect(await findingsOf(db, 2)).toEqual([
        'panoptes:licence-copyleft accepted_risk package-lock.json',
      ]);
      answers.set(list, { status: 200, body: [] });
      await runJob(db, config);
      expect(await findingsOf(db, 2)).toEqual([
        'panoptes:licence-copyleft fixed package-lock.json',
      ]);
    }));
});
