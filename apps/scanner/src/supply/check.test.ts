// The supply.check job against a real database as the runtime role, with one stand-in on loopback
// answering as npm, crates.io, PyPI and GitHub's releases would. No test reaches the internet.

import { createServer } from 'node:http';
import { applyReport, reportDigest } from '@panoptes/capabilities';
import { jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { JobContext } from '../loop.js';
import { registryUserAgent } from './registry.js';
import { type SupplyConfig, supplyCheck } from './check.js';

const NOW = new Date('2026-12-11T12:00:00.000Z');
const DAY = 86_400_000;
const REPO = '00000000-0000-4000-8000-0000000000e1';

const requests: string[] = [];
const answers = new Map<
  string,
  { status: number; body: unknown; headers?: Record<string, string> }
>();
let server: ReturnType<typeof createServer>;
let base = '';

beforeAll(async () => {
  server = createServer((request, response) => {
    const url = request.url ?? '';
    requests.push(url);
    const answer = answers.get(url) ?? { status: 404, body: { error: 'Not found' } };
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

function standardAnswers(): void {
  answers.clear();
  const ok = (url: string, body: unknown) => answers.set(url, { status: 200, body });
  ok('/npm/deprecated-lib/1.0.0', { deprecated: 'use better-lib instead', license: 'MIT' });
  ok('/npm/evil', {
    'dist-tags': { latest: '0.0.1-security' },
    versions: { '0.0.1-security': {} },
  });
  ok('/npm/gpl-lib/2.0.0', { license: 'GPL-3.0-only' });
  ok('/npm/old-lib/1.0.0', {
    license: 'MIT',
    repository: { type: 'git', url: 'git+https://github.com/o/old-lib.git' },
  });
  ok('/npm/old-lib/latest', { version: '1.2.0' });
  ok('/github/repos/o/old-lib/releases?per_page=100', [
    { tag_name: 'v1.1.0', name: '1.1.0', body: 'Fix a security issue in the parser', draft: false },
    { tag_name: 'v1.2.0', name: '1.2.0', body: 'faster', draft: false },
  ]);
  ok('/crates/api/v1/crates/yanked-crate/0.1.0', {
    version: {
      yanked: true,
      yank_message: 'unsound',
      license: 'MIT',
      created_at: '2025-01-01T00:00:00Z',
    },
  });
  ok('/pypi/pypi/requests/2.32.0/json', {
    info: {
      yanked: true,
      yanked_reason: 'conflicts with a mitigation',
      license_expression: 'Apache-2.0',
    },
    urls: [{ upload_time_iso_8601: '2024-05-20T16:08:19Z' }],
  });
  ok('/npm/fresh/2.0.0', {
    license: 'MIT',
    _npmUser: { name: 'mallory' },
    scripts: { postinstall: 'node steal.js' },
  });
  ok('/npm/fresh', {
    time: {
      '1.9.0': new Date(NOW.getTime() - 60 * DAY).toISOString(),
      '2.0.0': new Date(NOW.getTime() - 2 * DAY).toISOString(),
    },
    versions: {
      '1.9.0': { _npmUser: { name: 'alice' } },
      '2.0.0': { _npmUser: { name: 'mallory' } },
    },
  });
}

async function addItem(
  db: Sql,
  item: {
    ecosystem: string;
    package: string;
    version: string;
    source: string;
    attrs?: object;
    scope?: string;
  }
): Promise<void> {
  await db`
    insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package, version,
                                 source_path, scope, attrs)
    values (${REPO}, 'main', 'abc', ${item.ecosystem}, 'dependency', ${item.package},
            ${item.version}, ${item.source}, ${item.scope ?? 'prod'}, ${db.json(item.attrs ?? {})}::jsonb)`;
}

function config(extra: Partial<SupplyConfig> = {}): SupplyConfig {
  return {
    registry: {
      fetch,
      urls: { npm: `${base}/npm`, crates: `${base}/crates`, pypi: `${base}/pypi` },
      userAgent: registryUserAgent(undefined),
      timeoutMs: 5_000,
      cratesGapMs: 0,
    },
    github: { apiUrl: `${base}/github`, fetch },
    on: true,
    now: () => NOW,
    ...extra,
  };
}

async function run(db: Sql, cfg: SupplyConfig): Promise<Record<string, unknown>> {
  requests.length = 0;
  const ctx: JobContext = {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
  const job = jobFromRow({
    id: '00000000-0000-4000-8000-0000000000e2',
    kind: 'supply.check',
    payload: { repo: 'fixture' },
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
  return z.record(z.string(), z.unknown()).parse(await supplyCheck(cfg)(job, ctx));
}

async function open(db: Sql): Promise<string[]> {
  const rows = await db<{ rule_id: string; severity: string; key: string | null }[]>`
    select f.rule_id, f.severity, f.evidence ->> 'package' as key
    from findings f join assets a on a.id = f.asset_id
    where a.key = 'repo:fixture' and f.status = 'open' order by 1, 3`;
  return rows.map((row) => `${row.rule_id} ${row.severity} ${row.key ?? ''}`);
}

async function setup(db: Sql): Promise<void> {
  await db`
    insert into repos (id, name, url, branches, enabled, sync_state)
    values (${REPO}, 'fixture', '/repos/fixture', array['main'], true,
            ${db.json({ main: { complete: true, commit: 'abc' } })}::jsonb)`;
  await addItem(db, {
    ecosystem: 'npm',
    package: 'deprecated-lib',
    version: '1.0.0',
    source: 'pnpm-lock.yaml',
  });
  await addItem(db, {
    ecosystem: 'npm',
    package: 'evil',
    version: '1.2.3',
    source: 'pnpm-lock.yaml',
  });
  await addItem(db, {
    ecosystem: 'npm',
    package: 'gpl-lib',
    version: '2.0.0',
    source: 'pnpm-lock.yaml',
  });
  await addItem(db, {
    ecosystem: 'npm',
    package: 'old-lib',
    version: '1.0.0',
    source: 'pnpm-lock.yaml',
    attrs: { direct: true },
  });
  await addItem(db, {
    ecosystem: 'npm',
    package: 'private-lib',
    version: '1.0.0',
    source: 'pnpm-lock.yaml',
  });
  await addItem(db, {
    ecosystem: 'npm',
    package: 'link-lib',
    version: 'link:../x',
    source: 'pnpm-lock.yaml',
  });
  await addItem(db, {
    ecosystem: 'cargo',
    package: 'yanked-crate',
    version: '0.1.0',
    source: 'Cargo.lock',
  });
  await addItem(db, {
    ecosystem: 'cargo',
    package: 'git-crate',
    version: '0.3.0',
    source: 'Cargo.lock',
    attrs: { git: true },
  });
  await addItem(db, {
    ecosystem: 'pypi',
    package: 'requests',
    version: '2.32.0',
    source: 'uv.lock',
    scope: 'dev',
  });
}

describe('supply.check', () => {
  it('files the registry signals and a security fix with no advisory, then a bump own risks', async () => {
    standardAnswers();
    await withRuntimeTestDb(async (db) => {
      await setup(db);
      const first = await run(db, config());
      expect(await open(db)).toEqual([
        'supply:deprecated low deprecated-lib',
        'supply:licence_copyleft medium gpl-lib',
        'supply:removed critical evil',
        'supply:security_fix low old-lib',
        'supply:yanked medium requests',
        'supply:yanked medium yanked-crate',
      ]);
      expect(first).toMatchObject({
        baseline: 1,
        packages: 7,
        not_askable: 2,
        read_ok: 6,
        not_run_not_found: 1,
        release_repos_read: 1,
        findings_created: 6,
      });
      expect(requests.some((url) => url.includes('git-crate') || url.includes('link-lib'))).toBe(
        false
      );
      const quoted = await db<{ description: string }[]>`
        select description from findings where rule_id = 'supply:security_fix'`;
      expect(quoted[0]?.description).toContain('Fix a security issue in the parser');

      await addItem(db, {
        ecosystem: 'npm',
        package: 'fresh',
        version: '2.0.0',
        source: 'pnpm-lock.yaml',
      });
      await db`delete from inventory_items where package = 'deprecated-lib'`;
      answers.set('/npm/evil/1.2.3', { status: 503, body: {} });
      await db`update registry_versions set checked_at = ${new Date(NOW.getTime() - 30 * DAY)} where package = 'evil'`;
      const second = await run(db, config());
      expect(await open(db)).toEqual([
        'supply:install_script_added medium fresh',
        'supply:licence_copyleft medium gpl-lib',
        'supply:new_release low fresh',
        'supply:publisher_changed medium fresh',
        'supply:removed critical evil',
        'supply:security_fix low old-lib',
        'supply:yanked medium requests',
        'supply:yanked medium yanked-crate',
      ]);
      expect(second).toMatchObject({
        baseline: 0,
        new_versions: 1,
        risk_read: 1,
        findings_closed: 1,
      });
      expect(second).toMatchObject({ not_run_http_error: 1 });

      // Run 3: fresh@2.0.0 is now in supply_seen (isNew = false), yet its one-shot alerts
      // (install_script_added, new_release, publisher_changed) MUST remain open until removed!
      const third = await run(db, config());
      expect(third).toMatchObject({ findings_closed: 0 });
      expect(await open(db)).toEqual(
        expect.arrayContaining([
          'supply:install_script_added medium fresh',
          'supply:new_release low fresh',
          'supply:publisher_changed medium fresh',
        ])
      );
      // Removing fresh@2.0.0 from inventory DOES close its one-shot alerts (CLOSE_GONE).
      await db`delete from inventory_items where package = 'fresh'`;
      const fourth = await run(db, config());
      expect(fourth).toMatchObject({ findings_closed: 3 });
    });
  });

  it('asks at most its cap of packages a run, and counts the rest', async () => {
    standardAnswers();
    await withRuntimeTestDb(async (db) => {
      await setup(db);
      const capped = await run(db, config({ maxReads: 2 }));
      expect(capped).toMatchObject({ read_ok: 2, not_asked: 5 });
    });
  });

  it('stops asking GitHub once it answers that the rate limit is used up', async () => {
    standardAnswers();
    answers.set('/github/repos/o/old-lib/releases?per_page=100', {
      status: 403,
      body: { message: 'API rate limit exceeded' },
      headers: { 'x-ratelimit-remaining': '0' },
    });
    await withRuntimeTestDb(async (db) => {
      await setup(db);
      const result = await run(db, config());
      expect(result).toMatchObject({ release_repos_not_run: 1, release_rate_limited: 1 });
      const stored = await db<{ outcome: string; not_run_class: string | null }[]>`
        select outcome, not_run_class from release_notes`;
      expect(stored).toEqual([{ outcome: 'not_run', not_run_class: 'rate_limited' }]);
    });
  });

  it('reads nothing when switched off or when on is omitted', async () => {
    standardAnswers();
    await withRuntimeTestDb(async (db) => {
      await setup(db);
      expect(await run(db, config({ on: false }))).toEqual({ off: 1 });
      const omitted = config();
      delete omitted.on;
      expect(await run(db, omitted)).toEqual({ off: 1 });
      expect(requests).toEqual([]);
    });
  });

  it('never closes a CI intake receipt finding whose rule happens to carry a supply: prefix', async () => {
    standardAnswers();
    await withRuntimeTestDb(async (db) => {
      await setup(db);
      const report = JSON.stringify({
        format: 'issues-v1',
        tool: 'CI check',
        issues: [
          {
            rule: 'supply:deprecated',
            path: 'pnpm-lock.yaml',
            line: 1,
            severity: 'low',
            fingerprint: 'ci-supply-deprecated',
          },
        ],
      });
      const input = {
        repository: 'fixture',
        workspace: '.',
        branch: 'main',
        commit_sha: 'a'.repeat(40),
        channel: 'ci',
        report,
      };
      await db.begin((tx) =>
        applyReport(tx, { kind: 'system' }, NOW, { ...input, digest: reportDigest(input) })
      );
      const [ciFinding] = await db<{ id: string }[]>`
        select e.finding_id as id from intake_entries e where e.finding_id is not null`;
      expect(ciFinding?.id).toBeTruthy();

      await run(db, config());
      const [after] = await db<{ status: string }[]>`
        select status from findings where id = ${ciFinding!.id}`;
      expect(after?.status).toBe('open');
    });
  });
});
