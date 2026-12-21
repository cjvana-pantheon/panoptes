// End-to-end integration proof for per-engine execution health and partial-coverage reporting:
// runs real code.scan jobs through the scanner loop against Postgres, proving that when opengrep
// and gitleaks pass while trivy fails inside code.scan, scan_engine_runs + scans.engines_status
// report trivy as failing (never false-green ok), mark the parent job partial_coverage: true,
// scrub raw stderr secrets/URLs, distinguish configured missing binaries from unconfigured not_run,
// surface partial fleet coverage across repos, and recover cleanly once every repo passes.

import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { CODE_SCAN, type Actor, invoke, launchScans } from '@panoptes/capabilities';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type JobHandler, runLoop } from '../loop.js';
import { codeScan } from './scan.js';

const run = promisify(execFile);

const OPENGREP_OK_BIN = `#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
const output = args[args.indexOf('--output') + 1];
writeFileSync(output, JSON.stringify({ version: '2.2.0', results: [], errors: [], paths: { scanned: ['src/app.ts'] } }));
`;

const GITLEAKS_OK_BIN = `#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
const report = args[args.indexOf('--report-path') + 1];
writeFileSync(report, JSON.stringify([]));
`;

const TRIVY_DB_FAIL_BIN = `#!/usr/bin/env node
process.stderr.write(
  'FATAL failed to download vulnerability DB from https://user:ghp_SecretLeakToken01234567890123456789@ghcr.io/aquasecurity/trivy-db?token=abc at /Users/dev/cache/trivy.db\\n'
);
process.exit(1);
`;

const TRIVY_OK_BIN = `#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
const output = args[args.indexOf('--output') + 1];
writeFileSync(output, JSON.stringify({ SchemaVersion: 2, Results: [] }));
`;

async function git(dir: string, ...args: string[]): Promise<void> {
  await run('git', ['-C', dir, ...args], {
    env: {
      PATH: process.env.PATH,
      HOME: dir,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_TERMINAL_PROMPT: '0',
      GIT_AUTHOR_NAME: 'fixture',
      GIT_AUTHOR_EMAIL: 'fixture@example.com',
      GIT_COMMITTER_NAME: 'fixture',
      GIT_COMMITTER_EMAIL: 'fixture@example.com',
    },
  });
}

async function initFixtureRepo(dir: string): Promise<void> {
  await mkdir(path.join(dir, 'src'), { recursive: true });
  await mkdir(path.join(dir, '.github', 'workflows'), { recursive: true });
  await git(dir, 'init', '--initial-branch=main');
  await writeFile(path.join(dir, 'src/app.ts'), 'export const ok = 1;\n');
  await writeFile(
    path.join(dir, '.github/workflows/ci.yml'),
    'name: ci\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n'
  );
  await git(dir, 'add', '--all');
  await git(dir, 'commit', '--quiet', '--no-gpg-sign', '-m', 'init');
}

async function writeBin(dir: string, name: string, source: string): Promise<string> {
  const full = path.join(dir, name);
  await writeFile(full, source);
  await chmod(full, 0o755);
  return full;
}

async function drainCodeScans(
  db: Sql,
  worker: string,
  handler: JobHandler,
  now: () => Date
): Promise<void> {
  const controller = new AbortController();
  const loop = runLoop({
    db,
    worker,
    pollMs: 20,
    now,
    signal: controller.signal,
    log: () => {},
    handlers: new Map([[CODE_SCAN, handler]]),
  });
  const deadline = Date.now() + 30_000;
  for (;;) {
    const [row] = await db<{ n: number }[]>`
      select count(*)::int as n from scan_jobs
      where kind = ${CODE_SCAN} and state in ('queued', 'claimed')`;
    if (row?.n === 0) break;
    if (Date.now() > deadline) throw new Error('code scans did not finish in 30s');
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  controller.abort('SIGTERM');
  await loop;
}

describe('per-engine scanner execution health (end-to-end)', () => {
  it('marks trivy failing, job partial_coverage, scrubs stderr secrets, keeps unconfigured engines not_run, and tracks fleet recovery', async () => {
    const tmp = await mkdtemp(path.join(tmpdir(), 'panoptes-engine-health-'));
    try {
      const repoApp = path.join(tmp, 'acme-app');
      const repoApi = path.join(tmp, 'acme-api');
      const bins = path.join(tmp, 'bins');
      const rulesDir = path.join(tmp, 'rules');
      const scratchDir = path.join(tmp, 'scratch');
      await mkdir(bins, { recursive: true });
      await mkdir(rulesDir, { recursive: true });
      await mkdir(scratchDir, { recursive: true });
      await initFixtureRepo(repoApp);
      await initFixtureRepo(repoApi);

      const opengrepCmd = await writeBin(bins, 'opengrep', OPENGREP_OK_BIN);
      const gitleaksCmd = await writeBin(bins, 'gitleaks', GITLEAKS_OK_BIN);
      const trivyFailCmd = await writeBin(bins, 'trivy-fail', TRIVY_DB_FAIL_BIN);
      const trivyOkCmd = await writeBin(bins, 'trivy-ok', TRIVY_OK_BIN);

      await withRuntimeTestDb(async (app, owner) => {
        const readActor: Actor = {
          kind: 'token',
          id: randomUUID(),
          scopes: ['read'],
          ownerAccountId: randomUUID(),
          prefix: 'testread',
        };
        const system: Actor = { kind: 'system' };
        const baseTime = new Date('2026-12-20T12:00:00.000Z').getTime();
        let tick = 0;
        const nextNow = () => new Date(baseTime + ++tick * 1_000);

        const [appRow] = await owner<{ id: string }[]>`
          insert into repos (name, url, branches, enabled)
          values ('acme/app', ${repoApp}, ${['main']}, true)
          returning id`;
        await owner`
          insert into repos (name, url, branches, enabled)
          values ('acme/api', ${repoApi}, ${['main']}, true)`;

        // 1. Queue and run code.scan on acme/app@main where opengrep+gitleaks pass, trivy fails
        //    with DB unavailable + secret URL on stderr, and zizmor is configured with a missing
        //    binary while kingfisher/osv/actionlint are disabled (not configured).
        const launched1 = await launchScans(
          { db: app, actor: system, now: nextNow() },
          { repo: 'acme/app', kind: 'code' }
        );
        expect(launched1.jobs).toHaveLength(1);
        const jobId1 = launched1.jobs[0]!.id;

        await drainCodeScans(
          app,
          'w-health-1',
          codeScan({
            scratchDir,
            now: nextNow,
            opengrep: { command: opengrepCmd, rulesDir },
            gitleaks: { command: gitleaksCmd },
            optionalEngines: {
              trivy: { command: trivyFailCmd },
              zizmor: { command: path.join(bins, 'does-not-exist-zizmor') },
            },
          }),
          nextNow
        );

        // Verify raw scan_engine_runs rows for job 1.
        const runs1 = await app<
          {
            job_id: string | null;
            repo_id: string | null;
            repo_name: string | null;
            branch: string | null;
            engine: string;
            outcome: string;
            failure_reason: string | null;
            partial_coverage: boolean;
          }[]
        >`
          select job_id, repo_id, repo_name, branch, engine, outcome, failure_reason, partial_coverage
          from scan_engine_runs
          where job_id = ${jobId1}
          order by engine`;
        expect(runs1.map((r) => [r.engine, r.outcome])).toEqual([
          ['actionlint', 'not_run'],
          ['gitleaks', 'ok'],
          ['kingfisher', 'not_run'],
          ['opengrep', 'ok'],
          ['osv', 'not_run'],
          ['trivy', 'failed'],
          ['zizmor', 'failed'],
        ]);
        const trivyRun = runs1.find((r) => r.engine === 'trivy')!;
        expect(trivyRun.repo_id).toBe(appRow!.id);
        expect(trivyRun.repo_name).toBe('acme/app');
        expect(trivyRun.branch).toBe('main');
        expect(trivyRun.failure_reason).toBe('trivy_db_unavailable');
        expect(trivyRun.failure_reason).not.toContain('ghp_');
        expect(trivyRun.failure_reason).not.toContain('https://');
        expect(trivyRun.failure_reason).not.toContain('/Users/');
        const zizmorRun = runs1.find((r) => r.engine === 'zizmor')!;
        expect(zizmorRun.failure_reason).toBe('binary_missing');

        // Verify scans.engines_status reports trivy & zizmor failing, opengrep & gitleaks ok,
        // and unconfigured engines not_run.
        const callRead = (name: string, input: object = {}) =>
          invoke({ db: app, actor: readActor, now: nextNow }, name, input);

        const status1 = (await callRead('scans.engines_status')) as {
          engines: {
            engine: string;
            status: string;
            partial_coverage: boolean;
            last_run_at: Date | null;
            last_success_at: Date | null;
            last_failure_at: Date | null;
            last_failure_reason: string | null;
            recent_failures: {
              repo_name: string | null;
              branch: string | null;
              finished_at: Date;
              reason: string;
            }[];
          }[];
        };
        const byEngine1 = new Map(status1.engines.map((e) => [e.engine, e]));
        expect(byEngine1.get('opengrep')).toMatchObject({
          status: 'ok',
          partial_coverage: false,
          last_failure_at: null,
          last_failure_reason: null,
          recent_failures: [],
        });
        expect(byEngine1.get('gitleaks')).toMatchObject({
          status: 'ok',
          partial_coverage: false,
        });
        expect(byEngine1.get('trivy')).toMatchObject({
          status: 'failing',
          partial_coverage: true,
          last_success_at: null,
          last_failure_reason: 'trivy_db_unavailable',
        });
        expect(byEngine1.get('trivy')?.recent_failures).toEqual([
          expect.objectContaining({
            repo_name: 'acme/app',
            branch: 'main',
            reason: 'trivy_db_unavailable',
          }),
        ]);
        expect(byEngine1.get('zizmor')).toMatchObject({
          status: 'failing',
          partial_coverage: true,
          last_failure_reason: 'binary_missing',
        });
        for (const unrun of ['kingfisher', 'osv', 'actionlint']) {
          expect(byEngine1.get(unrun)).toMatchObject({
            status: 'not_run',
            partial_coverage: false,
            last_run_at: null,
            last_success_at: null,
            last_failure_at: null,
            recent_failures: [],
          });
        }

        // Verify scans.list, scans.get, repos.status, and repos.list surface explicit degraded
        // coverage, sanitized failure reasons, and last_good_engine_runs.
        const listed = (await callRead('scans.list', { repo: 'acme/app' })) as {
          items: {
            id: string;
            state: string;
            coverage_status: string;
            partial_coverage: boolean;
            failed_engines: string[];
            engine_failure_reasons: Record<string, string>;
            last_good_engine_runs: Record<
              string,
              { finished_at: Date; job_id: string | null; commit: string | null }
            >;
          }[];
        };
        expect(listed.items[0]).toMatchObject({
          id: jobId1,
          state: 'done',
          coverage_status: 'degraded',
          partial_coverage: true,
          failed_engines: ['trivy', 'zizmor'],
          engine_failure_reasons: {
            trivy: 'trivy_db_unavailable',
            zizmor: 'binary_missing',
          },
        });
        expect(listed.items[0]?.last_good_engine_runs.opengrep?.job_id).toBe(jobId1);
        expect(listed.items[0]?.last_good_engine_runs.opengrep?.commit).toMatch(/^[0-9a-f]{40}$/);
        expect(listed.items[0]?.last_good_engine_runs.trivy).toBeUndefined();

        const detail = (await callRead('scans.get', { id: jobId1 })) as {
          coverage_status: string;
          partial_coverage: boolean;
          failed_engines: string[];
          engine_failure_reasons: Record<string, string>;
          last_good_engine_runs: Record<
            string,
            { finished_at: Date; job_id: string | null; commit: string | null }
          >;
          engine_runs: { engine: string; outcome: string; failure_reason: string | null }[];
          result: { untrusted: true; text: string };
        };
        expect(detail.coverage_status).toBe('degraded');
        expect(detail.partial_coverage).toBe(true);
        expect(detail.failed_engines).toEqual(['trivy', 'zizmor']);
        expect(detail.engine_failure_reasons).toEqual({
          trivy: 'trivy_db_unavailable',
          zizmor: 'binary_missing',
        });
        expect(detail.last_good_engine_runs.opengrep?.job_id).toBe(jobId1);
        expect(detail.engine_runs).toHaveLength(7);
        const parsedResult = JSON.parse(detail.result.text) as Record<string, unknown>;
        expect(parsedResult).toMatchObject({
          complete: 0,
          coverage_status: 'degraded',
          partial_coverage: true,
          failed_engines: ['trivy', 'zizmor'],
          engines_failed: 2,
        });

        const repoStatus = (await callRead('repos.status', { names: ['acme/app'] })) as {
          items: {
            name: string;
            branches: {
              branch: string;
              coverage_status: string;
              last_good_engine_runs: Record<
                string,
                { finished_at: Date; job_id: string | null; commit: string | null }
              >;
              engine_health: {
                last_scan_at: Date | null;
                coverage_status: string;
                partial_coverage: boolean;
                failed_engines: string[];
                partial_engines: string[];
                engine_failure_reasons: Record<string, string>;
                last_good_engine_runs: Record<
                  string,
                  { finished_at: Date; job_id: string | null; commit: string | null }
                >;
              };
            }[];
          }[];
        };
        expect(repoStatus.items[0]?.branches[0]).toMatchObject({
          branch: 'main',
          coverage_status: 'degraded',
          engine_health: {
            coverage_status: 'degraded',
            partial_coverage: true,
            failed_engines: ['trivy', 'zizmor'],
            partial_engines: [],
            engine_failure_reasons: {
              trivy: 'trivy_db_unavailable',
              zizmor: 'binary_missing',
            },
          },
        });
        expect(repoStatus.items[0]?.branches[0]?.last_good_engine_runs.opengrep?.job_id).toBe(
          jobId1
        );
        expect(repoStatus.items[0]?.branches[0]?.engine_health.last_scan_at).not.toBeNull();

        const reposListed = (await callRead('repos.list', {})) as {
          items: {
            name: string;
            branch_coverage: {
              branch: string;
              coverage_status: string;
              failed_engines: string[];
              last_good_engine_runs: Record<string, { finished_at: Date; job_id: string | null }>;
            }[];
          }[];
        };
        const listedApp = reposListed.items.find((r) => r.name === 'acme/app');
        expect(listedApp?.branch_coverage[0]).toMatchObject({
          branch: 'main',
          coverage_status: 'degraded',
          failed_engines: ['trivy', 'zizmor'],
        });

        // 2. Run code.scan on acme/api@main where trivy succeeds while acme/app@main is still failing:
        //    trivy MUST report status 'partial' (NOT 'ok'!), partial_coverage: true.
        await launchScans(
          { db: app, actor: system, now: nextNow() },
          { repo: 'acme/api', kind: 'code' }
        );
        await drainCodeScans(
          app,
          'w-health-2',
          codeScan({
            scratchDir,
            now: nextNow,
            opengrep: { command: opengrepCmd, rulesDir },
            gitleaks: { command: gitleaksCmd },
            optionalEngines: {
              trivy: { command: trivyOkCmd },
            },
          }),
          nextNow
        );

        const status2 = (await callRead('scans.engines_status')) as typeof status1;
        const trivy2 = status2.engines.find((e) => e.engine === 'trivy')!;
        expect(trivy2.status).toBe('partial');
        expect(trivy2.partial_coverage).toBe(true);
        expect(trivy2.last_success_at).not.toBeNull();
        expect(trivy2.last_failure_at).not.toBeNull();
        expect(trivy2.recent_failures[0]?.repo_name).toBe('acme/app');

        // 3. Re-scan acme/app@main with healthy trivy -> trivy recovers cleanly to 'ok'.
        await launchScans(
          { db: app, actor: system, now: nextNow() },
          { repo: 'acme/app', kind: 'code' }
        );
        await drainCodeScans(
          app,
          'w-health-3',
          codeScan({
            scratchDir,
            now: nextNow,
            opengrep: { command: opengrepCmd, rulesDir },
            gitleaks: { command: gitleaksCmd },
            optionalEngines: {
              trivy: { command: trivyOkCmd },
            },
          }),
          nextNow
        );

        const status3 = (await callRead('scans.engines_status')) as typeof status1;
        const trivy3 = status3.engines.find((e) => e.engine === 'trivy')!;
        expect(trivy3.status).toBe('ok');
        expect(trivy3.partial_coverage).toBe(false);
        // zizmor was disabled on the latest scan, so it now reports not_run cleanly.
        expect(status3.engines.find((e) => e.engine === 'zizmor')?.status).toBe('not_run');

        // 4. Subsequent Trivy failure on acme/app@main MUST degrade coverage again while surfacing
        //    the prior healthy Trivy run timestamp + job_id + commit in last_good_engine_runs!
        const healthyJobRes = (await callRead('scans.list', {
          repo: 'acme/app',
          kind: 'code.scan',
          limit: 1,
        })) as typeof listed;
        const healthyJobId = healthyJobRes.items[0]!.id;
        expect(healthyJobRes.items[0]?.coverage_status).toBe('complete');

        await launchScans(
          { db: app, actor: system, now: nextNow() },
          { repo: 'acme/app', kind: 'code' }
        );
        await drainCodeScans(
          app,
          'w-health-4',
          codeScan({
            scratchDir,
            now: nextNow,
            opengrep: { command: opengrepCmd, rulesDir },
            gitleaks: { command: gitleaksCmd },
            optionalEngines: {
              trivy: { command: trivyFailCmd },
            },
          }),
          nextNow
        );

        const degradedListRes = (await callRead('scans.list', {
          repo: 'acme/app',
          kind: 'code.scan',
          limit: 1,
        })) as typeof listed;
        const degradedJobId = degradedListRes.items[0]?.id;
        expect(degradedJobId).toBeDefined();
        expect(degradedJobId).not.toBe(healthyJobId);
        expect(degradedListRes.items[0]?.coverage_status).toBe('degraded');
        expect(degradedListRes.items[0]?.failed_engines).toEqual(['trivy']);
        expect(degradedListRes.items[0]?.last_good_engine_runs.trivy?.job_id).toBe(healthyJobId);

        const degradedDetail = (await callRead('scans.get', {
          id: degradedJobId!,
        })) as typeof detail;
        expect(degradedDetail.coverage_status).toBe('degraded');
        expect(degradedDetail.failed_engines).toEqual(['trivy']);
        expect(degradedDetail.engine_failure_reasons.trivy).toBe('trivy_db_unavailable');
        expect(degradedDetail.last_good_engine_runs.trivy).toMatchObject({
          job_id: healthyJobId,
        });
        expect(degradedDetail.last_good_engine_runs.trivy?.commit).toMatch(/^[0-9a-f]{40}$/);

        const repoStatusAfterFail = (await callRead('repos.status', {
          names: ['acme/app'],
        })) as typeof repoStatus;
        expect(repoStatusAfterFail.items[0]?.branches[0]).toMatchObject({
          branch: 'main',
          coverage_status: 'degraded',
        });
        expect(repoStatusAfterFail.items[0]?.branches[0]?.last_good_engine_runs.trivy?.job_id).toBe(
          healthyJobId
        );

        const repoListAfterFail = (await callRead('repos.list', {})) as {
          items: {
            name: string;
            branch_coverage: {
              branch: string;
              coverage_status: string;
              failed_engines: string[];
              last_good_engine_runs: Record<string, { job_id: string | null; finished_at: string }>;
            }[];
          }[];
        };
        const listedAppAfterFail = repoListAfterFail.items.find((r) => r.name === 'acme/app');
        expect(listedAppAfterFail?.branch_coverage[0]).toMatchObject({
          branch: 'main',
          coverage_status: 'degraded',
          failed_engines: ['trivy'],
        });
        expect(listedAppAfterFail?.branch_coverage[0]?.last_good_engine_runs.trivy?.job_id).toBe(
          healthyJobId
        );

        const statusAfterFail = (await callRead('scans.engines_status', {})) as {
          engines: {
            engine: string;
            status: string;
            coverage_status: string;
            last_good_run: { job_id: string | null; commit: string | null } | null;
          }[];
        };
        const trivy4 = statusAfterFail.engines.find((e) => e.engine === 'trivy');
        expect(trivy4?.status).toBe('failing');
        expect(trivy4?.coverage_status).toBe('failed');
        expect(trivy4?.last_good_run?.job_id).toBe(healthyJobId);
        expect(trivy4?.last_good_run?.commit).toMatch(/^[0-9a-f]{40}$/);
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });
});
