// End-to-end Postgres regression suite modeling a multi-plugin lockfile repository:
// 3 repeated plugin lockfiles (`plugins/alpha`, `plugins/beta`, `plugins/gamma`),
// 3 shared OSV advisories across all 3 lockfiles (= 9 distinct OSV findings) plus 2 Trivy findings
// (`trivy_vuln` and `trivy_config`), exercising:
// 1. Initial scan + shared remediation grouping without hiding individual lockfile paths or counts.
// 2. Stale / truncated / older-timestamp / superseded-commit scans refusing to close ANY finding.
// 3. Post-merge hourly sync (`inventory.sync` + `schedule`) triggering change-driven `code.scan`
//    at `revB` where OSV succeeds and closes all 9 findings with exact commit-linked evidence and
//    system comments while Trivy fails with secret-bearing stderr (scrubbed everywhere), leaving
//    both Trivy findings open, parent job marked `partial_coverage: true`, and `scan_engine_runs`,
//    `scans.engines_status`, and `findings.get` exposing `failing` + `trivy_db_unavailable` +
//    actionable recovery guidance.

import { execFile } from 'node:child_process';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  CODE_SCAN,
  INVENTORY_SYNC,
  type Actor,
  codeScanJob,
  enqueueScanJob,
  findingClosureEvidenceSchema,
  findingVerificationSchema,
  findingVerificationSummarySchema,
  invoke,
} from '@panoptes/capabilities';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { codeScan } from './code/scan.js';
import { inventorySync } from './inventory/sync.js';
import { type JobHandler, type LogLine, runLoop } from './loop.js';
import { type Engines, queueDueScans } from './schedule.js';

const execFileAsync = promisify(execFile);

const REPO_NAME = 'acme/plugins-suite';
const LOCKFILE_PATHS = [
  'plugins/alpha/package-lock.json',
  'plugins/beta/package-lock.json',
  'plugins/gamma/package-lock.json',
] as const;

const OSV_ADVISORIES = [
  {
    id: 'GHSA-1111-aaaa-0001',
    alias: 'CVE-2026-0001',
    pkg: 'lodash',
    vulnerableVersion: '4.17.20',
    fixedVersion: '4.17.21',
    severity: 'HIGH',
    summary: 'Prototype pollution in lodash',
  },
  {
    id: 'GHSA-2222-bbbb-0002',
    alias: 'CVE-2026-0002',
    pkg: 'axios',
    vulnerableVersion: '1.6.0',
    fixedVersion: '1.7.9',
    severity: 'HIGH',
    summary: 'Server-side request forgery in axios',
  },
  {
    id: 'GHSA-3333-cccc-0003',
    alias: 'CVE-2026-0003',
    pkg: 'tar',
    vulnerableVersion: '6.1.12',
    fixedVersion: '7.5.2',
    severity: 'MEDIUM',
    summary: 'Arbitrary file overwrite in tar extraction',
  },
] as const;

const FAKE_TRIVY_BEARER_SECRET = 'sk-live-trivy-regression-bearer-secret-9988776655';

const GIT_ENV: NodeJS.ProcessEnv = {
  PATH: process.env.PATH,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_TERMINAL_PROMPT: '0',
  GIT_AUTHOR_NAME: 'Fixture Author',
  GIT_AUTHOR_EMAIL: 'fixture@example.com',
  GIT_COMMITTER_NAME: 'Fixture Author',
  GIT_COMMITTER_EMAIL: 'fixture@example.com',
};

const NONE: Engines = {
  inventory: false,
  posture: false,
  intel: false,
  supply: false,
  images: false,
  addresses: false,
  code: false,
  pulls: false,
  surface: false,
  hosts: false,
  discovery: false,
  monitor: false,
};

interface StandInState {
  osvMode: 'inspect' | 'partial' | 'force_clean';
  trivyMode: 'ok' | 'fail_db_secret';
}

function makePluginPackageJson(name: string, patched: boolean): string {
  return (
    JSON.stringify(
      {
        name,
        version: '1.0.0',
        dependencies: {
          lodash: patched ? '4.17.21' : '4.17.20',
          axios: patched ? '1.7.9' : '1.6.0',
          tar: patched ? '7.5.2' : '6.1.12',
        },
      },
      null,
      2
    ) + '\n'
  );
}

function makePluginLockfile(name: string, patched: boolean): string {
  const lodashVer = patched ? '4.17.21' : '4.17.20';
  const axiosVer = patched ? '1.7.9' : '1.6.0';
  const tarVer = patched ? '7.5.2' : '6.1.12';
  return (
    JSON.stringify(
      {
        name,
        version: '1.0.0',
        lockfileVersion: 3,
        requires: true,
        packages: {
          '': {
            name,
            version: '1.0.0',
            dependencies: {
              lodash: lodashVer,
              axios: axiosVer,
              tar: tarVer,
            },
          },
          'node_modules/lodash': { version: lodashVer },
          'node_modules/axios': { version: axiosVer },
          'node_modules/tar': { version: tarVer },
        },
      },
      null,
      2
    ) + '\n'
  );
}

async function git(repoDir: string, args: string[]): Promise<string> {
  const { stdout } = await execFileAsync('git', ['-C', repoDir, ...args], {
    env: { ...GIT_ENV, HOME: repoDir },
  });
  return stdout.trim();
}

async function writePluginLockfiles(repoDir: string, patched: boolean): Promise<void> {
  for (const plugin of ['alpha', 'beta', 'gamma'] as const) {
    const pluginDir = path.join(repoDir, 'plugins', plugin);
    await mkdir(pluginDir, { recursive: true });
    await writeFile(
      path.join(pluginDir, 'package.json'),
      makePluginPackageJson(`@acme/plugin-${plugin}`, patched)
    );
    await writeFile(
      path.join(pluginDir, 'package-lock.json'),
      makePluginLockfile(`@acme/plugin-${plugin}`, patched)
    );
  }
}

async function setupFixtureWorkspace(baseDir: string): Promise<{
  repoDir: string;
  scratchDir: string;
  enginesDir: string;
  stateFile: string;
  revA: string;
}> {
  const repoDir = path.join(baseDir, 'repo');
  const scratchDir = path.join(baseDir, 'scratch');
  const enginesDir = path.join(baseDir, 'engines');
  const stateFile = path.join(baseDir, 'standin-state.json');

  await mkdir(repoDir, { recursive: true });
  await mkdir(scratchDir, { recursive: true });
  await mkdir(enginesDir, { recursive: true });

  const opengrepScript = [
    '#!/usr/bin/env node',
    "import { writeFileSync } from 'node:fs';",
    'const args = process.argv.slice(2);',
    "writeFileSync(args[args.indexOf('--output') + 1], JSON.stringify({ results: [], errors: [] }));",
  ].join('\n');

  const gitleaksScript = [
    '#!/usr/bin/env node',
    "import { writeFileSync } from 'node:fs';",
    'const args = process.argv.slice(2);',
    "writeFileSync(args[args.indexOf('--report-path') + 1], '[]');",
  ].join('\n');

  // Stand-in osv-scanner inspects the actual checked-out plugin lockfiles in targetDir,
  // emitting 3 shared OSV advisories per vulnerable lockfile (= 9 findings at revA, 0 at revB).
  const osvScript = [
    '#!/usr/bin/env node',
    "import { existsSync, readFileSync } from 'node:fs';",
    "import path from 'node:path';",
    'const args = process.argv.slice(2);',
    "const targetDir = args[args.indexOf('-r') + 1] ?? process.cwd();",
    `const state = JSON.parse(readFileSync(${JSON.stringify(stateFile)}, 'utf8'));`,
    `const lockfiles = ${JSON.stringify(LOCKFILE_PATHS)};`,
    `const advisories = ${JSON.stringify(OSV_ADVISORIES)};`,
    "if (state.osvMode === 'partial') {",
    '  process.stdout.write(JSON.stringify({ results: [{ malformed: true }] }));',
    '  process.exit(0);',
    '}',
    "if (state.osvMode === 'force_clean') {",
    '  process.stdout.write(JSON.stringify({ results: [] }));',
    '  process.exit(0);',
    '}',
    'const results = [];',
    'for (const relPath of lockfiles) {',
    '  const fullPath = path.join(targetDir, relPath);',
    '  if (!existsSync(fullPath)) continue;',
    "  const lock = JSON.parse(readFileSync(fullPath, 'utf8'));",
    '  const pkgs = lock.packages ?? {};',
    '  const affected = [];',
    '  for (const adv of advisories) {',
    "    const entry = pkgs['node_modules/' + adv.pkg];",
    '    if (entry && entry.version === adv.vulnerableVersion) {',
    '      affected.push({',
    "        package: { name: adv.pkg, version: entry.version, ecosystem: 'npm' },",
    '        vulnerabilities: [{',
    '          id: adv.id,',
    '          aliases: [adv.alias],',
    '          summary: adv.summary,',
    '          database_specific: { severity: adv.severity },',
    '        }],',
    '      });',
    '    }',
    '  }',
    '  if (affected.length > 0) {',
    "    results.push({ source: { path: fullPath, type: 'lockfile' }, packages: affected });",
    '  }',
    '}',
    'process.stdout.write(JSON.stringify({ results }));',
    'process.exit(results.length > 0 ? 1 : 0);',
  ].join('\n');

  // Stand-in trivy reports 2 findings (1 trivy_vuln + 1 trivy_config) when ok, or exits 1 with
  // secret-bearing DB error stderr when failing.
  const trivyScript = [
    '#!/usr/bin/env node',
    "import { readFileSync, writeFileSync } from 'node:fs';",
    'const args = process.argv.slice(2);',
    "const out = args[args.indexOf('--output') + 1];",
    `const state = JSON.parse(readFileSync(${JSON.stringify(stateFile)}, 'utf8'));`,
    "if (state.trivyMode === 'fail_db_secret') {",
    `  process.stderr.write('FATAL failed to download vulnerability DB: HTTP 401 Authorization: Bearer ${FAKE_TRIVY_BEARER_SECRET} offline cache missing\\n');`,
    '  process.exit(1);',
    '}',
    'writeFileSync(out, JSON.stringify({',
    '  SchemaVersion: 2,',
    '  Results: [',
    '    {',
    "      Target: 'plugins/alpha/package-lock.json',",
    "      Class: 'lang-pkgs',",
    "      Type: 'npm',",
    '      Vulnerabilities: [{',
    "        VulnerabilityID: 'CVE-2026-9001',",
    "        PkgName: 'openssl-bridge',",
    "        InstalledVersion: '1.0.0',",
    "        FixedVersion: '1.0.1',",
    "        Title: 'TLS parser out-of-bounds read in openssl-bridge',",
    "        Severity: 'HIGH',",
    '      }],',
    '    },',
    '    {',
    "      Target: 'Dockerfile',",
    "      Class: 'config',",
    "      Type: 'dockerfile',",
    '      Misconfigurations: [{',
    "        ID: 'DS002',",
    "        Title: 'Container runs as root',",
    "        Description: 'Specify a non-root USER in Dockerfile.',",
    "        Severity: 'HIGH',",
    "        Status: 'FAIL',",
    '        CauseMetadata: { StartLine: 1, EndLine: 1 },',
    '      }],',
    '    },',
    '  ],',
    '}));',
  ].join('\n');

  for (const [name, content] of [
    ['opengrep', opengrepScript],
    ['gitleaks', gitleaksScript],
    ['osv-scanner', osvScript],
    ['trivy', trivyScript],
  ] as const) {
    const filePath = path.join(enginesDir, name);
    await writeFile(filePath, content);
    await chmod(filePath, 0o755);
  }
  await writeFile(
    stateFile,
    JSON.stringify({ osvMode: 'inspect', trivyMode: 'ok' } satisfies StandInState)
  );

  await execFileAsync('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
    env: { ...GIT_ENV, HOME: repoDir },
  });
  await writePluginLockfiles(repoDir, false);
  await writeFile(path.join(repoDir, 'Dockerfile'), 'FROM node:24-alpine\n');
  await git(repoDir, ['add', '--all']);
  await git(repoDir, [
    'commit',
    '--quiet',
    '--no-gpg-sign',
    '-m',
    'seed vulnerable plugin lockfiles',
  ]);
  const revA = (await git(repoDir, ['rev-parse', 'HEAD'])).toLowerCase();
  await git(repoDir, ['checkout', '--quiet', '-b', 'staging']);
  await git(repoDir, ['checkout', '--quiet', 'main']);

  return { repoDir, scratchDir, enginesDir, stateFile, revA };
}

async function setStandInState(stateFile: string, state: StandInState): Promise<void> {
  await writeFile(stateFile, JSON.stringify(state));
}

async function drainJobs(
  db: Sql,
  handlers: ReadonlyMap<string, JobHandler>,
  kinds: readonly string[],
  clock: () => Date,
  logs: LogLine[]
): Promise<void> {
  const controller = new AbortController();
  const loop = runLoop({
    db,
    worker: 'osv-trivy-reg-worker',
    pollMs: 15,
    signal: controller.signal,
    handlers,
    now: clock,
    log: (line) => logs.push(line),
  });
  const deadline = Date.now() + 60_000;
  try {
    for (;;) {
      const [live] = await db<{ n: number }[]>`
        select count(*)::int as n from scan_jobs
        where kind = any(${[...kinds]}::text[])
          and state in ('queued', 'claimed')`;
      if ((live?.n ?? 0) === 0) break;
      if (Date.now() > deadline) {
        throw new Error(`timed out waiting for jobs (${kinds.join(', ')})`);
      }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  } finally {
    controller.abort('SIGTERM');
    await loop;
  }
}

async function createAdminActor(owner: Sql): Promise<Actor> {
  const [admin] = await owner<{ id: string }[]>`
    insert into accounts (role, email, display_name)
    values ('admin', 'reviewer@example.com', 'Security Reviewer')
    returning id`;
  return { kind: 'account', id: admin!.id, scopes: ['admin'] };
}

function makeCodeHandler(scratchDir: string, enginesDir: string, clock: () => Date): JobHandler {
  return codeScan({
    scratchDir,
    opengrep: { command: path.join(enginesDir, 'opengrep'), rulesDir: '/unused' },
    gitleaks: { command: path.join(enginesDir, 'gitleaks') },
    optionalEngines: {
      osv: { command: path.join(enginesDir, 'osv-scanner'), offline: true },
      trivy: { command: path.join(enginesDir, 'trivy') },
    },
    now: clock,
  });
}

function makeSyncHandler(
  scratchDir: string,
  clock: () => Date,
  queueCodeScan: boolean
): JobHandler {
  return inventorySync({
    scratchDir,
    token: () => Promise.resolve(undefined),
    queueCodeScan,
    now: clock,
  });
}

const findingGetSchema = z.object({
  id: z.guid(),
  rule_id: z.string(),
  status: z.string(),
  verified_absent_at: z.date().nullable(),
  comments: z.array(
    z.object({
      author_kind: z.string(),
      body: z.object({ text: z.string() }),
    })
  ),
  verification: findingVerificationSchema,
});

const findingSearchSchema = z.object({
  items: z.array(
    z.object({
      id: z.guid(),
      rule_id: z.string(),
      status: z.string(),
      verification_summary: findingVerificationSummarySchema,
    })
  ),
});

const scanGetSchema = z.object({
  id: z.guid(),
  kind: z.string(),
  state: z.string(),
  repo: z.string().nullable(),
  branch: z.string().nullable(),
  partial_coverage: z.boolean(),
  failed_engines: z.array(z.string()),
  result: z.object({ text: z.string() }).nullable(),
  engine_runs: z.array(
    z.object({
      engine: z.string(),
      outcome: z.string(),
      findings_count: z.int(),
      partial_coverage: z.boolean(),
      failure_reason: z.string().nullable(),
    })
  ),
});

const enginesStatusSchema = z.object({
  engines: z.array(
    z.object({
      engine: z.string(),
      status: z.string(),
      partial_coverage: z.boolean(),
      last_failure_reason: z.string().nullable(),
      recent_failures: z.array(
        z.object({
          repo_name: z.string().nullable(),
          branch: z.string().nullable(),
          reason: z.string(),
        })
      ),
    })
  ),
});

describe('multi-plugin lockfile OSV/Trivy end-to-end regression', () => {
  it('groups 9 OSV findings across 3 plugin lockfiles without hiding individual paths or counts alongside 2 Trivy findings', async () => {
    const baseDir = await mkdtemp(path.join(tmpdir(), 'panoptes-osv-reg-1-'));
    try {
      const { repoDir, scratchDir, enginesDir, revA } = await setupFixtureWorkspace(baseDir);

      await withRuntimeTestDb(async (db, owner) => {
        const admin = await createAdminActor(owner);
        await db`
          insert into repos (name, url, branches, enabled)
          values (${REPO_NAME}, ${repoDir}, array['main', 'staging'], true)`;

        const t0 = new Date('2026-12-20T10:00:00.000Z');
        const clock = () => t0;
        const logs: LogLine[] = [];

        const initialSchedule = await queueDueScans(
          { db, actor: { kind: 'system' }, now: t0 },
          { ...NONE, inventory: true, code: true }
        );
        expect(initialSchedule.inventory).toBe(2);
        expect(initialSchedule.code).toBe(2);

        const handlers = new Map<string, JobHandler>([
          [INVENTORY_SYNC, makeSyncHandler(scratchDir, clock, false)],
          [CODE_SCAN, makeCodeHandler(scratchDir, enginesDir, clock)],
        ]);
        await drainJobs(db, handlers, [INVENTORY_SYNC, CODE_SCAN], clock, logs);

        const rows = await db<
          {
            id: string;
            rule_id: string;
            status: string;
            location: Record<string, unknown> | null;
            seen_on: Record<string, unknown>;
          }[]
        >`
          select id, rule_id, status, location, seen_on
          from findings
          where rule_id like 'osv:%' or rule_id like 'trivy_%'
          order by rule_id, location ->> 'path'`;

        const osvRows = rows.filter((r) => r.rule_id.startsWith('osv:'));
        const trivyRows = rows.filter((r) => r.rule_id.startsWith('trivy_'));
        expect(osvRows).toHaveLength(9);
        expect(trivyRows).toHaveLength(2);
        expect(trivyRows.map((r) => r.rule_id).sort()).toEqual([
          'trivy_config:DS002',
          'trivy_vuln:CVE-2026-9001',
        ]);

        for (const row of rows) {
          expect(row.status).toBe('open');
          expect(Object.keys(row.seen_on).sort()).toEqual(['main', 'staging']);
          expect(row.location?.commit).toBe(revA);
        }

        // Verify shared_remediation groups each OSV advisory across all 3 lockfiles WITHOUT
        // hiding individual file paths or counts on both findings.get and findings.search.
        for (const adv of OSV_ADVISORIES) {
          const ruleId = `osv:${adv.id}`;
          const matchingRows = osvRows.filter((r) => r.rule_id === ruleId);
          expect(matchingRows).toHaveLength(3);

          const detail = findingGetSchema.parse(
            await invoke({ db, actor: admin, now: clock }, 'findings.get', {
              id: matchingRows[0]!.id,
            })
          );
          expect(detail.verification.relevant_engine).toBe('osv');
          expect(detail.verification.watched_branches).toEqual(['main', 'staging']);
          expect(detail.verification.seen_branches).toEqual(['main', 'staging']);
          expect(detail.verification.shared_remediation.matching_count).toBe(3);
          expect(detail.verification.shared_remediation.active_count).toBe(3);
          expect(detail.verification.shared_remediation.label).toContain(adv.pkg);
          expect(detail.verification.shared_remediation.paths).toHaveLength(3);
          expect(
            detail.verification.shared_remediation.paths.map((p) => p.path.text).sort()
          ).toEqual([...LOCKFILE_PATHS].sort());
          expect(
            detail.verification.shared_remediation.paths.map((p) => p.finding_id).sort()
          ).toEqual(matchingRows.map((r) => r.id).sort());
          expect(
            detail.verification.shared_remediation.paths.every((p) => p.status === 'open')
          ).toBe(true);

          const searched = findingSearchSchema.parse(
            await invoke({ db, actor: admin, now: clock }, 'findings.search', { q: adv.id })
          );
          expect(searched.items).toHaveLength(3);
          const groupKeys = new Set(
            searched.items.map((item) => item.verification_summary.shared_remediation_group_key)
          );
          expect(groupKeys.size).toBe(1);
          expect(
            searched.items.every((item) => item.verification_summary.shared_remediation_count === 3)
          ).toBe(true);
          expect(searched.items.map((item) => item.verification_summary.path?.text).sort()).toEqual(
            [...LOCKFILE_PATHS].sort()
          );
        }

        const engineStatus = enginesStatusSchema.parse(
          await invoke({ db, actor: admin, now: clock }, 'scans.engines_status', {})
        );
        const osvEngine = engineStatus.engines.find((e) => e.engine === 'osv');
        const trivyEngine = engineStatus.engines.find((e) => e.engine === 'trivy');
        expect(osvEngine).toMatchObject({ status: 'ok', partial_coverage: false });
        expect(trivyEngine).toMatchObject({ status: 'ok', partial_coverage: false });
      });
    } finally {
      await rm(baseDir, { recursive: true, force: true });
    }
  }, 120_000);

  it('refuses to close any of the 9 OSV findings on truncated/partial, older-timestamp, or superseded-commit scans', async () => {
    const baseDir = await mkdtemp(path.join(tmpdir(), 'panoptes-osv-reg-2-'));
    try {
      const { repoDir, scratchDir, enginesDir, stateFile, revA } =
        await setupFixtureWorkspace(baseDir);

      await withRuntimeTestDb(async (db, owner) => {
        const admin = await createAdminActor(owner);
        await db`
          insert into repos (name, url, branches, enabled)
          values (${REPO_NAME}, ${repoDir}, array['main', 'staging'], true)`;

        let currentNow = new Date('2026-12-20T10:00:00.000Z');
        const t0 = currentNow;
        const clock = () => currentNow;
        const logs: LogLine[] = [];

        const handlers = new Map<string, JobHandler>([
          [INVENTORY_SYNC, makeSyncHandler(scratchDir, clock, false)],
          [CODE_SCAN, makeCodeHandler(scratchDir, enginesDir, clock)],
        ]);

        // Initial clean baseline scan at revA (t0): opens all 9 OSV + 2 Trivy findings.
        await queueDueScans(
          { db, actor: { kind: 'system' }, now: t0 },
          { ...NONE, inventory: true, code: true }
        );
        await drainJobs(db, handlers, [INVENTORY_SYNC, CODE_SCAN], clock, logs);

        const assertAllNineOsvOpen = async (phase: string) => {
          const rows = await db<
            {
              id: string;
              status: string;
              verified_absent_at: Date | null;
              closure_evidence: Record<string, unknown> | null;
              seen_on: Record<string, unknown>;
            }[]
          >`
            select id, status, verified_absent_at, closure_evidence, seen_on
            from findings where rule_id like 'osv:%'`;
          expect(rows, phase).toHaveLength(9);
          for (const row of rows) {
            expect(row.status, phase).toBe('open');
            expect(row.verified_absent_at, phase).toBeNull();
            expect(row.closure_evidence, phase).toBeNull();
            expect(Object.keys(row.seen_on).sort(), phase).toEqual(['main', 'staging']);
          }
        };
        await assertAllNineOsvOpen('baseline revA');

        // 2a. Truncated / partial OSV scan (partial_coverage: true) returning 0 valid vulns on BOTH branches.
        await setStandInState(stateFile, { osvMode: 'partial', trivyMode: 'ok' });
        const t1 = new Date('2026-12-20T10:20:00.000Z');
        currentNow = t1;
        const partialJobs: string[] = [];
        for (const branch of ['staging', 'main'] as const) {
          const enq = await enqueueScanJob(
            { db, actor: { kind: 'system' }, now: t1 },
            codeScanJob(REPO_NAME, branch)
          );
          partialJobs.push(enq.id);
        }
        await drainJobs(db, handlers, [CODE_SCAN], clock, logs);

        for (const jobId of partialJobs) {
          const jobDetail = scanGetSchema.parse(
            await invoke({ db, actor: admin, now: clock }, 'scans.get', { id: jobId })
          );
          expect(jobDetail.partial_coverage).toBe(true);
          const osvRun = jobDetail.engine_runs.find((r) => r.engine === 'osv');
          expect(osvRun).toMatchObject({ outcome: 'partial', partial_coverage: true });
        }
        await assertAllNineOsvOpen('after partial/truncated OSV scan');

        // 2b. Older-timestamp scan (at < first_seen_at) with OSV reporting 0 vulns (ok).
        await setStandInState(stateFile, { osvMode: 'force_clean', trivyMode: 'ok' });
        const tOld = new Date('2026-12-20T09:30:00.000Z');
        currentNow = tOld;
        for (const branch of ['staging', 'main'] as const) {
          await enqueueScanJob(
            { db, actor: { kind: 'system' }, now: tOld },
            codeScanJob(REPO_NAME, branch)
          );
        }
        await drainJobs(db, handlers, [CODE_SCAN], clock, logs);
        await assertAllNineOsvOpen('after older-timestamp scan (at < first_seen_at)');

        // Confirm older-timestamp scan did NOT regress repos.scan_state timestamps.
        const [repoAfterOld] = await db<{ scan_state: Record<string, Record<string, unknown>> }[]>`
          select scan_state from repos where name = ${REPO_NAME}`;
        expect(repoAfterOld?.scan_state.main?.scanned_at).toBe(t1.toISOString());
        expect(repoAfterOld?.scan_state.staging?.scanned_at).toBe(t1.toISOString());

        // 2c. Older-commit scan (revA) after inventory.sync already observed a newer commit SHA.
        const t2 = new Date('2026-12-20T10:40:00.000Z');
        currentNow = t2;
        const newerObservedCommit = 'f'.repeat(40);
        expect(newerObservedCommit).not.toBe(revA);
        await db`
          update repos
          set sync_state = ${db.json({
            main: { commit: newerObservedCommit, synced_at: t2.toISOString(), complete: true },
            staging: { commit: newerObservedCommit, synced_at: t2.toISOString(), complete: true },
          })}
          where name = ${REPO_NAME}`;

        const staleCommitJobs: string[] = [];
        for (const branch of ['staging', 'main'] as const) {
          const enq = await enqueueScanJob(
            { db, actor: { kind: 'system' }, now: t2 },
            codeScanJob(REPO_NAME, branch)
          );
          staleCommitJobs.push(enq.id);
        }
        await drainJobs(db, handlers, [CODE_SCAN], clock, logs);

        for (const jobId of staleCommitJobs) {
          const jobDetail = scanGetSchema.parse(
            await invoke({ db, actor: admin, now: clock }, 'scans.get', { id: jobId })
          );
          expect(jobDetail.partial_coverage).toBe(true);
          const osvRun = jobDetail.engine_runs.find((r) => r.engine === 'osv');
          expect(osvRun).toMatchObject({
            outcome: 'partial',
            partial_coverage: true,
            failure_reason: 'stale_commit',
          });
        }
        await assertAllNineOsvOpen('after stale older-commit scan superseded by sync_state');
      });
    } finally {
      await rm(baseDir, { recursive: true, force: true });
    }
  }, 120_000);

  it('triggers change-driven rescan at revB via hourly sync and closes all 9 OSV findings with exact commit evidence while Trivy fails with scrubbed stderr', async () => {
    const baseDir = await mkdtemp(path.join(tmpdir(), 'panoptes-osv-reg-3-'));
    try {
      const { repoDir, scratchDir, enginesDir, stateFile, revA } =
        await setupFixtureWorkspace(baseDir);

      await withRuntimeTestDb(async (db, owner) => {
        const admin = await createAdminActor(owner);
        await db`
          insert into repos (name, url, branches, enabled)
          values (${REPO_NAME}, ${repoDir}, array['main', 'staging'], true)`;

        let currentNow = new Date('2026-12-20T10:00:00.000Z');
        const clock = () => currentNow;
        const logs: LogLine[] = [];

        // Phase 0: Baseline hourly sync + code.scan at revA (both OSV and Trivy succeed).
        const initialQueued = await queueDueScans(
          { db, actor: { kind: 'system' }, now: currentNow },
          { ...NONE, inventory: true, code: true }
        );
        expect(initialQueued.inventory).toBe(2);
        expect(initialQueued.code).toBe(2);

        const initialHandlers = new Map<string, JobHandler>([
          [INVENTORY_SYNC, makeSyncHandler(scratchDir, clock, false)],
          [CODE_SCAN, makeCodeHandler(scratchDir, enginesDir, clock)],
        ]);
        await drainJobs(db, initialHandlers, [INVENTORY_SYNC, CODE_SCAN], clock, logs);

        const baselineRows = await db<{ id: string; rule_id: string; status: string }[]>`
          select id, rule_id, status from findings
          where rule_id like 'osv:%' or rule_id like 'trivy_%'
          order by rule_id`;
        const osvIds = baselineRows.filter((r) => r.rule_id.startsWith('osv:')).map((r) => r.id);
        const trivyIds = baselineRows
          .filter((r) => r.rule_id.startsWith('trivy_'))
          .map((r) => r.id);
        expect(osvIds).toHaveLength(9);
        expect(trivyIds).toHaveLength(2);
        expect(baselineRows.every((r) => r.status === 'open')).toBe(true);

        const [baselineMainJob] = await db<{ id: string }[]>`
          select id from scan_jobs
          where kind = ${CODE_SCAN} and payload ->> 'branch' = 'main' and state = 'done'
          order by finished_at desc limit 1`;
        expect(baselineMainJob).toBeDefined();

        // Phase 1: Commit fix revB updating all 3 plugin lockfiles on staging FIRST (main stays at revA).
        await git(repoDir, ['checkout', '--quiet', 'staging']);
        await writePluginLockfiles(repoDir, true);
        await git(repoDir, ['add', '--all']);
        await git(repoDir, [
          'commit',
          '--quiet',
          '--no-gpg-sign',
          '-m',
          'upgrade lodash, axios, and tar across all 3 plugin lockfiles',
        ]);
        const revB = (await git(repoDir, ['rev-parse', 'HEAD'])).toLowerCase();
        expect(revB).not.toBe(revA);
        await git(repoDir, ['checkout', '--quiet', 'main']);

        // Simulate hourly schedule tick (+61 minutes): queues inventory.sync for both branches,
        // NOT daily code.scan yet.
        currentNow = new Date('2026-12-20T11:01:00.000Z');
        const hour1Queued = await queueDueScans(
          { db, actor: { kind: 'system' }, now: currentNow },
          { ...NONE, inventory: true, code: true }
        );
        expect(hour1Queued.inventory).toBe(2);
        expect(hour1Queued.code).toBe(0);

        // Run inventory.sync with queueCodeScan: true (production main.ts wiring):
        // staging observes revB -> automatically queues change-triggered code.scan for staging only!
        await drainJobs(
          db,
          new Map([[INVENTORY_SYNC, makeSyncHandler(scratchDir, clock, true)]]),
          [INVENTORY_SYNC],
          clock,
          logs
        );

        const stagingTriggeredJobs = await db<{ id: string; branch: string }[]>`
          select id, payload ->> 'branch' as branch from scan_jobs
          where kind = ${CODE_SCAN} and state = 'queued'
          order by created_at`;
        expect(stagingTriggeredJobs.map((j) => j.branch)).toEqual(['staging']);

        // Now Trivy starts FAILING with secret-bearing DB error stderr while OSV still works cleanly!
        await setStandInState(stateFile, { osvMode: 'inspect', trivyMode: 'fail_db_secret' });
        await drainJobs(
          db,
          new Map([[CODE_SCAN, makeCodeHandler(scratchDir, enginesDir, clock)]]),
          [CODE_SCAN],
          clock,
          logs
        );

        // After staging-only fix: all 9 OSV findings MUST be awaiting_promotion (NEVER closed
        // while main is still at revA), and both Trivy findings MUST remain open!
        const afterStagingOsv = await db<{ status: string }[]>`
          select status from findings where id = any(${osvIds}::uuid[])`;
        expect(afterStagingOsv.map((r) => r.status)).toEqual(Array(9).fill('awaiting_promotion'));
        const afterStagingTrivy = await db<{ status: string }[]>`
          select status from findings where id = any(${trivyIds}::uuid[])`;
        expect(afterStagingTrivy.map((r) => r.status)).toEqual(['open', 'open']);

        // Phase 2: Merge revB into main (fast-forward so both main and staging point to revB).
        await git(repoDir, ['merge', '--quiet', '--ff-only', 'staging']);
        expect((await git(repoDir, ['rev-parse', 'main'])).toLowerCase()).toBe(revB);
        expect((await git(repoDir, ['rev-parse', 'staging'])).toLowerCase()).toBe(revB);

        // Next hourly sync (+61 minutes): queues inventory.sync for both branches.
        currentNow = new Date('2026-12-20T12:02:00.000Z');
        const hour2SyncQueued = await queueDueScans(
          { db, actor: { kind: 'system' }, now: currentNow },
          { ...NONE, inventory: true, code: true }
        );
        expect(hour2SyncQueued.inventory).toBe(2);
        expect(hour2SyncQueued.code).toBe(0);

        // Run inventory.sync with queueCodeScan: false so we ALSO verify schedule.ts queueDueScans
        // independently detects the new main commit revB and queues code.scan automatically!
        await drainJobs(
          db,
          new Map([[INVENTORY_SYNC, makeSyncHandler(scratchDir, clock, false)]]),
          [INVENTORY_SYNC],
          clock,
          logs
        );

        currentNow = new Date('2026-12-20T12:03:00.000Z');
        const mainChangeTriggered = await queueDueScans(
          { db, actor: { kind: 'system' }, now: currentNow },
          { ...NONE, inventory: true, code: true }
        );
        expect(mainChangeTriggered.code).toBe(1);

        const mainQueuedJobs = await db<{ id: string; branch: string }[]>`
          select id, payload ->> 'branch' as branch from scan_jobs
          where kind = ${CODE_SCAN} and state = 'queued'`;
        expect(mainQueuedJobs).toHaveLength(1);
        expect(mainQueuedJobs[0]?.branch).toBe('main');
        const mainRevBJobId = mainQueuedJobs[0]!.id;

        // Run code.scan on main at revB: OSV returns 0 vulns (ok) while Trivy FAILS with secret stderr!
        await drainJobs(
          db,
          new Map([[CODE_SCAN, makeCodeHandler(scratchDir, enginesDir, clock)]]),
          [CODE_SCAN],
          clock,
          logs
        );

        // Next scheduler pass must stay quiet (no tight-looping on partial revB scan).
        currentNow = new Date('2026-12-20T12:04:00.000Z');
        const quietTick = await queueDueScans(
          { db, actor: { kind: 'system' }, now: currentNow },
          { ...NONE, inventory: true, code: true }
        );
        expect(quietTick.code).toBe(0);

        // --- INVARIANT 1 & 2: All 9 OSV findings closed with exact revB evidence + system notes ---
        const closedOsvRows = await db<
          {
            id: string;
            rule_id: string;
            status: string;
            verified_absent_at: Date | null;
            closure_evidence: Record<string, unknown> | null;
          }[]
        >`
          select id, rule_id, status, verified_absent_at, closure_evidence
          from findings
          where id = any(${osvIds}::uuid[])
          order by rule_id, location ->> 'path'`;
        expect(closedOsvRows).toHaveLength(9);

        for (const row of closedOsvRows) {
          expect(row.status).toBe('fixed');
          expect(row.verified_absent_at).not.toBeNull();

          const rawEvidence = findingClosureEvidenceSchema.parse(row.closure_evidence);
          expect(rawEvidence).toEqual({
            engine: 'osv',
            branches_verified: ['main', 'staging'],
            commits: { main: revB, staging: revB },
            job_id: mainRevBJobId,
            verified_at: row.verified_absent_at!.toISOString(),
            mode: 'auto_all_watched_branches',
          });

          const detail = findingGetSchema.parse(
            await invoke({ db, actor: admin, now: clock }, 'findings.get', { id: row.id })
          );
          expect(detail.status).toBe('fixed');
          expect(detail.verification.repository_state).toBe('clean_all_watched');
          expect(detail.verification.failed_or_skipped_coverage).toEqual([]);
          expect(detail.verification.closure_evidence).toEqual(rawEvidence);
          expect(detail.verification.shared_remediation.matching_count).toBe(3);
          expect(detail.verification.shared_remediation.active_count).toBe(0);
          expect(detail.verification.shared_remediation.paths).toHaveLength(3);

          const systemCloseComment = detail.comments.find(
            (c) =>
              c.author_kind === 'system' && c.body.text.includes('Closed as fixed by the scanner')
          );
          expect(systemCloseComment).toBeDefined();
          expect(systemCloseComment!.body.text).toContain('osv');
          expect(systemCloseComment!.body.text).toContain(`main@${revB}`);
          expect(systemCloseComment!.body.text).toContain(`staging@${revB}`);
        }

        // --- INVARIANT 3: Both 2 Trivy findings MUST remain open with recovery guidance ---
        const openTrivyRows = await db<
          {
            id: string;
            rule_id: string;
            status: string;
            verified_absent_at: Date | null;
            closure_evidence: Record<string, unknown> | null;
          }[]
        >`
          select id, rule_id, status, verified_absent_at, closure_evidence
          from findings
          where id = any(${trivyIds}::uuid[])
          order by rule_id`;
        expect(openTrivyRows).toHaveLength(2);

        const trivyDetailsSerialized: string[] = [];
        for (const row of openTrivyRows) {
          expect(row.status).toBe('open');
          expect(row.verified_absent_at).toBeNull();
          expect(row.closure_evidence).toBeNull();

          const detail = findingGetSchema.parse(
            await invoke({ db, actor: admin, now: clock }, 'findings.get', { id: row.id })
          );
          trivyDetailsSerialized.push(JSON.stringify(detail));
          expect(detail.verification.relevant_engine).toBe('trivy');
          expect(detail.verification.closure_evidence).toBeNull();
          expect(detail.verification.last_successful_engine_run).not.toBeNull();
          expect(detail.verification.last_successful_engine_run?.outcome).toBe('ok');

          const trivyGaps = detail.verification.failed_or_skipped_coverage.filter(
            (g) => g.engine === 'trivy'
          );
          expect(trivyGaps.map((g) => g.branch).sort()).toEqual(['main', 'staging']);
          for (const gap of trivyGaps) {
            expect(gap.outcome).toBe('failed');
            expect(gap.reason).toBe('trivy_db_unavailable');
            expect(gap.recovery_hint).toContain('PANOPTES_SCANNER_TRIVY_DB_UPDATE=true');
          }
        }

        // --- INVARIANT 4: Parent code.scan job marks partial_coverage: true, failed_engines: ['trivy'] ---
        const [rawMainJob] = await db<{ state: string; result: Record<string, unknown> | null }[]>`
          select state, result from scan_jobs where id = ${mainRevBJobId}`;
        expect(rawMainJob?.state).toBe('done');
        expect(rawMainJob?.result).toMatchObject({
          commit: revB,
          complete: 0,
          partial_coverage: true,
          failed_engines: ['trivy'],
          findings_closed: 9,
        });

        const mainJobDetail = scanGetSchema.parse(
          await invoke({ db, actor: admin, now: clock }, 'scans.get', { id: mainRevBJobId })
        );
        expect(mainJobDetail.partial_coverage).toBe(true);
        expect(mainJobDetail.failed_engines).toEqual(['trivy']);
        expect(mainJobDetail.engine_runs.find((r) => r.engine === 'osv')).toMatchObject({
          outcome: 'ok',
          partial_coverage: false,
          failure_reason: null,
        });
        expect(mainJobDetail.engine_runs.find((r) => r.engine === 'trivy')).toMatchObject({
          outcome: 'failed',
          failure_reason: 'trivy_db_unavailable',
        });

        // --- INVARIANT 5: scan_engine_runs & scans.engines_status surface trivy failing cleanly ---
        const mainEngineRuns = await db<
          {
            engine: string;
            outcome: string;
            failure_reason: string | null;
            partial_coverage: boolean;
          }[]
        >`
          select engine, outcome, failure_reason, partial_coverage
          from scan_engine_runs
          where job_id = ${mainRevBJobId}
            and engine in ('osv', 'trivy')
          order by engine`;
        expect(mainEngineRuns).toEqual([
          { engine: 'osv', outcome: 'ok', failure_reason: null, partial_coverage: false },
          {
            engine: 'trivy',
            outcome: 'failed',
            failure_reason: 'trivy_db_unavailable',
            partial_coverage: false,
          },
        ]);

        const engineStatus = enginesStatusSchema.parse(
          await invoke({ db, actor: admin, now: clock }, 'scans.engines_status', {})
        );
        const osvStatus = engineStatus.engines.find((e) => e.engine === 'osv');
        const trivyStatus = engineStatus.engines.find((e) => e.engine === 'trivy');
        expect(osvStatus).toMatchObject({
          status: 'ok',
          partial_coverage: false,
          last_failure_reason: null,
        });
        expect(trivyStatus).toMatchObject({
          status: 'failing',
          partial_coverage: true,
          last_failure_reason: 'trivy_db_unavailable',
        });
        expect(trivyStatus?.recent_failures.length).toBeGreaterThanOrEqual(2);
        expect(
          trivyStatus?.recent_failures.every(
            (f) => f.repo_name === REPO_NAME && f.reason === 'trivy_db_unavailable'
          )
        ).toBe(true);

        // --- INVARIANT 6: ZERO raw secret leaked in ANY DB table, API payload, or log line ---
        const tables = await owner<{ name: string }[]>`
          select table_name as name from information_schema.tables
          where table_schema = 'public' and table_type = 'BASE TABLE'`;
        for (const { name } of tables) {
          const hits = await owner<{ n: number }[]>`
            select count(*)::int as n from ${owner(name)} t
            where strpos(t::text, ${FAKE_TRIVY_BEARER_SECRET}) > 0`;
          expect({ table: name, hits: hits[0]?.n }).toEqual({ table: name, hits: 0 });
        }
        expect(JSON.stringify(logs)).not.toContain(FAKE_TRIVY_BEARER_SECRET);
        expect(JSON.stringify(engineStatus)).not.toContain(FAKE_TRIVY_BEARER_SECRET);
        expect(JSON.stringify(mainJobDetail)).not.toContain(FAKE_TRIVY_BEARER_SECRET);
        for (const serialized of trivyDetailsSerialized) {
          expect(serialized).not.toContain(FAKE_TRIVY_BEARER_SECRET);
        }
      });
    } finally {
      await rm(baseDir, { recursive: true, force: true });
    }
  }, 120_000);
});
