// Comprehensive integration tests for remediation verification, multi-branch PQC/SBOM scheduling,
// fail-closed auto-closure, independent per-engine settlement (OSV vs Trivy), triaged preservation,
// regression reopen with reopened_at, false-positive drift detection, and TLS 1.2 severity audit.

import { execFile } from 'node:child_process';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { setStatus } from '@panoptes/capabilities';
import { jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { codeScan } from './code/scan.js';
import { pqcScan } from './pqc/cbom.js';
import { type Engines, queueDueScans } from './schedule.js';

const execFileAsync = promisify(execFile);
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'Test',
  GIT_AUTHOR_EMAIL: 'test@example.com',
  GIT_COMMITTER_NAME: 'Test',
  GIT_COMMITTER_EMAIL: 'test@example.com',
  GIT_TERMINAL_PROMPT: '0',
};
const BASE_TIME = new Date('2026-12-20T10:00:00.000Z');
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

async function git(repo: string, args: string[]): Promise<string> {
  const { stdout } = await execFileAsync('git', ['-C', repo, ...args], { env: GIT_ENV });
  return stdout.trim();
}

function fakeJob(id: string, kind: string, payload: Record<string, unknown>, now = BASE_TIME) {
  return jobFromRow({
    id,
    kind,
    payload,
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
}

function makeCtx(db: Sql) {
  return {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
}

describe('remediation verification and multi-branch fail-closed settlement', () => {
  it('schedules PQC and SBOM on every watched branch and triggers change-driven rechecks on newer inventory commits', () =>
    withRuntimeTestDb(async (app) => {
      await app`
        insert into repos (name, url, branches, enabled) values
          ('acme/app', '/srv/git/app.git', array['main', 'staging'], true)`;

      const engines: Engines = { ...NONE, code: true, syft: true, pqc: true };
      const first = await queueDueScans(
        { db: app, actor: { kind: 'system' }, now: BASE_TIME },
        engines
      );
      expect(first.code).toBe(2);
      expect(first.pqc).toBe(2);
      expect(first.sbom).toBe(2);

      const initialJobs = await app<{ kind: string; branch: string | null }[]>`
        select kind, payload->>'branch' as branch from scan_jobs order by kind, branch`;
      expect(initialJobs).toEqual([
        { kind: 'code.scan', branch: 'main' },
        { kind: 'code.scan', branch: 'staging' },
        { kind: 'history.scan', branch: null },
        { kind: 'pqc.scan', branch: 'main' },
        { kind: 'pqc.scan', branch: 'staging' },
        { kind: 'sbom.generate', branch: 'main' },
        { kind: 'sbom.generate', branch: 'staging' },
      ]);

      // Mark all initial jobs done at commit aaa1111... and record matching repos.sync_state.
      const commitA = 'a'.repeat(40);
      const commitB = 'b'.repeat(40);
      await app`
        update scan_jobs
        set state = 'done',
            finished_at = ${BASE_TIME},
            result = jsonb_build_object('commit', ${commitA}::text)
        where state = 'queued'`;
      await app`
        update repos
        set sync_state = ${app.json({
          main: { commit: commitA, synced_at: BASE_TIME.toISOString(), complete: true },
          staging: { commit: commitA, synced_at: BASE_TIME.toISOString(), complete: true },
        })}
        where name = 'acme/app'`;

      // 1 minute later with unchanged commits: nothing is re-queued.
      const t1 = new Date(BASE_TIME.getTime() + 60_000);
      const steady = await queueDueScans({ db: app, actor: { kind: 'system' }, now: t1 }, engines);
      expect(steady.code).toBe(0);
      expect(steady.pqc).toBe(0);
      expect(steady.sbom).toBe(0);

      // New commit arrives on main only -> triggers targeted rechecks on main only!
      const t2 = new Date(BASE_TIME.getTime() + 120_000);
      await app`
        update repos
        set sync_state = ${app.json({
          main: { commit: commitB, synced_at: t2.toISOString(), complete: true },
          staging: { commit: commitA, synced_at: BASE_TIME.toISOString(), complete: true },
        })}
        where name = 'acme/app'`;

      const onChange = await queueDueScans(
        { db: app, actor: { kind: 'system' }, now: t2 },
        engines
      );
      expect(onChange.code).toBe(1);
      expect(onChange.pqc).toBe(1);
      expect(onChange.sbom).toBe(1);

      const newQueued = await app<{ kind: string; branch: string | null }[]>`
        select kind, payload->>'branch' as branch
        from scan_jobs
        where state = 'queued'
        order by kind, branch`;
      expect(newQueued).toEqual([
        { kind: 'code.scan', branch: 'main' },
        { kind: 'pqc.scan', branch: 'main' },
        { kind: 'sbom.generate', branch: 'main' },
      ]);

      // Complete the main rechecks at commitB -> next tick stays quiet (no loop).
      await app`
        update scan_jobs
        set state = 'done',
            finished_at = ${t2},
            result = jsonb_build_object('commit', ${commitB}::text)
        where state = 'queued'`;
      const t3 = new Date(BASE_TIME.getTime() + 180_000);
      const afterDone = await queueDueScans(
        { db: app, actor: { kind: 'system' }, now: t3 },
        engines
      );
      expect(afterDone.code).toBe(0);
      expect(afterDone.pqc).toBe(0);
      expect(afterDone.sbom).toBe(0);
    }));

  it('enforces fail-closed multi-branch closure, awaiting_promotion, triaged preservation, regression reopen, and FP drift', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-rem-verify-pqc-'));
    const repoDir = path.join(dir, 'repo');
    const scratch = path.join(dir, 'scratch');
    try {
      await mkdir(path.join(repoDir, 'src', 'backup'), { recursive: true });
      await mkdir(path.join(repoDir, 'src', 'crypto'), { recursive: true });
      await mkdir(scratch, { recursive: true });
      await execFileAsync('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: GIT_ENV,
      });
      await writeFile(
        path.join(repoDir, 'src', 'backup', 'archive.ts'),
        "export const WRAP = 'RSA-OAEP';\n"
      );
      await writeFile(
        path.join(repoDir, 'src', 'crypto', 'legacy.ts'),
        "import { createHash } from 'node:crypto';\nexport const h = (s: string) => createHash('sha1').update(s).digest('hex');\n"
      );
      await git(repoDir, ['add', '.']);
      await git(repoDir, ['commit', '-m', 'init main']);

      // Staging starts identical to main, then removes both findings.
      await git(repoDir, ['checkout', '-b', 'staging']);
      await writeFile(
        path.join(repoDir, 'src', 'backup', 'archive.ts'),
        "export const WRAP = 'ML-KEM-1024';\n"
      );
      await writeFile(
        path.join(repoDir, 'src', 'crypto', 'legacy.ts'),
        "import { createHash } from 'node:crypto';\nexport const h = (s: string) => createHash('sha256').update(s).digest('hex');\n"
      );
      await git(repoDir, ['add', '.']);
      await git(repoDir, ['commit', '-m', 'clean staging']);
      await git(repoDir, ['checkout', 'main']);

      await withRuntimeTestDb(async (db, owner) => {
        await db`
          insert into repos (name, url, branches, enabled)
          values ('acme/verify-pqc', ${repoDir}, array['main', 'staging'], true)`;
        const [admin] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'analyst@example.com', 'Analyst')
          returning id`;
        const actor = { kind: 'account' as const, id: admin!.id, scopes: ['admin' as const] };

        const t0 = new Date('2026-12-20T10:00:00.000Z');
        const scanAt = (when: Date, maxAssets?: number) =>
          pqcScan({
            scratchDir: scratch,
            ...(maxAssets === undefined ? {} : { maxAssets }),
            now: () => when,
          });

        // 1. Scan main -> files both pqc:classical_rsa_oaep and pqc:sha1_legacy.
        await scanAt(t0)(
          fakeJob(
            '00000000-0000-4000-8000-000000000101',
            'pqc.scan',
            { repo: 'acme/verify-pqc', branch: 'main' },
            t0
          ),
          makeCtx(db)
        );

        const initial = await db<{ id: string; rule_id: string; status: string }[]>`
          select id, rule_id, status from findings where source = 'pqc' order by rule_id`;
        expect(initial.map((r) => r.rule_id)).toEqual([
          'pqc:classical_rsa_oaep',
          'pqc:deprecated_hash',
        ]);
        const rsaId = initial.find((r) => r.rule_id === 'pqc:classical_rsa_oaep')!.id;
        const sha1Id = initial.find((r) => r.rule_id === 'pqc:deprecated_hash')!.id;

        // Assign owner + triage sha1 finding + leave analyst comment; assign owner to rsa finding too.
        await db`update findings set owner_account_id = ${admin!.id} where id in (${rsaId}, ${sha1Id})`;
        await db.begin((tx) =>
          setStatus(tx, [sha1Id], 'triaged', 'Scheduled for Q1 upgrade', actor, t0)
        );
        await db`
          insert into finding_comments (finding_id, author_kind, author_id, body, created_at)
          values (${sha1Id}, 'account', ${admin!.id}, 'Analyst note: tracked in migration plan.', ${t0})`;

        // 2. Scan clean staging ONLY:
        //    - open rsa finding moves to awaiting_promotion (NEVER fixed while main still has it)
        //    - triaged sha1 finding stays triaged (NEVER fixed while main still has it)
        //    - owner_account_id preserved on both!
        const t1 = new Date('2026-12-20T11:00:00.000Z');
        const stagingRes = (await scanAt(t1)(
          fakeJob(
            '00000000-0000-4000-8000-000000000102',
            'pqc.scan',
            { repo: 'acme/verify-pqc', branch: 'staging' },
            t1
          ),
          makeCtx(db)
        )) as Record<string, unknown>;
        expect(stagingRes.findings_closed).toBe(0);

        const afterStaging = await db<
          { id: string; status: string; owner_account_id: string | null }[]
        >`
          select id, status, owner_account_id from findings where id in (${rsaId}, ${sha1Id})`;
        const rsaAfterStaging = afterStaging.find((r) => r.id === rsaId)!;
        const sha1AfterStaging = afterStaging.find((r) => r.id === sha1Id)!;
        expect(rsaAfterStaging.status).toBe('awaiting_promotion');
        expect(rsaAfterStaging.owner_account_id).toBe(admin!.id);
        expect(sha1AfterStaging.status).toBe('triaged');
        expect(sha1AfterStaging.owner_account_id).toBe(admin!.id);

        // 3. Truncated scan on main (maxAssets: 1): must NEVER close open/awaiting/triaged findings!
        const t2 = new Date('2026-12-20T12:00:00.000Z');
        const truncRes = (await scanAt(t2, 1)(
          fakeJob(
            '00000000-0000-4000-8000-000000000103',
            'pqc.scan',
            { repo: 'acme/verify-pqc', branch: 'main' },
            t2
          ),
          makeCtx(db)
        )) as Record<string, unknown>;
        expect(truncRes.truncated).toBeGreaterThan(0);
        expect(truncRes.findings_closed).toBe(0);

        // 4. Fix both on main and scan main cleanly -> BOTH awaiting_promotion AND triaged resolve as fixed
        //    with structured closure_evidence & verified_absent_at, preserving owner & comments!
        await writeFile(
          path.join(repoDir, 'src', 'backup', 'archive.ts'),
          "export const WRAP = 'ML-KEM-1024';\n"
        );
        await writeFile(
          path.join(repoDir, 'src', 'crypto', 'legacy.ts'),
          "import { createHash } from 'node:crypto';\nexport const h = (s: string) => createHash('sha256').update(s).digest('hex');\n"
        );
        await git(repoDir, ['add', '.']);
        await git(repoDir, ['commit', '-m', 'fix main']);

        const t3 = new Date('2026-12-20T13:00:00.000Z');
        const mainFixRes = (await scanAt(t3)(
          fakeJob(
            '00000000-0000-4000-8000-000000000104',
            'pqc.scan',
            { repo: 'acme/verify-pqc', branch: 'main' },
            t3
          ),
          makeCtx(db)
        )) as Record<string, unknown>;
        expect(mainFixRes.findings_closed).toBe(2);

        const afterFix = await db<
          {
            id: string;
            status: string;
            owner_account_id: string | null;
            verified_absent_at: Date | null;
            closure_evidence: Record<string, unknown> | null;
          }[]
        >`
          select id, status, owner_account_id, verified_absent_at, closure_evidence
          from findings where id in (${rsaId}, ${sha1Id})`;
        for (const row of afterFix) {
          expect(row.status).toBe('fixed');
          expect(row.owner_account_id).toBe(admin!.id);
          expect(row.verified_absent_at).not.toBeNull();
          expect(row.closure_evidence).toMatchObject({
            engine: 'pqc',
            mode: 'auto_all_watched_branches',
          });
          expect(row.closure_evidence?.branches_verified).toEqual(
            expect.arrayContaining(['main', 'staging'])
          );
        }
        const sha1Comments = await db<{ body: string }[]>`
          select body from finding_comments where finding_id = ${sha1Id} order by created_at`;
        expect(
          sha1Comments.some((c) => c.body.includes('Analyst note: tracked in migration plan.'))
        ).toBe(true);

        // 5. Regression: re-introduce RSA-OAEP on main -> reopens with reopened_at set + SLA reopen comment!
        await writeFile(
          path.join(repoDir, 'src', 'backup', 'archive.ts'),
          "export const WRAP = 'RSA-OAEP';\n"
        );
        await git(repoDir, ['add', '.']);
        await git(repoDir, ['commit', '-m', 'regress rsa on main']);

        const t4 = new Date('2026-12-20T14:00:00.000Z');
        await scanAt(t4)(
          fakeJob(
            '00000000-0000-4000-8000-000000000105',
            'pqc.scan',
            { repo: 'acme/verify-pqc', branch: 'main' },
            t4
          ),
          makeCtx(db)
        );
        const [reopened] = await db<
          {
            status: string;
            reopened_at: Date | null;
            resolved_at: Date | null;
            verified_absent_at: Date | null;
            closure_evidence: Record<string, unknown> | null;
          }[]
        >`
          select status, reopened_at, resolved_at, verified_absent_at, closure_evidence
          from findings where id = ${rsaId}`;
        expect(reopened?.status).toBe('open');
        expect(reopened?.reopened_at).not.toBeNull();
        expect(reopened?.resolved_at).toBeNull();
        expect(reopened?.verified_absent_at).toBeNull();
        expect(reopened?.closure_evidence).toBeNull();

        const reopenComments = await db<{ body: string }[]>`
          select body from finding_comments where finding_id = ${rsaId}`;
        expect(reopenComments.some((c) => c.body.includes('first_seen_at'))).toBe(true);

        // 6. False-positive drift: mark RSA finding false_positive while only on main,
        //    then re-introduce it on staging -> keeps false_positive AND sets fresh_review_required = true!
        await db.begin((tx) =>
          setStatus(tx, [rsaId], 'false_positive', 'Reviewed isolated archive fixture', actor, t4)
        );
        await git(repoDir, ['checkout', 'staging']);
        await writeFile(
          path.join(repoDir, 'src', 'backup', 'archive.ts'),
          "export const WRAP = 'RSA-OAEP';\n"
        );
        await git(repoDir, ['add', '.']);
        await git(repoDir, ['commit', '-m', 'appear on staging too']);

        const t5 = new Date('2026-12-20T15:00:00.000Z');
        await scanAt(t5)(
          fakeJob(
            '00000000-0000-4000-8000-000000000106',
            'pqc.scan',
            { repo: 'acme/verify-pqc', branch: 'staging' },
            t5
          ),
          makeCtx(db)
        );
        const [fpDrift] = await db<
          {
            status: string;
            fresh_review_required: boolean;
            fresh_review_reason: string | null;
          }[]
        >`
          select status, fresh_review_required, fresh_review_reason
          from findings where id = ${rsaId}`;
        expect(fpDrift?.status).toBe('false_positive');
        expect(fpDrift?.fresh_review_required).toBe(true);
        expect(fpDrift?.fresh_review_reason).toContain('staging');
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('never auto-closes on clean staging alone when production main has not yet completed a clean scan', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-rem-unscanned-main-'));
    const repoDir = path.join(dir, 'repo');
    const scratch = path.join(dir, 'scratch');
    try {
      await mkdir(path.join(repoDir, 'src'), { recursive: true });
      await mkdir(scratch, { recursive: true });
      await execFileAsync('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: GIT_ENV,
      });
      await writeFile(
        path.join(repoDir, 'src', 'app.ts'),
        "import { createHash } from 'node:crypto';\nexport const h = (s: string) => createHash('sha256').update(s).digest('hex');\n"
      );
      await git(repoDir, ['add', '.']);
      await git(repoDir, ['commit', '-m', 'clean main']);

      await git(repoDir, ['checkout', '-b', 'staging']);
      await writeFile(
        path.join(repoDir, 'src', 'app.ts'),
        "import { createHash } from 'node:crypto';\nexport const h = (s: string) => createHash('md5').update(s).digest('hex');\n"
      );
      await git(repoDir, ['add', '.']);
      await git(repoDir, ['commit', '-m', 'md5 on staging']);

      await withRuntimeTestDb(async (db) => {
        await db`
          insert into repos (name, url, branches, enabled)
          values ('acme/unscanned-main', ${repoDir}, array['main', 'staging'], true)`;

        const t0 = new Date('2026-12-20T10:00:00.000Z');
        // 1. Scan staging (MD5 found); main has NEVER been scanned.
        await pqcScan({ scratchDir: scratch, now: () => t0 })(
          fakeJob(
            '00000000-0000-4000-8000-000000000201',
            'pqc.scan',
            { repo: 'acme/unscanned-main', branch: 'staging' },
            t0
          ),
          makeCtx(db)
        );
        const [f0] = await db<{ id: string; status: string }[]>`
          select id, status from findings where rule_id = 'pqc:deprecated_hash'`;
        expect(f0?.status).toBe('open');

        // 2. Fix MD5 on staging and re-scan staging while main STILL has zero clean scans.
        await writeFile(
          path.join(repoDir, 'src', 'app.ts'),
          "import { createHash } from 'node:crypto';\nexport const h = (s: string) => createHash('sha256').update(s).digest('hex');\n"
        );
        await git(repoDir, ['add', '.']);
        await git(repoDir, ['commit', '-m', 'fix md5 on staging']);

        const t1 = new Date('2026-12-20T11:00:00.000Z');
        const stagingClean = (await pqcScan({ scratchDir: scratch, now: () => t1 })(
          fakeJob(
            '00000000-0000-4000-8000-000000000202',
            'pqc.scan',
            { repo: 'acme/unscanned-main', branch: 'staging' },
            t1
          ),
          makeCtx(db)
        )) as Record<string, unknown>;
        expect(stagingClean.findings_closed).toBe(0);

        const [afterStaging] = await db<{ status: string }[]>`
          select status from findings where id = ${f0!.id}`;
        expect(afterStaging?.status).not.toBe('fixed');

        // 3. Now scan main cleanly -> both watched branches verified clean at/after first_seen_at -> closes!
        const t2 = new Date('2026-12-20T12:00:00.000Z');
        const mainClean = (await pqcScan({ scratchDir: scratch, now: () => t2 })(
          fakeJob(
            '00000000-0000-4000-8000-000000000203',
            'pqc.scan',
            { repo: 'acme/unscanned-main', branch: 'main' },
            t2
          ),
          makeCtx(db)
        )) as Record<string, unknown>;
        expect(mainClean.findings_closed).toBe(1);
        const [afterMain] = await db<{ status: string }[]>`
          select status from findings where id = ${f0!.id}`;
        expect(afterMain?.status).toBe('fixed');
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('closes clean OSV findings independently even when Trivy fails in the same code.scan job while keeping Trivy findings open and exposing sanitized failure', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-rem-osv-trivy-'));
    const repoDir = path.join(dir, 'repo');
    const scratch = path.join(dir, 'scratch');
    const engines = path.join(dir, 'engines');
    const stateFile = path.join(dir, 'mode.json');

    const opengrepEmpty = [
      '#!/usr/bin/env node',
      "import { writeFileSync } from 'node:fs';",
      'const args = process.argv.slice(2);',
      "writeFileSync(args[args.indexOf('--output') + 1], JSON.stringify({ results: [], errors: [] }));",
    ].join('\n');
    const gitleaksEmpty = [
      '#!/usr/bin/env node',
      "import { writeFileSync } from 'node:fs';",
      'const args = process.argv.slice(2);',
      "writeFileSync(args[args.indexOf('--report-path') + 1], '[]');",
    ].join('\n');
    const osvScript = [
      '#!/usr/bin/env node',
      "import { readFileSync } from 'node:fs';",
      `const state = JSON.parse(readFileSync(${JSON.stringify(stateFile)}, 'utf8'));`,
      'if (state.osvClean) {',
      '  process.stdout.write(JSON.stringify({ results: [] }));',
      '  process.exit(0);',
      '}',
      'process.stdout.write(JSON.stringify({',
      '  results: [{',
      "    source: { path: 'package-lock.json', type: 'lockfile' },",
      '    packages: [{',
      "      package: { name: 'lodash', version: '4.17.20', ecosystem: 'npm' },",
      '      vulnerabilities: [{',
      "        id: 'GHSA-1111-2222-3333',",
      "        summary: 'Prototype pollution in lodash',",
      "        database_specific: { severity: 'HIGH' }",
      '      }]',
      '    }]',
      '  }]',
      '}));',
      'process.exit(1);',
    ].join('\n');
    const trivyScript = [
      '#!/usr/bin/env node',
      "import { readFileSync, writeFileSync } from 'node:fs';",
      'const args = process.argv.slice(2);',
      "const out = args[args.indexOf('--output') + 1];",
      `const state = JSON.parse(readFileSync(${JSON.stringify(stateFile)}, 'utf8'));`,
      'if (state.trivyFail) {',
      "  process.stderr.write('FATAL failed to download vulnerability DB: offline cache missing\\n');",
      '  process.exit(1);',
      '}',
      'writeFileSync(out, JSON.stringify({',
      '  Results: [{',
      "    Target: 'Dockerfile',",
      "    Class: 'config',",
      "    Type: 'dockerfile',",
      '    Misconfigurations: [{',
      "      ID: 'DS002',",
      "      Title: 'Container runs as root',",
      "      Description: 'Specify USER in Dockerfile',",
      "      Severity: 'HIGH',",
      "      Status: 'FAIL',",
      '      CauseMetadata: { StartLine: 1 }',
      '    }]',
      '  }]',
      '}));',
    ].join('\n');

    try {
      await mkdir(repoDir, { recursive: true });
      await mkdir(scratch, { recursive: true });
      await mkdir(engines, { recursive: true });
      for (const [name, content] of [
        ['opengrep', opengrepEmpty],
        ['gitleaks', gitleaksEmpty],
        ['osv-scanner', osvScript],
        ['trivy', trivyScript],
      ] as const) {
        const p = path.join(engines, name);
        await writeFile(p, content);
        await chmod(p, 0o755);
      }
      await writeFile(stateFile, JSON.stringify({ osvClean: false, trivyFail: false }));

      await execFileAsync('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: GIT_ENV,
      });
      await writeFile(
        path.join(repoDir, 'package-lock.json'),
        '{"name":"demo","lockfileVersion":3}\n'
      );
      await writeFile(path.join(repoDir, 'Dockerfile'), 'FROM node:24-alpine\n');
      await git(repoDir, ['add', '.']);
      await git(repoDir, ['commit', '-m', 'init main']);
      await git(repoDir, ['checkout', '-b', 'staging']);
      await git(repoDir, ['checkout', 'main']);

      await withRuntimeTestDb(async (db) => {
        await db`
          insert into repos (name, url, branches, enabled)
          values ('acme/osv-trivy', ${repoDir}, array['main', 'staging'], true)`;

        const makeHandler = (when: Date) =>
          codeScan({
            scratchDir: scratch,
            opengrep: { command: path.join(engines, 'opengrep'), rulesDir: '/unused' },
            gitleaks: { command: path.join(engines, 'gitleaks') },
            optionalEngines: {
              osv: { command: path.join(engines, 'osv-scanner'), offline: true },
              trivy: { command: path.join(engines, 'trivy') },
            },
            now: () => when,
          });

        const t0 = new Date('2026-12-20T10:00:00.000Z');
        await makeHandler(t0)(
          fakeJob(
            '00000000-0000-4000-8000-000000000301',
            'code.scan',
            { repo: 'acme/osv-trivy', branch: 'main' },
            t0
          ),
          makeCtx(db)
        );
        await makeHandler(t0)(
          fakeJob(
            '00000000-0000-4000-8000-000000000302',
            'code.scan',
            { repo: 'acme/osv-trivy', branch: 'staging' },
            t0
          ),
          makeCtx(db)
        );

        const openFindings = await db<{ rule_id: string; status: string }[]>`
          select rule_id, status from findings
          where rule_id like 'osv:%' or rule_id like 'trivy_%'
          order by rule_id`;
        expect(openFindings).toEqual([
          { rule_id: 'osv:GHSA-1111-2222-3333', status: 'open' },
          { rule_id: 'trivy_config:DS002', status: 'open' },
        ]);

        // Run 2: OSV becomes clean while Trivy FAILS with DB error!
        await writeFile(stateFile, JSON.stringify({ osvClean: true, trivyFail: true }));
        const t1 = new Date('2026-12-20T11:00:00.000Z');
        await makeHandler(t1)(
          fakeJob(
            '00000000-0000-4000-8000-000000000303',
            'code.scan',
            { repo: 'acme/osv-trivy', branch: 'staging' },
            t1
          ),
          makeCtx(db)
        );
        // After staging alone: OSV moves to awaiting_promotion, Trivy stays open!
        const afterStaging = await db<{ rule_id: string; status: string }[]>`
          select rule_id, status from findings
          where rule_id like 'osv:%' or rule_id like 'trivy_%'
          order by rule_id`;
        expect(afterStaging).toEqual([
          { rule_id: 'osv:GHSA-1111-2222-3333', status: 'awaiting_promotion' },
          { rule_id: 'trivy_config:DS002', status: 'open' },
        ]);

        // Now run main with OSV clean and Trivy STILL failing:
        //   - OSV MUST resolve cleanly as fixed with closure_evidence
        //   - Trivy MUST stay open untouched
        //   - scan_engine_runs MUST record Trivy failure reason trivy_db_unavailable
        const t2 = new Date('2026-12-20T12:00:00.000Z');
        await makeHandler(t2)(
          fakeJob(
            '00000000-0000-4000-8000-000000000304',
            'code.scan',
            { repo: 'acme/osv-trivy', branch: 'main' },
            t2
          ),
          makeCtx(db)
        );

        const afterMain = await db<
          {
            rule_id: string;
            status: string;
            verified_absent_at: Date | null;
            closure_evidence: Record<string, unknown> | null;
          }[]
        >`
          select rule_id, status, verified_absent_at, closure_evidence from findings
          where rule_id like 'osv:%' or rule_id like 'trivy_%'
          order by rule_id`;
        const osvRow = afterMain.find((r) => r.rule_id === 'osv:GHSA-1111-2222-3333')!;
        const trivyRow = afterMain.find((r) => r.rule_id === 'trivy_config:DS002')!;
        expect(osvRow.status).toBe('fixed');
        expect(osvRow.verified_absent_at).not.toBeNull();
        expect(osvRow.closure_evidence?.engine).toBe('osv');
        expect(trivyRow.status).toBe('open');
        expect(trivyRow.verified_absent_at).toBeNull();

        const trivyRuns = await db<{ outcome: string; failure_reason: string | null }[]>`
          select outcome, failure_reason
          from scan_engine_runs
          where engine = 'trivy' and outcome = 'failed'`;
        expect(trivyRuns.length).toBeGreaterThanOrEqual(1);
        expect(trivyRuns[0]?.failure_reason).toBe('trivy_db_unavailable');
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('keeps standard TLS 1.2 planning severity below critical unless explicitly escalated by HNDL/CNSA policy', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-rem-tls12-'));
    const repoDir = path.join(dir, 'repo');
    const scratch = path.join(dir, 'scratch');
    try {
      await mkdir(path.join(repoDir, 'supabase', 'migrations'), { recursive: true });
      await mkdir(path.join(repoDir, 'src', 'net'), { recursive: true });
      await mkdir(scratch, { recursive: true });
      await execFileAsync('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: GIT_ENV,
      });
      // Billing/PII migration triggers regulated_health_finance_pii (10y shelf life).
      await writeFile(
        path.join(repoDir, 'supabase', 'migrations', '0001_billing.sql'),
        'create table billing_invoices (id uuid primary key, customer_email text, ssn text);\n'
      );
      await writeFile(
        path.join(repoDir, 'src', 'net', 'server.ts'),
        [
          // Capping maxVersion at TLSv1.2 pins traffic to TLS 1.2 without TLS 1.3 (pqc:tls_1_2_classical).
          "export const STANDARD_TLS = { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' };",
          "export const DEPRECATED_TLS = { minVersion: 'TLSv1' };",
        ].join('\n')
      );
      await git(repoDir, ['add', '.']);
      await git(repoDir, ['commit', '-m', 'tls configs']);

      await withRuntimeTestDb(async (db) => {
        await db`
          insert into repos (name, url, branches, enabled)
          values ('acme/tls-review', ${repoDir}, array['main'], true)`;

        // 1. Default policy: TLS 1.2 stays high (planning severity), NOT falsely critical; TLS 1.0 IS critical.
        await pqcScan({ scratchDir: scratch, now: () => BASE_TIME })(
          fakeJob(
            '00000000-0000-4000-8000-000000000401',
            'pqc.scan',
            { repo: 'acme/tls-review', branch: 'main' },
            BASE_TIME
          ),
          makeCtx(db)
        );
        const defaultRows = await db<
          { rule_id: string; severity: string; description: string | null }[]
        >`
          select rule_id, severity, description from findings where source = 'pqc' order by rule_id`;
        const tls12 = defaultRows.find((r) => r.rule_id === 'pqc:tls_1_2_classical');
        const tls10 = defaultRows.find((r) => r.rule_id === 'pqc:legacy_tls_protocol');
        expect(tls12).toBeDefined();
        expect(['medium', 'high']).toContain(tls12!.severity);
        expect(tls12!.severity).not.toBe('critical');
        expect(tls12!.description).toContain('TLS 1.2');
        expect(tls10?.severity).toBe('critical');

        // 2. Explicit CNSA 2.0 strict HNDL policy file (.panoptes-hndl.json) CAN escalate TLS 1.2 to critical!
        await writeFile(
          path.join(repoDir, '.panoptes-hndl.json'),
          JSON.stringify({ posture: 'cnsa_2_0_strict' }, null, 2) + '\n'
        );
        await git(repoDir, ['add', '.panoptes-hndl.json']);
        await git(repoDir, ['commit', '-m', 'enable cnsa 2.0 strict hndl policy']);

        const t1 = new Date(BASE_TIME.getTime() + 60_000);
        await pqcScan({ scratchDir: scratch, now: () => t1 })(
          fakeJob(
            '00000000-0000-4000-8000-000000000402',
            'pqc.scan',
            { repo: 'acme/tls-review', branch: 'main' },
            t1
          ),
          makeCtx(db)
        );
        const [escalated] = await db<{ severity: string; description: string | null }[]>`
          select severity, description from findings where rule_id = 'pqc:tls_1_2_classical'`;
        expect(escalated?.severity).toBe('critical');
        expect(escalated?.description).toContain('HNDL');
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
