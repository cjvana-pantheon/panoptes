// End-to-end Postgres integration test proving that `code.scan` persists structured static
// package reachability evidence (`findings.evidence.reachability`) for OSV and Trivy SCA findings
// without auto-closing or suppressing any finding, surfaces it through `findings.get` and
// `findings.search`, and feeds reachability deltas into `ctem.recompute`.

import { execFile } from 'node:child_process';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  CODE_SCAN,
  findingsGet,
  findingsSearch,
  invoke,
  launchScans,
} from '@panoptes/capabilities';
import { findingReachabilitySchema } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { runLoop } from '../loop.js';
import { codeScan } from './scan.js';

const execFileAsync = promisify(execFile);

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

describe('code.scan SCA reachability persistence (Postgres)', () => {
  it('persists evidence.reachability for OSV/Trivy findings, exposes via findings.get/search, and scores via CTEM', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-reach-pg-'));
    const repoDir = path.join(base, 'repo');
    const scratchDir = path.join(base, 'scratch');
    const bins = path.join(base, 'bins');
    try {
      await mkdir(repoDir, { recursive: true });
      await mkdir(scratchDir, { recursive: true });
      await mkdir(bins, { recursive: true });

      await execFileAsync('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: GIT_ENV,
      });
      const files: Record<string, string> = {
        'package.json': JSON.stringify({
          name: 'demo-api-service',
          dependencies: { axios: '1.6.0' },
          devDependencies: { 'mock-http': '1.0.0' },
        }),
        'package-lock.json': JSON.stringify({ name: 'demo-api-service', lockfileVersion: 3 }),
        'src/client.ts': "import axios from 'axios';\nexport const fetchData = axios.get;\n",
        'tests/client.test.ts': "import { stub } from 'mock-http';\nexport const s = stub;\n",
      };
      for (const [rel, content] of Object.entries(files)) {
        const full = path.join(repoDir, rel);
        await mkdir(path.dirname(full), { recursive: true });
        await writeFile(full, content, 'utf8');
      }
      await execFileAsync('git', ['-C', repoDir, 'add', '--all'], { env: GIT_ENV });
      await execFileAsync(
        'git',
        ['-C', repoDir, 'commit', '--quiet', '--no-gpg-sign', '-m', 'init'],
        {
          env: GIT_ENV,
        }
      );

      const osvBin = path.join(bins, 'osv-scanner');
      await writeFile(
        osvBin,
        `#!/usr/bin/env node
process.stdout.write(JSON.stringify({
  results: [{
    source: { path: 'package-lock.json', type: 'lockfile' },
    packages: [
      {
        package: { name: 'axios', version: '1.6.0', ecosystem: 'npm' },
        vulnerabilities: [{ id: 'GHSA-aaaa-1111-bbbb', summary: 'SSRF in axios', database_specific: { severity: 'HIGH' } }],
      },
      {
        package: { name: 'mock-http', version: '1.0.0', ecosystem: 'npm' },
        vulnerabilities: [{ id: 'GHSA-cccc-2222-dddd', summary: 'Issue in mock-http', database_specific: { severity: 'HIGH' } }],
      },
    ],
  }],
}));
process.exit(1);
`,
        'utf8'
      );
      await chmod(osvBin, 0o755);

      const trivyBin = path.join(bins, 'trivy');
      await writeFile(
        trivyBin,
        `#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
const out = args[args.indexOf('--output') + 1];
writeFileSync(out, JSON.stringify({
  SchemaVersion: 2,
  Results: [{
    Target: 'package-lock.json',
    Type: 'npm',
    Vulnerabilities: [{
      VulnerabilityID: 'CVE-2026-42424',
      PkgName: 'transitive-dep',
      InstalledVersion: '0.9.0',
      Severity: 'HIGH',
      Title: 'Transitive vuln',
    }],
  }],
}));
`,
        'utf8'
      );
      await chmod(trivyBin, 0o755);

      await withRuntimeTestDb(async (db, owner) => {
        const now = new Date('2026-12-20T12:00:00Z');
        const [adminRow] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'lead@example.com', 'Security Lead') returning id`;
        const admin = { kind: 'account' as const, id: adminRow!.id, scopes: ['admin' as const] };

        await db`
          insert into repos (name, url, branches, enabled)
          values ('demo/api-service', ${repoDir}, array['main'], true)`;

        await launchScans(
          { db, actor: { kind: 'system' }, now },
          { repo: 'demo/api-service', kind: 'code' }
        );

        const controller = new AbortController();
        const handler = codeScan({
          scratchDir,
          optionalEngines: {
            osv: { command: osvBin, offline: true },
            trivy: { command: trivyBin },
          },
          now: () => now,
        });
        const loop = runLoop({
          db,
          worker: 'reach-test-worker',
          pollMs: 20,
          signal: controller.signal,
          handlers: new Map([[CODE_SCAN, handler]]),
          log: () => undefined,
        });
        const deadline = Date.now() + 30_000;
        for (;;) {
          const rows = await db`
            select count(*)::int as n from scan_jobs where kind = ${CODE_SCAN} and state in ('queued', 'claimed')`;
          if (z.object({ n: z.number() }).parse(rows[0]).n === 0) break;
          if (Date.now() > deadline) throw new Error('code.scan timed out');
          await new Promise((r) => setTimeout(r, 40));
        }
        controller.abort('SIGTERM');
        await loop;

        // Verify persisted findings via findings.search and findings.get
        const searched = findingsSearch.output.parse(
          await invoke({ db, actor: admin, now: () => now }, 'findings.search', { limit: 20 })
        );
        expect(searched.items).toHaveLength(3);

        const byRule = new Map(searched.items.map((item) => [item.rule_id, item]));
        const axiosItem = byRule.get('osv:GHSA-aaaa-1111-bbbb');
        const mockItem = byRule.get('osv:GHSA-cccc-2222-dddd');
        const trivyItem = byRule.get('trivy_vuln:CVE-2026-42424');

        // Fail-closed: all 3 remain open with original severity
        expect(axiosItem?.status).toBe('open');
        expect(mockItem?.status).toBe('open');
        expect(trivyItem?.status).toBe('open');
        expect(axiosItem?.severity).toBe('high');
        expect(mockItem?.severity).toBe('high');
        expect(trivyItem?.severity).toBe('high');

        expect(axiosItem?.reachability).toMatchObject({
          status: 'direct_prod_imported',
          confidence: 'high',
          package_name: 'axios',
          import_sites: [{ path: 'src/client.ts', line: 1, scope: 'prod' }],
        });
        expect(mockItem?.reachability).toMatchObject({
          status: 'dev_or_test_only',
          confidence: 'high',
          package_name: 'mock-http',
          import_sites: [{ path: 'tests/client.test.ts', line: 1, scope: 'test_or_fixture' }],
        });
        expect(trivyItem?.reachability).toMatchObject({
          status: 'transitive_or_unknown',
          confidence: 'low',
          package_name: 'transitive-dep',
        });

        const detail = findingsGet.output.parse(
          await invoke({ db, actor: admin, now: () => now }, 'findings.get', {
            id: axiosItem!.id,
          })
        );
        expect(detail.reachability).toEqual(axiosItem?.reachability);
        const parsedEvidence = JSON.parse(detail.evidence!.text) as Record<string, unknown>;
        expect(findingReachabilitySchema.parse(parsedEvidence.reachability)).toEqual(
          axiosItem?.reachability
        );

        // CTEM composite score ranks direct_prod_imported (+10) ahead of transitive (0) ahead of dev_or_test_only (-15)
        await invoke({ db, actor: admin, now: () => now }, 'ctem.recompute', {});
        const scores = await db<
          { finding_id: string; composite_score: string; factors: Record<string, unknown> }[]
        >`select finding_id, composite_score::text, factors from ctem_risk_scores`;
        const scoreById = new Map(scores.map((s) => [s.finding_id, s]));
        expect(Number(scoreById.get(axiosItem!.id)?.composite_score)).toBe(42);
        expect(Number(scoreById.get(trivyItem!.id)?.composite_score)).toBe(32);
        expect(Number(scoreById.get(mockItem!.id)?.composite_score)).toBe(17);
        expect(scoreById.get(axiosItem!.id)?.factors.reachability_delta).toBe(10);
        expect(scoreById.get(mockItem!.id)?.factors.reachability_delta).toBe(-15);
      });
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 60_000);
});
