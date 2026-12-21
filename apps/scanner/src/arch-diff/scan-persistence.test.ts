// End-to-end Postgres 17 integration test proving that `code.scan` extracts and persists
// Living Architecture Security Snapshots into `architecture_snapshots` across commits,
// deduplicates repeat scans of the same commit, and exposes commit-to-commit diffs through
// `architecture.snapshot_latest` and `architecture.changelog`.

import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  CODE_SCAN,
  architectureChangelog,
  architectureSnapshotLatest,
  invoke,
  launchScans,
} from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { runLoop } from '../loop.js';
import { codeScan } from '../code/scan.js';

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

async function runSingleCodeScan(
  db: Parameters<Parameters<typeof withRuntimeTestDb>[0]>[0],
  scratchDir: string,
  now: Date
): Promise<void> {
  await launchScans(
    { db, actor: { kind: 'system' }, now },
    { repo: 'demo/api-service', kind: 'code' }
  );
  const controller = new AbortController();
  const handler = codeScan({ scratchDir, now: () => now });
  const loop = runLoop({
    db,
    worker: 'arch-diff-test-worker',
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
}

describe('code.scan Living Architecture snapshot persistence (Postgres)', () => {
  it('captures per-commit architecture snapshots, deduplicates repeats, and diffs commits via architecture.changelog', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-arch-pg-'));
    const repoDir = path.join(base, 'repo');
    const scratchDir = path.join(base, 'scratch');
    try {
      await mkdir(repoDir, { recursive: true });
      await mkdir(scratchDir, { recursive: true });

      await execFileAsync('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: GIT_ENV,
      });

      const writeRepoFile = async (rel: string, content: string): Promise<void> => {
        const full = path.join(repoDir, rel);
        await mkdir(path.dirname(full), { recursive: true });
        await writeFile(full, content, 'utf8');
      };

      // Commit 1: baseline with 1 guarded route + 1 RLS-enabled SQL table
      await writeRepoFile(
        'src/routes.ts',
        `import express from 'express';
const app = express();
const requireAuth = (req, res, next) => next();
app.get('/api/orders', requireAuth, (req, res) => res.json({ ok: true }));
export const dbUrl = process.env.DATABASE_URL;
`
      );
      await writeRepoFile(
        'migrations/0001_orders.sql',
        `CREATE TABLE orders (id uuid primary key);
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY orders_read ON orders FOR SELECT USING (true);
`
      );
      await execFileAsync('git', ['-C', repoDir, 'add', '--all'], { env: GIT_ENV });
      await execFileAsync(
        'git',
        ['-C', repoDir, 'commit', '--quiet', '--no-gpg-sign', '-m', 'baseline'],
        { env: GIT_ENV }
      );

      await withRuntimeTestDb(async (db, owner) => {
        const t1 = new Date('2026-12-20T10:00:00.000Z');
        const t2 = new Date('2026-12-20T11:00:00.000Z');
        const [adminRow] = await owner<{ id: string }[]>`
          insert into accounts (role, email, display_name)
          values ('admin', 'lead@example.com', 'Security Lead') returning id`;
        const admin = { kind: 'account' as const, id: adminRow!.id, scopes: ['admin' as const] };

        await db`
          insert into repos (name, url, branches, enabled)
          values ('demo/api-service', ${repoDir}, array['main'], true)`;

        // First scan + repeat scan of Commit 1 should produce exactly 1 deduplicated snapshot.
        await runSingleCodeScan(db, scratchDir, t1);
        await runSingleCodeScan(db, scratchDir, new Date(t1.getTime() + 60_000));

        const afterFirst = architectureChangelog.output.parse(
          await invoke({ db, actor: admin, now: () => t1 }, 'architecture.changelog', {
            repo: 'demo/api-service',
            branch: 'main',
          })
        );
        expect(afterFirst.snapshot_count).toBe(1);
        expect(afterFirst.latest_diff).toBeNull();
        expect(afterFirst.latest_snapshot?.summary).toMatchObject({
          routes_total: 1,
          routes_auth_guarded: 1,
          routes_unauthenticated: 0,
          tables_total: 1,
          tables_rls_enabled: 1,
          tables_without_rls: 0,
          env_secrets_total: 1,
        });

        // Commit 2: add unauthenticated webhook route, table without RLS, outbound domain, write MCP tool, secret env var
        await writeRepoFile(
          'src/routes.ts',
          `import express from 'express';
const app = express();
const requireAuth = (req, res, next) => next();
app.get('/api/orders', requireAuth, (req, res) => res.json({ ok: true }));
app.post('/api/webhooks/raw', (req, res) => res.json({ ok: true }));
export const dbUrl = process.env.DATABASE_URL;
export const hookSecret = process.env.STRIPE_WEBHOOK_SECRET;
export const endpoint = 'https://api.stripe.com/v1/charges';
`
        );
        await writeRepoFile(
          'migrations/0002_billing.sql',
          `CREATE TABLE billing_events (id uuid primary key);\n`
        );
        await writeRepoFile(
          'src/mcp.ts',
          `server.registerTool('deploy_release', { destructiveHint: true }, async () => ({}));\n`
        );
        await execFileAsync('git', ['-C', repoDir, 'add', '--all'], { env: GIT_ENV });
        await execFileAsync(
          'git',
          ['-C', repoDir, 'commit', '--quiet', '--no-gpg-sign', '-m', 'expand surface'],
          { env: GIT_ENV }
        );

        await runSingleCodeScan(db, scratchDir, t2);

        const latest = architectureSnapshotLatest.output.parse(
          await invoke({ db, actor: admin, now: () => t2 }, 'architecture.snapshot_latest', {
            repo: 'demo/api-service',
            branch: 'main',
          })
        );
        expect(latest.snapshot?.outbound_domains.map((d) => d.domain.text)).toEqual([
          'api.stripe.com',
        ]);
        expect(latest.snapshot?.mcp_tools.map((t) => t.name.text)).toEqual(['deploy_release']);

        const changelog = architectureChangelog.output.parse(
          await invoke({ db, actor: admin, now: () => t2 }, 'architecture.changelog', {
            repo: 'demo/api-service',
            branch: 'main',
          })
        );
        expect(changelog.snapshot_count).toBe(2);
        expect(changelog.latest_diff?.risk_delta).toBe('elevated');
        expect(changelog.latest_diff?.unauthenticated_routes_added.map((r) => r.path.text)).toEqual(
          ['/api/webhooks/raw']
        );
        expect(
          changelog.latest_diff?.tables_added_without_rls.map((t) => t.table_name.text)
        ).toEqual(['billing_events']);
        expect(changelog.latest_diff?.outbound_domains_added.map((d) => d.domain.text)).toEqual([
          'api.stripe.com',
        ]);
        expect(changelog.latest_diff?.write_mcp_tools_added.map((t) => t.name.text)).toEqual([
          'deploy_release',
        ]);
        expect(changelog.latest_diff?.env_secrets_added.map((e) => e.name.text)).toEqual([
          'STRIPE_WEBHOOK_SECRET',
        ]);
      });
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 60_000);
});
