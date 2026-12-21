// Living Architecture Security Diff & Continuous Threat-Model Changelog capability tests (Postgres 17).

import { randomUUID } from 'node:crypto';
import { type ArchSnapshotData, summarizeArchitectureSnapshot } from '@panoptes/core';
import { type Sql, withRuntimeTestDb, withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import {
  type ArchitectureChangelogResult,
  type ArchitectureSnapshotLatestResult,
  architectureChangelog,
  architectureSnapshotLatest,
} from './arch-diff.js';
import { type Actor, exposedOverMcp } from './define.js';
import { invoke, mcpTools } from './index.js';
import { ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

async function setupActors(owner: Sql) {
  const adminId = await insertAccount(owner);
  const readToken = tokenActor(randomUUID(), ['read'], { ownerAccountId: adminId });
  const writeOnlyToken = tokenActor(randomUUID(), ['triage'], { ownerAccountId: adminId });
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage', 'run'],
  };
  return { member, readToken, writeOnlyToken };
}

async function seedSnapshot(
  db: Sql,
  input: {
    repo: string;
    branch: string;
    commit: string;
    hash: string;
    data: ArchSnapshotData;
    capturedAt: Date;
  }
) {
  const summary = summarizeArchitectureSnapshot(input.data);
  await db`
    insert into architecture_snapshots (
      repo, branch, commit, snapshot_hash,
      routes, tables_rls, outbound_domains, mcp_tools, env_secrets,
      summary, captured_at
    )
    values (
      ${input.repo},
      ${input.branch},
      ${input.commit},
      ${input.hash},
      ${db.json(input.data.routes)}::jsonb,
      ${db.json(input.data.tables_rls)}::jsonb,
      ${db.json(input.data.outbound_domains)}::jsonb,
      ${db.json(input.data.mcp_tools)}::jsonb,
      ${db.json(input.data.env_secrets)}::jsonb,
      ${db.json(summary)}::jsonb,
      ${input.capturedAt}
    )
    on conflict (repo, branch, commit) do nothing`;
}

describe('architecture.snapshot_latest & architecture.changelog capabilities', () => {
  it('registers both read-only capabilities on MCP with read scope', () => {
    expect(architectureSnapshotLatest.scope).toBe('read');
    expect(architectureSnapshotLatest.write).toBe(false);
    expect(exposedOverMcp(architectureSnapshotLatest)).toBe(true);
    expect(mcpTools.has('architecture_snapshot_latest')).toBe(true);

    expect(architectureChangelog.scope).toBe('read');
    expect(architectureChangelog.write).toBe(false);
    expect(exposedOverMcp(architectureChangelog)).toBe(true);
    expect(mcpTools.has('architecture_changelog')).toBe(true);
  });

  it('returns untrusted latest snapshots, consecutive commit diffs, and baseline diffs without cross-branch bleed', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { member, readToken, writeOnlyToken } = await setupActors(owner);

      // Token without read scope is refused.
      await expectCode(
        invoke(ctxFor(app, writeOnlyToken), 'architecture.snapshot_latest', {
          repo: 'demo/api-service',
        }),
        'forbidden'
      );

      // Empty state before any scan snapshot exists.
      const emptyLatest = (await invoke(ctxFor(app, readToken), 'architecture.snapshot_latest', {
        repo: 'demo/api-service',
      })) as ArchitectureSnapshotLatestResult;
      expect(emptyLatest).toEqual({ repo: 'demo/api-service', branch: null, snapshot: null });

      const emptyLog = (await invoke(ctxFor(app, readToken), 'architecture.changelog', {
        repo: 'demo/api-service',
      })) as ArchitectureChangelogResult;
      expect(emptyLog).toEqual({
        repo: 'demo/api-service',
        branch: null,
        branches: [],
        snapshot_count: 0,
        latest_snapshot: null,
        latest_diff: null,
        baseline_diff: null,
        history: [],
      });

      const snap1: ArchSnapshotData = {
        routes: [
          {
            method: 'GET',
            path: '/api/orders',
            file: 'src/orders.ts',
            line: 10,
            auth_guarded: true,
          },
        ],
        tables_rls: [
          {
            table_name: 'orders',
            file: 'migrations/0001.sql',
            rls_enabled: true,
            policy_count: 1,
          },
        ],
        outbound_domains: [],
        mcp_tools: [],
        env_secrets: [{ name: 'DATABASE_URL', file: 'src/db.ts', line: 3 }],
      };

      const snap2: ArchSnapshotData = {
        routes: [
          ...snap1.routes,
          {
            method: 'POST',
            path: '/api/webhooks/raw',
            file: 'src/webhooks.ts',
            line: 18,
            auth_guarded: false,
          },
        ],
        tables_rls: [
          ...snap1.tables_rls,
          {
            table_name: 'billing_events',
            file: 'migrations/0002.sql',
            rls_enabled: false,
            policy_count: 0,
          },
        ],
        outbound_domains: [{ domain: 'api.stripe.com', file: 'src/billing.ts', line: 9 }],
        mcp_tools: [{ name: 'deploy_release', file: 'src/mcp.ts', line: 21, write_capable: true }],
        env_secrets: [
          ...snap1.env_secrets,
          { name: 'STRIPE_WEBHOOK_SECRET', file: 'src/webhooks.ts', line: 5 },
        ],
      };

      const snap3: ArchSnapshotData = {
        ...snap2,
        routes: [
          snap1.routes[0]!,
          {
            method: 'POST',
            path: '/api/webhooks/raw',
            file: 'src/webhooks.ts',
            line: 18,
            auth_guarded: true,
          },
        ],
        tables_rls: [
          snap1.tables_rls[0]!,
          {
            table_name: 'billing_events',
            file: 'migrations/0002.sql',
            rls_enabled: true,
            policy_count: 2,
          },
        ],
        outbound_domains: [],
      };

      const c1 = '1'.repeat(40);
      const c2 = '2'.repeat(40);
      const c3 = '3'.repeat(40);
      const cStaging = '4'.repeat(40);

      await seedSnapshot(app, {
        repo: 'demo/api-service',
        branch: 'main',
        commit: c1,
        hash: 'a'.repeat(64),
        data: snap1,
        capturedAt: new Date('2026-12-18T10:00:00.000Z'),
      });
      await seedSnapshot(app, {
        repo: 'demo/api-service',
        branch: 'main',
        commit: c2,
        hash: 'b'.repeat(64),
        data: snap2,
        capturedAt: new Date('2026-12-19T10:00:00.000Z'),
      });
      // Re-inserting same (repo, branch, commit) is a clean no-op via unique index.
      await seedSnapshot(app, {
        repo: 'demo/api-service',
        branch: 'main',
        commit: c2,
        hash: 'b'.repeat(64),
        data: snap2,
        capturedAt: new Date('2026-12-19T10:05:00.000Z'),
      });
      await seedSnapshot(app, {
        repo: 'demo/api-service',
        branch: 'main',
        commit: c3,
        hash: 'c'.repeat(64),
        data: snap3,
        capturedAt: new Date('2026-12-20T10:00:00.000Z'),
      });
      await seedSnapshot(app, {
        repo: 'demo/api-service',
        branch: 'staging',
        commit: cStaging,
        hash: 'd'.repeat(64),
        data: snap1,
        capturedAt: new Date('2026-12-19T15:00:00.000Z'),
      });

      // Latest snapshot for main wraps all repository strings as UntrustedText.
      const latest = (await invoke(ctxFor(app, member), 'architecture.snapshot_latest', {
        repo: 'demo/api-service',
        branch: 'main',
      })) as ArchitectureSnapshotLatestResult;
      expect(latest.branch).toBe('main');
      expect(latest.snapshot?.commit).toBe(c3);
      expect(latest.snapshot?.routes[0]?.path).toEqual({ untrusted: true, text: '/api/orders' });
      expect(latest.snapshot?.tables_rls[0]?.table_name).toEqual({
        untrusted: true,
        text: 'billing_events',
      });
      expect(latest.snapshot?.mcp_tools[0]?.name).toEqual({
        untrusted: true,
        text: 'deploy_release',
      });
      expect(latest.snapshot?.env_secrets[1]?.name).toEqual({
        untrusted: true,
        text: 'STRIPE_WEBHOOK_SECRET',
      });

      // Changelog resolves latest branch ('main'), keeps staging separate, and computes consecutive + baseline diffs.
      const changelog = (await invoke(ctxFor(app, readToken), 'architecture.changelog', {
        repo: 'demo/api-service',
      })) as ArchitectureChangelogResult;
      expect(changelog.branch).toBe('main');
      expect(changelog.branches).toEqual(['main', 'staging']);
      expect(changelog.snapshot_count).toBe(3);
      expect(changelog.history).toHaveLength(3);

      // c2 -> c3 hardened auth + RLS + removed outbound domain => reduced!
      expect(changelog.latest_diff?.risk_delta).toBe('reduced');
      expect(changelog.latest_diff?.routes_auth_added).toHaveLength(1);
      expect(changelog.latest_diff?.rls_enabled_on_existing_tables).toHaveLength(1);
      expect(changelog.latest_diff?.outbound_domains_removed).toHaveLength(1);
      expect(changelog.latest_diff?.audit_prompt_summary.untrusted).toBe(true);

      // c1 -> c2 added unauthenticated route, no-RLS table, domain, write MCP tool, secret env var => elevated!
      const c2Entry = changelog.history[1];
      expect(c2Entry?.commit).toBe(c2);
      expect(c2Entry?.previous_commit).toBe(c1);
      expect(c2Entry?.diff?.risk_delta).toBe('elevated');
      expect(c2Entry?.diff?.unauthenticated_routes_added).toHaveLength(1);
      expect(c2Entry?.diff?.tables_added_without_rls).toHaveLength(1);
      expect(c2Entry?.diff?.write_mcp_tools_added).toHaveLength(1);
      expect(c2Entry?.diff?.env_secrets_added).toHaveLength(1);

      // Cumulative baseline diff c1 -> c3 still shows elevated because write MCP tool + secret env var remain added!
      expect(changelog.baseline_diff?.risk_delta).toBe('elevated');
      expect(changelog.baseline_diff?.write_mcp_tools_added).toHaveLength(1);
      expect(changelog.baseline_diff?.env_secrets_added).toHaveLength(1);
      expect(changelog.baseline_diff?.tables_added_without_rls).toHaveLength(0);

      // Baseline entry c1 has null diff and null previous_commit.
      expect(changelog.history[2]?.commit).toBe(c1);
      expect(changelog.history[2]?.previous_commit).toBeNull();
      expect(changelog.history[2]?.diff).toBeNull();
    }));

  it('enforces append-only privileges for panoptes_scanner on architecture_snapshots', () =>
    withScannerTestDb(async (scanner) => {
      const commit = 'e'.repeat(40);
      const hash = 'f'.repeat(64);
      await scanner`
        insert into architecture_snapshots (repo, branch, commit, snapshot_hash)
        values ('demo/api-service', 'main', ${commit}, ${hash})
        on conflict (repo, branch, commit) do nothing`;
      // Duplicate commit with ON CONFLICT DO NOTHING succeeds cleanly with INSERT-only privilege.
      await scanner`
        insert into architecture_snapshots (repo, branch, commit, snapshot_hash)
        values ('demo/api-service', 'main', ${commit}, ${hash})
        on conflict (repo, branch, commit) do nothing`;

      const rows = await scanner<{ commit: string }[]>`
        select commit from architecture_snapshots where repo = 'demo/api-service'`;
      expect(rows).toEqual([{ commit }]);

      await expect(
        scanner`update architecture_snapshots set branch = 'other'`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(scanner`delete from architecture_snapshots`).rejects.toMatchObject({
        code: '42501',
      });
    }));
});
