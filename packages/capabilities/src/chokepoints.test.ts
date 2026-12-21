// Real PostgreSQL 17 verification for `posture.fix_impact`:
// proves deterministic multi-repo chokepoint ranking across findings, attack chains, graph nodes,
// KEV metadata, repo filtering, untrusted framing, and least-privilege `panoptes_app` access.

import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { postureFixImpactOutputSchema } from './chokepoints.js';
import type { GraphEdgeInput, GraphNodeInput } from './graph/model.js';
import { fileFinding, invoke, invokeMcpTool, recomputeChains, storeGraph } from './index.js';
import { repositoryAsset } from './intake.js';
import { NOW, ctxFor, expectCode, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000d1', ['read']);
const RUN_ONLY = tokenActor('00000000-0000-4000-8000-0000000000d2', ['run']);

async function seedRepoWithGraph(
  db: Sql,
  repo: string,
  nodes: readonly GraphNodeInput[],
  edges: readonly GraphEdgeInput[]
): Promise<void> {
  await db`
    insert into repos (name, url, branches, enabled)
    values (${repo}, ${`https://github.com/example/${repo}.git`}, array['main'], true)
    on conflict (name) do nothing`;
  await db.begin(async (tx) => {
    await repositoryAsset(tx, repo, NOW);
    await storeGraph(tx, {
      repo,
      branch: 'main',
      commit: 'deadbeef1234',
      complete: true,
      nodes,
      edges,
      counts: { nodes: {}, edges: {}, not_read: {} },
      at: NOW,
    });
  });
}

describe('posture.fix_impact (real Postgres)', () => {
  it('returns an honest empty plan on an empty database and enforces read scope', () =>
    withRuntimeTestDb(async (app) => {
      await expectCode(invoke(ctxFor(app, RUN_ONLY), 'posture.fix_impact', {}), 'forbidden');

      const empty = postureFixImpactOutputSchema.parse(
        await invoke(ctxFor(app, READER), 'posture.fix_impact', {})
      );
      expect(empty.total_active_findings).toBe(0);
      expect(empty.total_attack_paths).toBe(0);
      expect(empty.total_weighted_risk).toBe(0);
      expect(empty.top_actions).toEqual([]);
      expect(empty.headline).toBe('No active findings require remediation right now.');
    }));

  it('ranks multi-repo chokepoints with attack chains, deduplicates broken paths, supports repo filter, and works via MCP', () =>
    withRuntimeTestDb(async (app, owner) => {
      const apiNodes: GraphNodeInput[] = [
        { natural: 'entry:anonymous', kind: 'entry', label: 'An anonymous visitor', attrs: {} },
        {
          natural: 'entry:compromised_dependency',
          kind: 'entry',
          label: 'A compromised dependency',
          attrs: {},
        },
        { natural: 'role:anon', kind: 'role', label: 'anon', attrs: {} },
        {
          natural: 'edge_function:billing-export',
          kind: 'edge_function',
          label: 'billing-export',
          attrs: {},
        },
        { natural: 'package:npm:tar', kind: 'package', label: 'npm:tar', attrs: {} },
        {
          natural: 'app:api-server',
          kind: 'app',
          label: 'api-server',
          attrs: { handles: ['payment'] },
          target: { value: 8, reason: 'production API runtime' },
        },
        {
          natural: 'table:public.invoices',
          kind: 'table',
          label: 'public.invoices',
          attrs: { rls: false },
          target: { value: 9, reason: 'holds billing records' },
        },
      ];
      const apiEdges: GraphEdgeInput[] = [
        {
          kind: 'may_call',
          from: 'entry:anonymous',
          to: 'edge_function:billing-export',
          strength: 1,
          inferred: false,
          evidence: { path: 'supabase/config.toml', line: 4, note: 'verify_jwt = false' },
          attrs: { verify_jwt: false, auth_call: false },
        },
        {
          kind: 'may_read',
          from: 'edge_function:billing-export',
          to: 'table:public.invoices',
          strength: 0.9,
          inferred: false,
          evidence: { path: 'supabase/functions/billing-export/index.ts', line: 12 },
          attrs: { as: 'service_role' },
        },
        {
          kind: 'used_by',
          from: 'package:npm:tar',
          to: 'app:api-server',
          strength: 1,
          inferred: false,
          evidence: { path: 'pnpm-lock.yaml', line: 10 },
          attrs: {},
        },
      ];

      await seedRepoWithGraph(app, 'northwind/api', apiNodes, apiEdges);
      await app.begin(async (tx) => {
        await repositoryAsset(tx, 'northwind/web', NOW);
        await repositoryAsset(tx, 'northwind/worker', NOW);

        // Shared dependency CVE across 3 repos (KEV on northwind/api!)
        await fileFinding(tx, NOW, {
          source: 'intel',
          rule_id: 'GHSA-tar-1001',
          asset_key: 'repo:northwind/api',
          severity: 'high',
          title: 'Arbitrary file write in tar',
          anchor: 'tar@7.5.1',
          ref: 'main',
          location: { path: 'pnpm-lock.yaml' },
          evidence: {
            ecosystem: 'npm',
            package: 'tar',
            package_version: '7.5.1',
            fixed_version: '7.5.7',
            kev: true,
          },
        });
        await fileFinding(tx, NOW, {
          source: 'intel',
          rule_id: 'GHSA-tar-1001',
          asset_key: 'repo:northwind/web',
          severity: 'high',
          title: 'Arbitrary file write in tar',
          anchor: 'tar@7.5.1',
          ref: 'main',
          location: { path: 'pnpm-lock.yaml' },
          evidence: {
            ecosystem: 'npm',
            package: 'tar',
            package_version: '7.5.1',
            fixed_version: '7.5.7',
          },
        });
        await fileFinding(tx, NOW, {
          source: 'intel',
          rule_id: 'GHSA-tar-1001',
          asset_key: 'repo:northwind/worker',
          severity: 'high',
          title: 'Arbitrary file write in tar',
          anchor: 'tar@7.5.1',
          ref: 'main',
          location: { path: 'pnpm-lock.yaml' },
          evidence: {
            ecosystem: 'npm',
            package: 'tar',
            package_version: '7.5.1',
            fixed_version: '7.5.7',
          },
        });

        // Route auth guard finding sitting on the billing-export attack chain
        await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'panoptes:supabase-verify-jwt-off',
          asset_key: 'repo:northwind/api',
          severity: 'high',
          title: 'Edge function billing-export disables verify_jwt',
          anchor: 'supabase/config.toml:4',
          ref: 'main',
          location: { path: 'supabase/config.toml', start_line: 4 },
          evidence: { function: 'billing-export' },
        });

        // Second finding on the same table target in the billing-export chain (overlapping path!)
        await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'panoptes:supabase-rls-off',
          asset_key: 'repo:northwind/api',
          severity: 'medium',
          title: 'Table public.invoices has row-level security disabled',
          anchor: 'supabase/migrations/001.sql:10',
          ref: 'main',
          location: { path: 'supabase/migrations/001.sql', start_line: 10 },
          evidence: { object: 'table:public.invoices' },
        });

        // Closed finding that MUST be excluded from active plan
        const closed = await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'opengrep:closed-issue',
          asset_key: 'repo:northwind/api',
          severity: 'critical',
          title: 'Already remediated issue',
          anchor: 'src/old.ts:1',
          ref: 'main',
        });
        await tx`update findings set status = 'fixed', resolved_at = ${NOW} where id = ${closed.filed.id}`;

        // Low-impact code finding on northwind/web
        await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'opengrep:weak-hash',
          asset_key: 'repo:northwind/web',
          severity: 'low',
          title: 'Weak MD5 hash helper',
          anchor: 'src/hash.ts:9',
          ref: 'main',
          location: { path: 'src/hash.ts', start_line: 9 },
        });

        await recomputeChains(tx, 'northwind/api', 'main', NOW, null);
      });

      // Verify at least one open chain was computed for northwind/api.
      const chainCount = await owner<{ n: number }[]>`
        select count(*)::int as n from chains where repo = 'northwind/api' and status = 'open'`;
      expect(chainCount[0]?.n ?? 0).toBeGreaterThanOrEqual(1);

      // Call via MCP tool name (`posture_fix_impact`) as read-scoped token.
      const fullPlan = postureFixImpactOutputSchema.parse(
        await invokeMcpTool(ctxFor(app, READER), 'posture_fix_impact', { limit: 10 })
      );

      expect(fullPlan.total_active_findings).toBe(6);
      expect(fullPlan.total_attack_paths).toBeGreaterThanOrEqual(2);
      expect(fullPlan.total_weighted_risk).toBeGreaterThan(0);
      expect(fullPlan.top_actions.length).toBe(4);

      // #1 should be the multi-repo KEV npm/tar upgrade (3 repos, KEV boost, breaks tar chain!)
      const tarAction = fullPlan.top_actions.find((a) => a.action_id === 'dep:npm:tar');
      expect(tarAction).toBeDefined();
      expect(tarAction?.rank).toBe(1);
      expect(tarAction?.kind).toBe('dependency_upgrade');
      expect(tarAction?.findings_resolved).toBe(3);
      expect(tarAction?.attack_paths_broken).toBeGreaterThanOrEqual(1);
      expect(tarAction?.kev_findings).toBe(1);
      expect(tarAction?.repos_affected.map((r) => r.text)).toEqual([
        'northwind/api',
        'northwind/web',
        'northwind/worker',
      ]);
      expect(tarAction?.title.untrusted).toBe(true);
      expect(tarAction?.title.text).toBe('Upgrade npm/tar to 7.5.7 across 3 repos');
      expect(tarAction?.fix_hint.untrusted).toBe(true);
      expect(tarAction?.fix_hint.text).toContain('pnpm up tar@7.5.7');
      expect(tarAction?.recipe_id).toBe('dep-upgrade-npm');

      // Overlapping findings on the billing-export -> public.invoices chain never double-count paths.
      const authActions = fullPlan.top_actions.filter((a) => a.kind === 'route_auth_guard');
      expect(authActions).toHaveLength(2);
      expect(authActions[0]?.attack_paths_broken).toBeGreaterThanOrEqual(1);
      expect(authActions[1]?.attack_paths_broken).toBe(0);

      // Total broken paths across actions never exceeds total_attack_paths and breaks all active paths.
      const sumBroken = fullPlan.top_actions.reduce((acc, a) => acc + a.attack_paths_broken, 0);
      expect(sumBroken).toBe(fullPlan.total_attack_paths);
      expect(fullPlan.top_actions.at(-1)?.cumulative_risk_reduction_pct).toBe(100);

      // Repo-scoped filter narrows cleanly to northwind/web (2 active findings, 0 chains).
      const webPlan = postureFixImpactOutputSchema.parse(
        await invoke(ctxFor(app, READER), 'posture.fix_impact', { repo: 'northwind/web', limit: 5 })
      );
      expect(webPlan.total_active_findings).toBe(2);
      expect(webPlan.total_attack_paths).toBe(0);
      expect(webPlan.top_actions).toHaveLength(2);
      expect(webPlan.top_actions[0]?.action_id).toBe('dep:npm:tar');
      expect(webPlan.top_actions[0]?.repos_affected.map((r) => r.text)).toEqual(['northwind/web']);
      expect(webPlan.top_actions[0]?.findings_resolved).toBe(1);
    }));
});
