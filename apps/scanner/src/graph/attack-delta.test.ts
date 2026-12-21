import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  inspectDocument,
  reportInput,
} from '../../../../packages/capabilities/src/intake-document.js';
import { parseCliArgs, runSarifGate } from '../../../../scripts/panoptes-sarif-gate.mjs';
import type { MigrationModel } from '../code/checks/migrations.js';
import { runChecks } from '../code/checks/platform.js';
import {
  TOXIC_COMBINATION_IDS,
  applyGraphPatch,
  attackDeltaToSarif,
  computeAttackPathDelta,
  computeAttackPathDeltaFromDiff,
  detectToxicCombinations,
  enumerateAttackPaths,
  extractGraphPatchFromDiff,
  fromPanoptesGraph,
  type AttackGraphEdge,
  type AttackSecurityGraph,
  type GraphPatch,
} from './attack-delta.js';
import { GRAPH_CORPUS_FILES, GRAPH_CORPUS_INVENTORY } from './corpus.js';
import { extractGraph } from './extract.js';

function baseIsolatedNorthwindGraph(): AttackSecurityGraph {
  return {
    nodes: [
      {
        id: 'entrypoint:internet',
        kind: 'entrypoint',
        label: 'Internet',
        attrs: { internetExposed: true, authRequired: false },
      },
      {
        id: 'service:svc-billing',
        kind: 'service',
        label: 'svc-billing',
        attrs: { internetExposed: false, authRequired: true, egressRestricted: true },
        source: { path: 'services/billing/server.ts', line: 12 },
      },
      {
        id: 'role:billing-admin',
        kind: 'role',
        label: 'billing-admin',
        attrs: { privilegeLevel: 'admin', mfaRequired: false },
        source: { path: 'infra/iam/billing.tf', line: 28 },
      },
      {
        id: 'datastore:prod-ledger-db',
        kind: 'datastore',
        label: 'prod-ledger-db',
        attrs: { sensitivity: 'critical', encryptionAtRest: true },
        source: { path: 'infra/db/ledger.tf', line: 5 },
      },
      {
        id: 'secret:prod-signing-key',
        kind: 'secret',
        label: 'prod-signing-key',
        attrs: { sensitivity: 'critical' },
        source: { path: 'infra/secrets/signing.tf', line: 9 },
      },
    ],
    edges: [
      {
        id: 'e:billing-role',
        from: 'service:svc-billing',
        to: 'role:billing-admin',
        kind: 'assumes_role',
        barrier: 'unauthenticated',
        source: { path: 'infra/iam/billing.tf', line: 34 },
      },
      {
        id: 'e:role-ledger',
        from: 'role:billing-admin',
        to: 'datastore:prod-ledger-db',
        kind: 'writes_data',
        barrier: 'unauthenticated',
        source: { path: 'infra/db/ledger.tf', line: 18 },
      },
      {
        id: 'e:role-signing',
        from: 'role:billing-admin',
        to: 'secret:prod-signing-key',
        kind: 'reads_secret',
        barrier: 'unauthenticated',
        source: { path: 'infra/secrets/signing.tf', line: 14 },
      },
    ],
  };
}

describe('Pre-Merge Attack-Path Delta Scanner (attack-delta)', () => {
  it('detects 0 -> 2 newly created attack paths, blocks PR, and renders exact ASCII chains', () => {
    const baseline = baseIsolatedNorthwindGraph();
    const patch: GraphPatch = {
      addNodes: [
        {
          id: 'route:ingress-export',
          kind: 'route',
          label: 'Ingress /api/export',
          attrs: { internetExposed: true, authRequired: false },
          source: { path: 'infra/k8s/billing-ingress.yaml', line: 19 },
        },
      ],
      addEdges: [
        {
          id: 'e:net-export',
          from: 'entrypoint:internet',
          to: 'route:ingress-export',
          kind: 'exposes',
          barrier: 'unauthenticated',
          source: { path: 'infra/k8s/billing-ingress.yaml', line: 22 },
        },
        {
          id: 'e:export-billing',
          from: 'route:ingress-export',
          to: 'service:svc-billing',
          kind: 'routes_to',
          barrier: 'unauthenticated',
          source: { path: 'infra/k8s/billing-ingress.yaml', line: 25 },
        },
      ],
    };

    const candidate = applyGraphPatch(baseline, patch);
    // Non-destructive patching guarantee
    expect(baseline.nodes).toHaveLength(5);
    expect(baseline.edges).toHaveLength(3);
    expect(candidate.nodes).toHaveLength(6);
    expect(candidate.edges).toHaveLength(5);

    const report = computeAttackPathDelta(baseline, candidate, {
      repository: 'northwind/billing-platform',
      pullRequest: '#412',
      baseRef: 'staging',
      headRef: 'feat/export-endpoint',
    });

    expect(report.verdict).toBe('block');
    expect(report.baselineStats.pathCount).toBe(0);
    expect(report.candidateStats.pathCount).toBe(2);
    expect(report.newPaths).toHaveLength(2);
    expect(report.blastRadiusDelta.baselineReachableCrownJewels).toBe(0);
    expect(report.blastRadiusDelta.candidateReachableCrownJewels).toBe(2);
    expect(report.blastRadiusDelta.newlyReachableCrownJewelCount).toBe(2);
    expect(report.blastRadiusDelta.newlyReachableCrownJewels).toEqual([
      'datastore:prod-ledger-db',
      'secret:prod-signing-key',
    ]);
    expect(report.blastRadiusDelta.netRiskDelta).toBeGreaterThan(100);

    for (const p of report.newPaths) {
      expect(p.pathId).toMatch(/^[0-9a-f]{64}$/);
      expect(p.hopCount).toBe(4);
      expect(p.totalBarrier).toBe(0);
      expect(['critical', 'high']).toContain(p.severity);
    }

    const ledgerPath = report.newPaths.find((p) => p.crownJewelId === 'datastore:prod-ledger-db');
    expect(ledgerPath?.asciiChain).toBe(
      'Internet -> [Ingress /api/export (no auth)] -> [svc-billing] -> [IAM: billing-admin] -> [Crown Jewel: prod-ledger-db]'
    );

    // Also caught by toxic combination #1 (public-unauth-to-crown-jewel)
    expect(
      report.newToxicCombinations.some((t) => t.ruleId === 'public-unauth-to-crown-jewel')
    ).toBe(true);

    // Markdown summary checks (pure ASCII, metrics table, ASCII chain)
    expect(report.markdownSummary).toContain('## Panoptes Pre-Merge Attack-Path Delta');
    expect(report.markdownSummary).toContain('`BLOCK`');
    expect(report.markdownSummary).toContain(
      'Internet -> [Ingress /api/export (no auth)] -> [svc-billing] -> [IAM: billing-admin] -> [Crown Jewel: prod-ledger-db]'
    );
    expect([...report.markdownSummary].every((ch) => ch.charCodeAt(0) <= 127)).toBe(true);
  });

  it('detects shortened paths when auth middleware is removed or a shortcut IAM edge is added', () => {
    const baseline: AttackSecurityGraph = {
      nodes: [
        {
          id: 'entrypoint:internet',
          kind: 'entrypoint',
          label: 'Internet',
          attrs: { internetExposed: true, authRequired: false },
        },
        {
          id: 'route:api-invoices',
          kind: 'route',
          label: 'Route /api/invoices',
          attrs: { internetExposed: true, authRequired: true, mfaRequired: true },
        },
        {
          id: 'service:invoice-svc',
          kind: 'service',
          label: 'invoice-svc',
          attrs: {},
        },
        {
          id: 'role:invoice-reader',
          kind: 'role',
          label: 'invoice-reader',
          attrs: { privilegeLevel: 'read' },
        },
        {
          id: 'datastore:invoices-db',
          kind: 'datastore',
          label: 'invoices-db',
          attrs: { sensitivity: 'critical' },
        },
      ],
      edges: [
        {
          id: 'e:1',
          from: 'entrypoint:internet',
          to: 'route:api-invoices',
          kind: 'exposes',
          barrier: 'least_privilege_mfa',
        },
        {
          id: 'e:2',
          from: 'route:api-invoices',
          to: 'service:invoice-svc',
          kind: 'routes_to',
          barrier: 'authenticated',
        },
        {
          id: 'e:3',
          from: 'service:invoice-svc',
          to: 'role:invoice-reader',
          kind: 'assumes_role',
          barrier: 'unauthenticated',
        },
        {
          id: 'e:4',
          from: 'role:invoice-reader',
          to: 'datastore:invoices-db',
          kind: 'reads_data',
          barrier: 'unauthenticated',
        },
      ],
    };

    // Case A: Remove auth barrier on existing path (same hops, barrier drops 5 -> 0)
    const noAuthCandidate = applyGraphPatch(baseline, {
      updateNodes: [
        {
          id: 'route:api-invoices',
          attrs: { authRequired: false, mfaRequired: false },
        },
      ],
      addEdges: [
        {
          id: 'e:1',
          from: 'entrypoint:internet',
          to: 'route:api-invoices',
          kind: 'exposes',
          barrier: 'unauthenticated',
        },
        {
          id: 'e:2',
          from: 'route:api-invoices',
          to: 'service:invoice-svc',
          kind: 'routes_to',
          barrier: 'unauthenticated',
        },
      ],
    });

    const noAuthReport = computeAttackPathDelta(baseline, noAuthCandidate);
    expect(noAuthReport.verdict).toBe('block');
    expect(noAuthReport.shortenedPaths).toHaveLength(1);
    expect(noAuthReport.shortenedPaths[0]?.baselineBarrier).toBe(5);
    expect(noAuthReport.shortenedPaths[0]?.candidateBarrier).toBe(0);
    expect(noAuthReport.shortenedPaths[0]?.riskDelta).toBeGreaterThan(0);

    // Case B: Add a direct shortcut trust edge (4 hops -> 2 hops)
    const shortcutCandidate = applyGraphPatch(baseline, {
      addEdges: [
        {
          id: 'e:shortcut',
          from: 'route:api-invoices',
          to: 'datastore:invoices-db',
          kind: 'reads_data',
          barrier: 'authenticated',
        },
      ],
    });
    const shortcutReport = computeAttackPathDelta(baseline, shortcutCandidate);
    expect(shortcutReport.shortenedPaths).toHaveLength(1);
    expect(shortcutReport.shortenedPaths[0]?.baselineHops).toBe(4);
    expect(shortcutReport.shortenedPaths[0]?.candidateHops).toBe(2);
    expect(shortcutReport.removedPaths).toHaveLength(0);
  });

  it('detects elevated paths when a reachable high-EPSS CVE or admin privilege is added', () => {
    const baseline: AttackSecurityGraph = {
      nodes: [
        {
          id: 'entrypoint:internet',
          kind: 'entrypoint',
          label: 'Internet',
          attrs: { internetExposed: true, authRequired: true },
        },
        {
          id: 'service:portal',
          kind: 'service',
          label: 'portal',
          attrs: { authRequired: true, reachableCveEpss: 0.0, privilegeLevel: 'read' },
        },
        {
          id: 'datastore:accounts-db',
          kind: 'datastore',
          label: 'accounts-db',
          attrs: { sensitivity: 'high', encryptionAtRest: true },
        },
      ],
      edges: [
        {
          id: 'e:gw',
          from: 'entrypoint:internet',
          to: 'service:portal',
          kind: 'exposes',
          barrier: 'authenticated',
        },
        {
          id: 'e:db',
          from: 'service:portal',
          to: 'datastore:accounts-db',
          kind: 'reads_data',
          barrier: 'authenticated',
        },
      ],
    };

    const candidate = applyGraphPatch(baseline, {
      updateNodes: [
        {
          id: 'service:portal',
          attrs: { reachableCveEpss: 0.94, kev: true, privilegeLevel: 'admin' },
        },
      ],
    });

    const report = computeAttackPathDelta(baseline, candidate);
    expect(report.elevatedPaths).toHaveLength(1);
    expect(report.elevatedPaths[0]?.riskDelta).toBeGreaterThanOrEqual(15);
    expect(report.blastRadiusDelta.netRiskDelta).toBeGreaterThanOrEqual(15);
    expect(report.newPaths).toHaveLength(0);
    expect(report.shortenedPaths).toHaveLength(0);
  });

  it('awards positive security credit (verdict: improved) when paths are removed or hardened', () => {
    const vulnerable: AttackSecurityGraph = {
      nodes: [
        {
          id: 'entrypoint:internet',
          kind: 'entrypoint',
          label: 'Internet',
          attrs: { internetExposed: true, authRequired: false },
        },
        {
          id: 'route:debug-dump',
          kind: 'route',
          label: 'Route /debug/dump',
          attrs: { internetExposed: true, authRequired: false },
        },
        {
          id: 'secret:db-root-creds',
          kind: 'secret',
          label: 'db-root-creds',
          attrs: { sensitivity: 'critical' },
        },
      ],
      edges: [
        {
          id: 'e:1',
          from: 'entrypoint:internet',
          to: 'route:debug-dump',
          kind: 'exposes',
          barrier: 'unauthenticated',
        },
        {
          id: 'e:2',
          from: 'route:debug-dump',
          to: 'secret:db-root-creds',
          kind: 'reads_secret',
          barrier: 'unauthenticated',
        },
      ],
    };

    // Case 1: Remove route completely
    const removedCand = applyGraphPatch(vulnerable, {
      removeNodes: ['route:debug-dump'],
    });
    const removedReport = computeAttackPathDelta(vulnerable, removedCand);
    expect(removedReport.verdict).toBe('improved');
    expect(removedReport.removedPaths).toHaveLength(1);
    expect(removedReport.resolvedToxicCombinations.length).toBeGreaterThanOrEqual(1);
    expect(removedReport.blastRadiusDelta.newlyProtectedCrownJewels).toEqual([
      'secret:db-root-creds',
    ]);
    expect(removedReport.blastRadiusDelta.netRiskDelta).toBeLessThan(0);
    expect(removedReport.markdownSummary).toContain('Positive Security Credit');

    // Case 2: Harden existing path by adding auth + MFA barriers
    const hardenedCand = applyGraphPatch(vulnerable, {
      updateNodes: [{ id: 'route:debug-dump', attrs: { authRequired: true, mfaRequired: true } }],
      addEdges: [
        {
          id: 'e:1',
          from: 'entrypoint:internet',
          to: 'route:debug-dump',
          kind: 'exposes',
          barrier: 'least_privilege_mfa',
        },
      ],
    });
    const hardenedReport = computeAttackPathDelta(vulnerable, hardenedCand);
    expect(hardenedReport.verdict).toBe('improved');
    expect(hardenedReport.hardenedPaths).toHaveLength(1);
    expect(hardenedReport.hardenedPaths[0]?.candidateBarrier).toBe(3);
    expect(
      hardenedReport.resolvedToxicCombinations.some(
        (t) => t.ruleId === 'public-unauth-to-crown-jewel'
      )
    ).toBe(true);
  });

  it('returns verdict pass with 0 delta for benign unrelated refactors', () => {
    const baseline = baseIsolatedNorthwindGraph();
    const candidate = applyGraphPatch(baseline, {
      addNodes: [
        {
          id: 'service:docs-renderer',
          kind: 'service',
          label: 'docs-renderer',
          attrs: { internetExposed: false, authRequired: true },
        },
      ],
    });
    const report = computeAttackPathDelta(baseline, candidate);
    expect(report.verdict).toBe('pass');
    expect(report.newPaths).toHaveLength(0);
    expect(report.shortenedPaths).toHaveLength(0);
    expect(report.elevatedPaths).toHaveLength(0);
    expect(report.removedPaths).toHaveLength(0);
    expect(report.hardenedPaths).toHaveLength(0);
    expect(report.newToxicCombinations).toHaveLength(0);
    expect(report.blastRadiusDelta.netRiskDelta).toBe(0);
  });

  describe('all 7 multi-layer toxic combinations', () => {
    const emptyGraph: AttackSecurityGraph = { nodes: [], edges: [] };

    it('1. public-unauth-to-crown-jewel', () => {
      const g: AttackSecurityGraph = {
        nodes: [
          {
            id: 'entry:net',
            kind: 'entrypoint',
            label: 'Internet',
            attrs: { internetExposed: true, authRequired: false },
          },
          {
            id: 'secret:prod-jwt',
            kind: 'secret',
            label: 'prod-jwt-signing',
            attrs: { sensitivity: 'critical' },
          },
        ],
        edges: [
          {
            from: 'entry:net',
            to: 'secret:prod-jwt',
            kind: 'reads_secret',
            barrier: 'unauthenticated',
          },
        ],
      };
      const report = computeAttackPathDelta(emptyGraph, g);
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'public-unauth-to-crown-jewel'
      );
    });

    it('2. exposed-kev-with-privileged-identity', () => {
      const g: AttackSecurityGraph = {
        nodes: [
          {
            id: 'entry:net',
            kind: 'entrypoint',
            label: 'Internet',
            attrs: { internetExposed: true },
          },
          {
            id: 'svc:edge-api',
            kind: 'service',
            label: 'edge-api',
            attrs: { internetExposed: true },
          },
          {
            id: 'pkg:acme-parser',
            kind: 'package',
            label: 'acme-parser@1.0.0',
            attrs: { reachableCveEpss: 0.93, kev: true },
          },
          {
            id: 'role:cluster-admin',
            kind: 'role',
            label: 'K8s cluster-admin',
            attrs: { privilegeLevel: 'cluster_admin', clusterAdmin: true },
          },
        ],
        edges: [
          { from: 'entry:net', to: 'svc:edge-api', kind: 'exposes', barrier: 'authenticated' },
          { from: 'svc:edge-api', to: 'pkg:acme-parser', kind: 'depends_on' },
          { from: 'svc:edge-api', to: 'role:cluster-admin', kind: 'assumes_role' },
        ],
      };
      const report = computeAttackPathDelta(emptyGraph, g);
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'exposed-kev-with-privileged-identity'
      );
    });

    it('3. public-storage-sensitive-data', () => {
      const g: AttackSecurityGraph = {
        nodes: [
          {
            id: 'bucket:northwind-customer-backups',
            kind: 'bucket',
            label: 'northwind-customer-backups',
            attrs: {
              publicAccess: true,
              internetExposed: true,
              sensitivity: 'critical',
              encryptionAtRest: false,
            },
          },
        ],
        edges: [],
      };
      const report = computeAttackPathDelta(emptyGraph, g);
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'public-storage-sensitive-data'
      );
    });

    it('4. ci-untrusted-trigger-to-prod-secret', () => {
      const g: AttackSecurityGraph = {
        nodes: [
          {
            id: 'entry:pr-target',
            kind: 'entrypoint',
            label: 'PR Trigger (pull_request_target)',
            attrs: { ciUntrustedTrigger: true, trigger: 'pull_request_target' },
          },
          {
            id: 'svc:wf-preview',
            kind: 'service',
            label: 'Workflow preview.yml',
            attrs: { ciUntrustedTrigger: true },
          },
          {
            id: 'secret:prod-deploy',
            kind: 'secret',
            label: 'PROD_DEPLOY_TOKEN',
            attrs: { sensitivity: 'critical', environment: 'production' },
          },
        ],
        edges: [
          { from: 'entry:pr-target', to: 'svc:wf-preview', kind: 'exposes' },
          { from: 'svc:wf-preview', to: 'secret:prod-deploy', kind: 'reads_secret' },
        ],
      };
      const report = computeAttackPathDelta(emptyGraph, g);
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'ci-untrusted-trigger-to-prod-secret'
      );
    });

    it('5. cross-tenant-wildcard-trust', () => {
      const g: AttackSecurityGraph = {
        nodes: [
          {
            id: 'entry:any-aws',
            kind: 'entrypoint',
            label: 'Any AWS Account (*)',
            attrs: { internetExposed: true, wildcardPrincipal: true },
          },
          {
            id: 'role:prod-assume',
            kind: 'role',
            label: 'prod-cross-account-role',
            attrs: { privilegeLevel: 'admin', wildcardPrincipal: true },
          },
        ],
        edges: [
          {
            from: 'entry:any-aws',
            to: 'role:prod-assume',
            kind: 'cross_account_trust',
            barrier: 'unauthenticated',
            attrs: { wildcardPrincipal: true, principal: '*' },
          },
        ],
      };
      const report = computeAttackPathDelta(emptyGraph, g);
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'cross-tenant-wildcard-trust'
      );
    });

    it('6. lateral-container-escape-to-host-secrets', () => {
      const g: AttackSecurityGraph = {
        nodes: [
          {
            id: 'svc:debug-pod',
            kind: 'service',
            label: 'debug-pod',
            attrs: { privileged: true, hostNetwork: true },
          },
          {
            id: 'host:worker-node-01',
            kind: 'host',
            label: 'worker-node-01',
            attrs: { privilegeLevel: 'root' },
          },
          {
            id: 'secret:kubelet-sa-token',
            kind: 'secret',
            label: 'kubelet-cluster-secrets',
            attrs: { sensitivity: 'critical' },
          },
        ],
        edges: [
          { from: 'svc:debug-pod', to: 'host:worker-node-01', kind: 'can_exec' },
          { from: 'host:worker-node-01', to: 'secret:kubelet-sa-token', kind: 'reads_secret' },
        ],
      };
      const report = computeAttackPathDelta(emptyGraph, g);
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'lateral-container-escape-to-host-secrets'
      );
    });

    it('7. cors-wildcard-with-credentials-on-auth-route', () => {
      const g: AttackSecurityGraph = {
        nodes: [
          {
            id: 'route:api-account',
            kind: 'route',
            label: 'Route /api/account',
            attrs: {
              internetExposed: true,
              authRequired: true,
              corsWildcard: true,
              corsAllowCredentials: true,
              usesCredentials: true,
            },
          },
        ],
        edges: [],
      };
      const report = computeAttackPathDelta(emptyGraph, g);
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'cors-wildcard-with-credentials-on-auth-route'
      );
    });

    it('covers all 7 cataloged toxic combination IDs with zero duplicates', () => {
      expect(TOXIC_COMBINATION_IDS).toHaveLength(7);
      expect(new Set(TOXIC_COMBINATION_IDS).size).toBe(7);
    });

    it('emits zero toxic combinations for a properly hardened multi-layer architecture', () => {
      const hardened: AttackSecurityGraph = {
        nodes: [
          {
            id: 'entry:net',
            kind: 'entrypoint',
            label: 'Internet',
            attrs: { internetExposed: true, authRequired: true, mfaRequired: true },
          },
          {
            id: 'route:api-secure',
            kind: 'route',
            label: 'Route /api/secure',
            attrs: {
              internetExposed: true,
              authRequired: true,
              mfaRequired: true,
              corsWildcard: false,
              corsAllowCredentials: true,
            },
          },
          {
            id: 'svc:worker',
            kind: 'service',
            label: 'worker',
            attrs: { privileged: false, hostNetwork: false, egressRestricted: true },
          },
          {
            id: 'pkg:clean-lib',
            kind: 'package',
            label: 'clean-lib@2.1.0',
            attrs: { reachableCveEpss: 0.01, kev: false },
          },
          {
            id: 'role:readonly-viewer',
            kind: 'role',
            label: 'readonly-viewer',
            attrs: { privilegeLevel: 'read', wildcardPrincipal: false, mfaRequired: true },
          },
          {
            id: 'bucket:encrypted-private',
            kind: 'bucket',
            label: 'encrypted-private',
            attrs: {
              publicAccess: false,
              internetExposed: false,
              sensitivity: 'critical',
              encryptionAtRest: true,
            },
          },
          {
            id: 'svc:ci-pr',
            kind: 'service',
            label: 'Workflow pr.yml',
            attrs: { ciUntrustedTrigger: false, trigger: 'pull_request' },
          },
        ],
        edges: [
          {
            from: 'entry:net',
            to: 'route:api-secure',
            kind: 'exposes',
            barrier: 'least_privilege_mfa',
          },
          {
            from: 'route:api-secure',
            to: 'svc:worker',
            kind: 'routes_to',
            barrier: 'authenticated',
          },
          { from: 'svc:worker', to: 'pkg:clean-lib', kind: 'depends_on' },
          {
            from: 'svc:worker',
            to: 'role:readonly-viewer',
            kind: 'assumes_role',
            barrier: 'least_privilege_mfa',
          },
          {
            from: 'role:readonly-viewer',
            to: 'bucket:encrypted-private',
            kind: 'reads_data',
            barrier: 'authenticated',
          },
        ],
      };

      expect(detectToxicCombinations(hardened)).toEqual([]);
    });
  });

  describe('IaC / code / config diff-to-graph-patch extraction', () => {
    it('extracts Terraform public S3, 0.0.0.0/0 SG, RDS, and IAM wildcard diffs', () => {
      const unifiedDiff = [
        'diff --git a/infra/storage.tf b/infra/storage.tf',
        'new file mode 100644',
        '--- /dev/null',
        '+++ b/infra/storage.tf',
        '@@ -0,0 +1,12 @@',
        '+resource "aws_s3_bucket_acl" "billing_exports" {',
        '+  bucket = "northwind-billing-exports"',
        '+  acl    = "public-read"',
        '+}',
        '+resource "aws_security_group" "api_sg" {',
        '+  ingress {',
        '+    cidr_blocks = ["0.0.0.0/0"]',
        '+  }',
        '+}',
        '+resource "aws_db_instance" "prod_ledger" {',
        '+  publicly_accessible = true',
        '+  storage_encrypted   = false',
        '+}',
      ].join('\n');

      const { extracted, report } = computeAttackPathDeltaFromDiff(
        { nodes: [], edges: [] },
        unifiedDiff
      );

      expect(extracted.parsersTriggered).toContain('terraform');
      expect(report.verdict).toBe('block');
      expect(report.newPaths.length).toBeGreaterThanOrEqual(2);
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'public-storage-sensitive-data'
      );
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'public-unauth-to-crown-jewel'
      );
    });

    it('extracts Kubernetes ClusterRoleBinding, Ingress, LoadBalancer, and privileged/hostNetwork diffs', () => {
      const files = [
        {
          path: 'k8s/admin-binding.yaml',
          content: [
            'apiVersion: rbac.authorization.k8s.io/v1',
            'kind: ClusterRoleBinding',
            'metadata:',
            '  name: open-admin',
            'subjects:',
            '  - kind: Group',
            '    name: system:unauthenticated',
            'roleRef:',
            '  kind: ClusterRole',
            '  name: cluster-admin',
          ].join('\n'),
        },
        {
          path: 'k8s/worker-deploy.yaml',
          content: [
            'apiVersion: apps/v1',
            'kind: Deployment',
            'metadata:',
            '  name: log-shipper',
            'spec:',
            '  template:',
            '    spec:',
            '      hostNetwork: true',
            '      containers:',
            '        - name: shipper',
            '          securityContext:',
            '            privileged: true',
          ].join('\n'),
        },
        {
          path: 'k8s/api-ingress.yaml',
          content: [
            'apiVersion: networking.k8s.io/v1',
            'kind: Ingress',
            'metadata:',
            '  name: billing-ingress',
            'spec:',
            '  rules:',
            '    - http:',
            '        paths:',
            '          - path: /api/export',
            '            backend:',
            '              service:',
            '                name: svc-billing',
          ].join('\n'),
        },
      ];

      const { extracted, report } = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, files);
      expect(extracted.parsersTriggered).toContain('kubernetes');
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'lateral-container-escape-to-host-secrets'
      );
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'public-unauth-to-crown-jewel'
      );
    });

    it('extracts Docker Compose public port, privileged mode, and secret mounts', () => {
      const composeDiff = [
        'diff --git a/docker-compose.yml b/docker-compose.yml',
        '--- a/docker-compose.yml',
        '+++ b/docker-compose.yml',
        '@@ -10,0 +11,7 @@',
        '+    ports:',
        '+      - "0.0.0.0:8080:8080"',
        '+    privileged: true',
        '+    volumes:',
        '+      - /var/run/docker.sock:/var/run/docker.sock',
        '+    secrets:',
        '+      - prod_db_secret',
      ].join('\n');

      const { extracted, report } = computeAttackPathDeltaFromDiff(
        { nodes: [], edges: [] },
        composeDiff
      );
      expect(extracted.parsersTriggered).toContain('docker-compose');
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'lateral-container-escape-to-host-secrets'
      );
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'public-unauth-to-crown-jewel'
      );
    });

    it('extracts GitHub Actions pull_request_target + write-all + OIDC + prod secrets', () => {
      const wfContent = [
        'name: PR Preview',
        'on:',
        '  pull_request_target:',
        'permissions: write-all',
        'jobs:',
        '  preview:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: aws-actions/configure-aws-credentials@0000000000000000000000000000000000000000',
        '      - run: ./deploy.sh',
        '        env:',
        '          PROD_SIGNING_TOKEN: ${{ secrets.PROD_SIGNING_TOKEN }}',
      ].join('\n');

      const { extracted, report } = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, [
        { path: '.github/workflows/preview.yml', content: wfContent },
      ]);

      expect(extracted.parsersTriggered).toContain('github-actions');
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'ci-untrusted-trigger-to-prod-secret'
      );
      expect(report.newPaths.length).toBeGreaterThanOrEqual(1);
    });

    it('extracts IAM JSON wildcard Allow + Principal "*" policies', () => {
      const iamPolicy = JSON.stringify(
        {
          Version: '2012-10-17',
          Statement: [
            {
              Effect: 'Allow',
              Principal: '*',
              Action: '*',
              Resource: '*',
            },
          ],
        },
        null,
        2
      );

      const { extracted, report } = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, [
        { path: 'infra/iam/trust-policy.json', content: iamPolicy },
      ]);

      expect(extracted.parsersTriggered).toContain('iam-json');
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'cross-tenant-wildcard-trust'
      );
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'public-unauth-to-crown-jewel'
      );
    });

    it('extracts Nginx/Netlify CORS wildcard + credentials and Supabase RLS / verify_jwt diffs', () => {
      const files = [
        {
          path: 'infra/nginx.conf',
          content: [
            'location /api/admin {',
            '  add_header Access-Control-Allow-Origin *;',
            '  add_header Access-Control-Allow-Credentials true;',
            '}',
          ].join('\n'),
        },
        {
          path: 'supabase/config.toml',
          content: ['[functions.export-billing]', 'verify_jwt = false'].join('\n'),
        },
        {
          path: 'supabase/migrations/20261219000000_open_billing.sql',
          content: [
            'CREATE POLICY open_billing ON public.billing_accounts',
            '  FOR SELECT TO anon USING (true);',
          ].join('\n'),
        },
      ];

      const { extracted, report } = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, files);
      expect(extracted.parsersTriggered).toEqual(
        expect.arrayContaining(['cors-ingress', 'supabase'])
      );
      expect(report.verdict).toBe('block');
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'cors-wildcard-with-credentials-on-auth-route'
      );
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'public-storage-sensitive-data'
      );
      expect(report.newToxicCombinations.map((t) => t.ruleId)).toContain(
        'public-unauth-to-crown-jewel'
      );
    });

    it('extracts explicit GraphPatch directly without diff parsing', () => {
      const extracted = extractGraphPatchFromDiff({
        addNodes: [
          {
            id: 'secret:explicit',
            kind: 'secret',
            label: 'explicit-secret',
            attrs: { sensitivity: 'critical' },
          },
        ],
      });
      expect(extracted.parsersTriggered).toEqual(['explicit']);
      expect(extracted.patch.addNodes).toHaveLength(1);
    });

    it('detects security hardening diffs (Terraform public access block & Supabase verify_jwt=true) as improved', () => {
      const baseline: AttackSecurityGraph = {
        nodes: [
          {
            id: 'entrypoint:internet',
            kind: 'entrypoint',
            label: 'Internet',
            attrs: { internetExposed: true, authRequired: false },
          },
          {
            id: 'bucket:northwind-ledger',
            kind: 'bucket',
            label: 'Bucket northwind-ledger',
            attrs: { publicAccess: true, internetExposed: true, sensitivity: 'critical' },
          },
        ],
        edges: [
          {
            id: 'edge:tf-public-bucket:northwind-ledger',
            from: 'entrypoint:internet',
            to: 'bucket:northwind-ledger',
            kind: 'reads_data',
            barrier: 'unauthenticated',
          },
        ],
      };

      const hardeningDiff = [
        'diff --git a/infra/bucket.tf b/infra/bucket.tf',
        '--- a/infra/bucket.tf',
        '+++ b/infra/bucket.tf',
        '@@ -1,4 +1,4 @@',
        ' resource "aws_s3_bucket_public_access_block" "ledger" {',
        '   bucket = "northwind-ledger"',
        '-  block_public_acls = false',
        '+  block_public_acls = true',
        ' }',
      ].join('\n');

      const { report } = computeAttackPathDeltaFromDiff(baseline, hardeningDiff);
      expect(report.verdict).toBe('improved');
      expect(report.removedPaths).toHaveLength(1);
      expect(report.resolvedToxicCombinations.map((t) => t.ruleId)).toContain(
        'public-storage-sensitive-data'
      );
    });
  });

  it('guarantees bounded termination, cycle freedom, and determinism on dense cyclic graphs', () => {
    // Build a dense 12-node directed clique with self-loops between entrypoint and crown jewel
    const nodes: AttackSecurityGraph['nodes'] = [
      {
        id: 'entrypoint:internet',
        kind: 'entrypoint',
        label: 'Internet',
        attrs: { internetExposed: true, authRequired: false },
      },
      ...Array.from({ length: 12 }, (_, idx) => ({
        id: `service:mesh-${String(idx).padStart(2, '0')}`,
        kind: 'service' as const,
        label: `mesh-${idx}`,
        attrs: {},
      })),
      {
        id: 'crown_jewel:core-vault',
        kind: 'crown_jewel',
        label: 'core-vault',
        attrs: { sensitivity: 'critical' },
      },
    ];
    const edges: AttackGraphEdge[] = [];
    for (let i = 0; i < 12; i += 1) {
      const src = `service:mesh-${String(i).padStart(2, '0')}`;
      if (i < 3) {
        edges.push({
          from: 'entrypoint:internet',
          to: src,
          kind: 'exposes',
          barrier: 'unauthenticated',
        });
      }
      if (i >= 9) {
        edges.push({
          from: src,
          to: 'crown_jewel:core-vault',
          kind: 'reads_secret',
          barrier: 'unauthenticated',
        });
      }
      for (let j = 0; j < 12; j += 1) {
        const dst = `service:mesh-${String(j).padStart(2, '0')}`;
        // Include self-loops and bidirectional cycles
        edges.push({ from: src, to: dst, kind: 'routes_to', barrier: 'unauthenticated' });
      }
    }

    const graphA: AttackSecurityGraph = { nodes, edges };
    const graphB: AttackSecurityGraph = {
      nodes: [...nodes].reverse(),
      edges: [...edges].reverse(),
    };

    const start = Date.now();
    const resA = enumerateAttackPaths(graphA, {
      maxDepth: 6,
      maxPaths: 50,
      maxPathsPerPair: 5,
      maxVisitedStates: 5_000,
    });
    const elapsedMs = Date.now() - start;
    const resB = enumerateAttackPaths(graphB, {
      maxDepth: 6,
      maxPaths: 50,
      maxPathsPerPair: 5,
      maxVisitedStates: 5_000,
    });

    expect(elapsedMs).toBeLessThan(2_000);
    expect(resA.paths.length).toBeGreaterThan(0);
    expect(resA.paths.length).toBeLessThanOrEqual(5); // capped by maxPathsPerPair for single (entry, jewel) pair
    expect(resA.statesExpanded).toBeLessThanOrEqual(5_000);

    // Every path must be strictly simple (zero repeated nodes) and deterministic across shuffled input
    for (const p of resA.paths) {
      expect(new Set(p.nodeIds).size).toBe(p.nodeIds.length);
      expect(p.hopCount).toBeLessThanOrEqual(6);
    }
    expect(resA.paths.map((p) => p.pathId)).toEqual(resB.paths.map((p) => p.pathId));
  });

  it('bridges Panoptes native extracted repository graphs seamlessly via fromPanoptesGraph', async () => {
    const paths = Object.keys(GRAPH_CORPUS_FILES);
    const read = (file: string): Promise<string | undefined> =>
      Promise.resolve(GRAPH_CORPUS_FILES[file]);
    const models: MigrationModel[] = [];
    await runChecks({ paths, read, models });
    const nativeGraph = await extractGraph({
      paths,
      read,
      models,
      inventory: GRAPH_CORPUS_INVENTORY,
      domains: ['example.org'],
    });

    const converted = fromPanoptesGraph(nativeGraph.nodes, nativeGraph.edges);
    expect(converted.nodes.length).toBeGreaterThan(5);
    expect(converted.edges.length).toBeGreaterThan(5);

    const enumerated = enumerateAttackPaths(converted);
    expect(enumerated.paths.length).toBeGreaterThan(0);

    const toxics = detectToxicCombinations(converted, enumerated);
    expect(toxics.some((t) => t.ruleId === 'public-unauth-to-crown-jewel')).toBe(true);
    expect(toxics.some((t) => t.ruleId === 'ci-untrusted-trigger-to-prod-secret')).toBe(true);
  });

  it('emits valid SARIF 2.1.0 accepted by Panoptes inspectDocument and gates PRs via panoptes-sarif-gate.mjs', async () => {
    const baseline = baseIsolatedNorthwindGraph();
    const candidate = applyGraphPatch(baseline, {
      addNodes: [
        {
          id: 'route:ingress-export',
          kind: 'route',
          label: 'Ingress /api/export',
          attrs: { internetExposed: true, authRequired: false },
          source: { path: 'infra/k8s/billing-ingress.yaml', line: 19 },
        },
      ],
      addEdges: [
        {
          id: 'e:net-export',
          from: 'entrypoint:internet',
          to: 'route:ingress-export',
          kind: 'exposes',
          barrier: 'unauthenticated',
          source: { path: 'infra/k8s/billing-ingress.yaml', line: 22 },
        },
        {
          id: 'e:export-billing',
          from: 'route:ingress-export',
          to: 'service:svc-billing',
          kind: 'routes_to',
          barrier: 'unauthenticated',
          source: { path: 'infra/k8s/billing-ingress.yaml', line: 25 },
        },
      ],
    });

    const report = computeAttackPathDelta(baseline, candidate);
    const sarif = attackDeltaToSarif(report);

    expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1);
    const run = sarif.runs[0]!;
    expect(run.results.length).toBeGreaterThanOrEqual(3); // 2 new paths + toxic combo(s)
    expect(run.tool.driver.rules.length).toBeGreaterThanOrEqual(2);
    expect(run.invocations[0]?.properties.verdict).toBe('block');
    expect(run.invocations[0]?.properties.newPathCount).toBe(2);

    // Every result has valid ruleIndex, codeFlows (on paths), relative URI, and SHA-256 fingerprint
    for (const res of run.results) {
      expect(run.tool.driver.rules[res.ruleIndex]?.id).toBe(res.ruleId);
      expect(res.partialFingerprints.primaryLocationLineHash).toMatch(/^[0-9a-f]{64}$/);
      const uri = res.locations[0]?.physicalLocation.artifactLocation.uri ?? '';
      expect(uri.startsWith('/')).toBe(false);
      expect(uri.includes('..')).toBe(false);
    }

    // Verify end-to-end against Panoptes's real SARIF intake parser
    const inspected = inspectDocument(
      reportInput.parse({
        repository: 'northwind/billing-platform',
        workspace: '.',
        branch: 'feat/export-endpoint',
        commit_sha: 'b'.repeat(40),
        report: JSON.stringify(sarif),
      })
    );
    expect(inspected.summary.format).toBe('sarif');
    expect(inspected.summary.count).toBe(run.results.length);
    expect(inspected.summary.skipped).toBe(0);

    // End-to-end verification with scripts/panoptes-sarif-gate.mjs
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-attack-delta-gate-'));
    try {
      const deltaPath = join(dir, 'attack-delta.json');
      const sarifPath = join(dir, 'gate.sarif');
      const summaryPath = join(dir, 'summary.json');
      const stepSummaryPath = join(dir, 'step-summary.md');
      const prCommentPath = join(dir, 'pr-comment.md');
      writeFileSync(deltaPath, JSON.stringify(report, null, 2), 'utf8');

      // 1. Enforcing mode: --fail-on-new-attack-paths MUST block even with --fail-on none
      const blockingOpts = parseCliArgs([
        '--attack-delta',
        deltaPath,
        '--fail-on',
        'none',
        '--fail-on-new-attack-paths',
        '--fail-on-toxic-combinations',
        '--output',
        sarifPath,
        '--summary-json',
        summaryPath,
        '--pr-comment-out',
        prCommentPath,
        '--github-step-summary',
      ]);
      const blockingRes = await runSarifGate(blockingOpts, {
        GITHUB_STEP_SUMMARY: stepSummaryPath,
      });

      expect(blockingRes.gate.passed).toBe(false);
      expect(blockingRes.gate.exitCode).toBe(1);
      expect(blockingRes.summary.gateResult).toBe('fail');
      expect(blockingRes.summary.attackDelta.status).toBe('executed');
      expect(blockingRes.summary.attackDelta.verdict).toBe('block');
      expect(blockingRes.summary.attackDelta.newPathCount).toBe(2);
      expect(blockingRes.summary.attackDelta.newToxicCombinationCount).toBeGreaterThanOrEqual(1);
      expect(blockingRes.table).toContain('Pre-Merge Attack-Path Delta');

      const stepMd = readFileSync(stepSummaryPath, 'utf8');
      const prMd = readFileSync(prCommentPath, 'utf8');
      expect(stepMd).toContain('### Pre-Merge Attack-Path Delta');
      expect(stepMd).toContain('Newly reachable crown jewels | 2');
      expect(stepMd).toContain('Ingress /api/export');
      expect(prMd).toContain('New Multi-Layer Toxic Combinations');

      // 2. Severity gate alignment: --fail-on high evaluates attack-delta critical/high findings
      const severityOpts = parseCliArgs([
        '--attack-delta',
        deltaPath,
        '--fail-on',
        'high',
        '--output',
        sarifPath,
      ]);
      const severityRes = await runSarifGate(severityOpts, {});
      expect(severityRes.gate.passed).toBe(false);
      expect(severityRes.gate.exitCode).toBe(1);
      expect(severityRes.sarif.runs[0]?.results.length).toBeGreaterThanOrEqual(3);

      // 3. Pure advisory mode (--fail-on none without --fail-on-new-attack-paths): passes while emitting SARIF
      const advisoryOpts = parseCliArgs([
        '--attack-delta',
        deltaPath,
        '--fail-on',
        'none',
        '--output',
        sarifPath,
      ]);
      const advisoryRes = await runSarifGate(advisoryOpts, {});
      expect(advisoryRes.gate.passed).toBe(true);
      expect(advisoryRes.gate.exitCode).toBe(0);
      expect(advisoryRes.sarif.runs[0]?.results.length).toBeGreaterThanOrEqual(3);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  describe('P0/P1/P2 audit regressions: Panoptes unification, semantics, enumeration, monotonicity & diff parsers', () => {
    async function buildCorpusBaselineGraph(): Promise<AttackSecurityGraph> {
      const paths = Object.keys(GRAPH_CORPUS_FILES);
      const read = (file: string): Promise<string | undefined> =>
        Promise.resolve(GRAPH_CORPUS_FILES[file]);
      const models: MigrationModel[] = [];
      await runChecks({ paths, read, models });
      const nativeGraph = await extractGraph({
        paths,
        read,
        models,
        inventory: GRAPH_CORPUS_INVENTORY,
        domains: ['example.org'],
      });
      return fromPanoptesGraph(nativeGraph.nodes, nativeGraph.edges);
    }

    it('preserves Panoptes security semantics in fromPanoptesGraph (service_role crown jewel, signed_in barrier, edge.mark, used_by reversal, bucket public, non-internet entries, untrusted trigger)', async () => {
      const baseline = await buildCorpusBaselineGraph();

      // (a) role:service_role (target value 10) is treated as a crown jewel and reached from open-hook
      const serviceRole = baseline.nodes.find((n) => n.id === 'role:service_role');
      expect(serviceRole?.kind).toBe('crown_jewel');
      expect(serviceRole?.attrs.crownJewel).toBe(true);
      const enumerated = enumerateAttackPaths(baseline);
      expect(
        enumerated.paths.some(
          (p) =>
            p.entrypointId === 'entry:anonymous' &&
            p.crownJewelId === 'role:service_role' &&
            p.nodeIds.includes('edge_function:open-hook') &&
            p.totalBarrier === 0
        )
      ).toBe(true);

      // (b) entry:signed_in & verify_jwt=true edges have barrier 'authenticated' (never barrier 0!)
      const signedInRoleEdge = baseline.edges.find(
        (e) => e.from === 'entry:signed_in' && e.to === 'role:authenticated'
      );
      expect(signedInRoleEdge?.barrier).toBe('authenticated');
      const signedInFnEdge = baseline.edges.find(
        (e) => e.from === 'entry:signed_in' && e.to === 'edge_function:signed-in'
      );
      expect(signedInFnEdge?.barrier).toBe('authenticated');
      const signedInPaths = enumerated.paths.filter((p) => p.entrypointId === 'entry:signed_in');
      expect(signedInPaths.length).toBeGreaterThan(0);
      for (const p of signedInPaths) {
        expect(p.totalBarrier).toBeGreaterThanOrEqual(2);
      }

      // (c) edge.mark lowers effective strength (<= 0.2) -> barrier 'authenticated'
      const markedOpenShareEdge = baseline.edges.find(
        (e) => e.from === 'role:anon' && e.to === 'function:public.open_share'
      );
      expect(markedOpenShareEdge?.barrier).toBe('authenticated');

      // (d) used_by (package -> app) is reversed to depends_on (app -> package)
      const reversedDepEdge = baseline.edges.find(
        (e) =>
          e.kind === 'depends_on' && e.from === 'app:apps/pay' && e.to === 'package:npm:evil-pkg'
      );
      expect(reversedDepEdge).toBeDefined();

      // (e) non-internet entrypoints have internetExposed: false
      const compDep = baseline.nodes.find((n) => n.id === 'entry:compromised_dependency');
      const repoReader = baseline.nodes.find((n) => n.id === 'entry:repository_reader');
      expect(compDep?.attrs.internetExposed).toBe(false);
      expect(repoReader?.attrs.internetExposed).toBe(false);

      // (f) bucket attrs.public -> publicAccess, untrusted trigger selected over triggers[0], and may_replace marks KEV
      const customConverted = fromPanoptesGraph(
        [
          {
            natural: 'entry:compromised_dependency',
            kind: 'entry',
            label: 'A compromised dependency',
            attrs: { entry: 'compromised_dependency' },
          },
          {
            natural: 'entry:repository_reader',
            kind: 'entry',
            label: 'Anyone who can read the repository',
            attrs: { entry: 'repository_reader' },
          },
          {
            natural: 'bucket:customer-exports',
            kind: 'bucket',
            label: 'customer-exports',
            attrs: { public: true },
            target: { value: 9, reason: 'holds customer exports' },
          },
          {
            natural: 'workflow:.github/workflows/multi.yml',
            kind: 'workflow',
            label: '.github/workflows/multi.yml',
            attrs: { triggers: ['push', 'pull_request_target'] },
          },
          {
            natural: 'package:npm:evil-lib',
            kind: 'package',
            label: 'npm/evil-lib',
            attrs: {},
          },
          {
            natural: 'app:apps/api',
            kind: 'app',
            label: 'apps/api',
            attrs: {},
          },
          {
            natural: 'secret:PROD_KEY',
            kind: 'secret',
            label: 'PROD_KEY',
            attrs: {},
            target: { value: 9, reason: 'prod secret' },
          },
        ],
        [
          {
            kind: 'may_replace',
            from: 'entry:compromised_dependency',
            to: 'package:npm:evil-lib',
            strength: 1,
            inferred: false,
            evidence: { note: 'CISA KEV advisory' },
            attrs: {},
          },
          {
            kind: 'used_by',
            from: 'package:npm:evil-lib',
            to: 'app:apps/api',
            strength: 0.7,
            inferred: true,
            evidence: {},
            attrs: {},
          },
          {
            kind: 'can_read_value',
            from: 'entry:repository_reader',
            to: 'secret:PROD_KEY',
            strength: 1,
            inferred: false,
            evidence: {},
            attrs: {},
          },
        ]
      );

      const bucket = customConverted.nodes.find((n) => n.id === 'bucket:customer-exports');
      expect(bucket?.attrs.publicAccess).toBe(true);
      expect(bucket?.attrs.internetExposed).toBe(true);
      const wf = customConverted.nodes.find((n) => n.id === 'workflow:.github/workflows/multi.yml');
      expect(wf?.attrs.ciUntrustedTrigger).toBe(true);
      expect(wf?.attrs.trigger).toBe('pull_request_target');
      const pkg = customConverted.nodes.find((n) => n.id === 'package:npm:evil-lib');
      expect(pkg?.attrs.kev).toBe(true);
      expect(
        customConverted.edges.some(
          (e) =>
            e.from === 'app:apps/api' && e.to === 'package:npm:evil-lib' && e.kind === 'depends_on'
        )
      ).toBe(true);
      // repository_reader -> secret MUST NOT trigger internet-exposed Rule 1
      const customToxics = detectToxicCombinations(customConverted);
      expect(customToxics.some((t) => t.ruleId === 'public-unauth-to-crown-jewel')).toBe(false);
      expect(customToxics.some((t) => t.ruleId === 'public-storage-sensitive-data')).toBe(true);
    });

    it('connects diff patches seamlessly to Panoptes baseline graphs (config.toml, GHA workflows, and SQL RLS -- both regressions and hardening)', async () => {
      const baseline = await buildCorpusBaselineGraph();

      // 1. Disabling verify_jwt on previously protected `signed-in` edge function connects to baseline `role:service_role` & `table:public.api_keys`
      const openSignedInDiff = [
        'diff --git a/supabase/config.toml b/supabase/config.toml',
        '--- a/supabase/config.toml',
        '+++ b/supabase/config.toml',
        '@@ -8,0 +9,3 @@',
        '+[functions.signed-in]',
        '+verify_jwt = false',
      ].join('\n');
      const openFnRes = computeAttackPathDeltaFromDiff(baseline, openSignedInDiff);
      expect(openFnRes.report.verdict).toBe('block');
      expect(
        openFnRes.report.newPaths.some(
          (p) =>
            p.entrypointId === 'entry:anonymous' &&
            p.nodeIds.includes('edge_function:signed-in') &&
            (p.crownJewelId === 'role:service_role' || p.crownJewelId === 'table:public.api_keys')
        )
      ).toBe(true);

      // 2. Hardening `open-hook` (`verify_jwt = false` -> `true`) hardens baseline paths -> verdict 'improved'
      const hardenOpenHookDiff = [
        'diff --git a/supabase/config.toml b/supabase/config.toml',
        '--- a/supabase/config.toml',
        '+++ b/supabase/config.toml',
        '@@ -4,3 +4,3 @@',
        ' [functions.open-hook]',
        '-verify_jwt = false',
        '+verify_jwt = true',
      ].join('\n');
      const hardenFnRes = computeAttackPathDeltaFromDiff(baseline, hardenOpenHookDiff);
      expect(hardenFnRes.report.verdict).toBe('improved');
      expect(hardenFnRes.report.hardenedPaths.length).toBeGreaterThanOrEqual(1);
      expect(hardenFnRes.report.newPaths).toHaveLength(0);

      // 3. Adding `pull_request_target` to `.github/workflows/deploy.yml` connects to baseline `secret:NETLIFY_AUTH_TOKEN` & `deploy:production`
      const ghaPrTargetDiff = [
        'diff --git a/.github/workflows/deploy.yml b/.github/workflows/deploy.yml',
        '--- a/.github/workflows/deploy.yml',
        '+++ b/.github/workflows/deploy.yml',
        '@@ -1,4 +1,5 @@',
        ' name: deploy',
        ' on:',
        '+  pull_request_target:',
        '   push:',
        '     branches: [main]',
      ].join('\n');
      const ghaRegRes = computeAttackPathDeltaFromDiff(baseline, ghaPrTargetDiff);
      expect(ghaRegRes.report.verdict).toBe('block');
      expect(
        ghaRegRes.report.newPaths.some(
          (p) =>
            p.entrypointId === 'entry:pull_request' &&
            p.nodeIds.includes('workflow:.github/workflows/deploy.yml') &&
            (p.crownJewelId === 'secret:NETLIFY_AUTH_TOKEN' ||
              p.crownJewelId === 'deploy:production')
        )
      ).toBe(true);
      expect(
        ghaRegRes.report.newToxicCombinations.some(
          (t) => t.ruleId === 'ci-untrusted-trigger-to-prod-secret'
        )
      ).toBe(true);

      // 4. Hardening `.github/workflows/pr-target.yml` (`pull_request_target` -> `pull_request`) removes path & resolves toxic combo
      const hardenGhaDiff = [
        'diff --git a/.github/workflows/pr-target.yml b/.github/workflows/pr-target.yml',
        '--- a/.github/workflows/pr-target.yml',
        '+++ b/.github/workflows/pr-target.yml',
        '@@ -1,4 +1,4 @@',
        ' name: preview',
        ' on:',
        '-  pull_request_target:',
        '+  pull_request:',
      ].join('\n');
      const hardenGhaRes = computeAttackPathDeltaFromDiff(baseline, hardenGhaDiff);
      expect(hardenGhaRes.report.verdict).toBe('improved');
      expect(hardenGhaRes.report.removedPaths.length).toBeGreaterThanOrEqual(1);
      expect(
        hardenGhaRes.report.resolvedToxicCombinations.some(
          (t) => t.ruleId === 'ci-untrusted-trigger-to-prod-secret'
        )
      ).toBe(true);

      // 5. Enabling RLS on previously exposed `public.api_keys` removes baseline `role:anon` / `role:authenticated` paths
      const hardenSqlDiff = [
        'diff --git a/supabase/migrations/20261220000000_enable_rls.sql b/supabase/migrations/20261220000000_enable_rls.sql',
        'new file mode 100644',
        '--- /dev/null',
        '+++ b/supabase/migrations/20261220000000_enable_rls.sql',
        '@@ -0,0 +1,1 @@',
        '+ALTER TABLE public.api_keys ENABLE ROW LEVEL SECURITY;',
      ].join('\n');
      const hardenSqlRes = computeAttackPathDeltaFromDiff(baseline, hardenSqlDiff);
      expect(hardenSqlRes.report.verdict).toBe('improved');
      expect(
        hardenSqlRes.report.removedPaths.some((p) => p.crownJewelId === 'table:public.api_keys')
      ).toBe(true);
    });

    it('prevents barrier-0 clique starvation, handles 3-cycles and chained crown jewels, and suppresses false improved verdict on truncation', () => {
      // (a) 16-node barrier-0 clique + dead-end clique must NOT starve a separate barrier=2 path
      const cliqueNodes: AttackSecurityGraph['nodes'] = [
        {
          id: 'entry:clique',
          kind: 'entrypoint',
          label: 'Internet A',
          attrs: { internetExposed: true, authRequired: false },
        },
        {
          id: 'entry:auth',
          kind: 'entrypoint',
          label: 'Internet B',
          attrs: { internetExposed: true, authRequired: false },
        },
        ...Array.from({ length: 16 }, (_, i) => ({
          id: `svc:c-${String(i).padStart(2, '0')}`,
          kind: 'service' as const,
          label: `c-${i}`,
          attrs: {},
        })),
        ...Array.from({ length: 8 }, (_, i) => ({
          id: `svc:dead-${i}`,
          kind: 'service' as const,
          label: `dead-${i}`,
          attrs: {},
        })),
        {
          id: 'secret:jewel-1',
          kind: 'secret',
          label: 'jewel-1',
          attrs: { sensitivity: 'critical' },
        },
        {
          id: 'secret:jewel-2',
          kind: 'secret',
          label: 'jewel-2',
          attrs: { sensitivity: 'critical' },
        },
      ];
      const cliqueEdges: AttackGraphEdge[] = [
        { from: 'entry:clique', to: 'svc:c-00', kind: 'exposes', barrier: 'unauthenticated' },
        { from: 'entry:clique', to: 'svc:dead-0', kind: 'exposes', barrier: 'unauthenticated' },
        {
          from: 'svc:c-15',
          to: 'secret:jewel-1',
          kind: 'reads_secret',
          barrier: 'unauthenticated',
        },
        {
          from: 'entry:auth',
          to: 'secret:jewel-2',
          kind: 'reads_secret',
          barrier: 'authenticated',
        },
      ];
      for (let i = 0; i < 16; i += 1) {
        for (let j = 0; j < 16; j += 1) {
          if (i !== j) {
            cliqueEdges.push({
              from: `svc:c-${String(i).padStart(2, '0')}`,
              to: `svc:c-${String(j).padStart(2, '0')}`,
              kind: 'routes_to',
              barrier: 'unauthenticated',
            });
          }
        }
      }
      for (let i = 0; i < 8; i += 1) {
        for (let j = 0; j < 8; j += 1) {
          if (i !== j) {
            cliqueEdges.push({
              from: `svc:dead-${i}`,
              to: `svc:dead-${j}`,
              kind: 'routes_to',
              barrier: 'unauthenticated',
            });
          }
        }
      }

      const cliqueRes = enumerateAttackPaths(
        { nodes: cliqueNodes, edges: cliqueEdges },
        { maxDepth: 6, maxPaths: 50, maxPathsPerPair: 3, maxVisitedStates: 2_000 }
      );
      expect(cliqueRes.paths.some((p) => p.crownJewelId === 'secret:jewel-1')).toBe(true);
      expect(
        cliqueRes.paths.some(
          (p) =>
            p.entrypointId === 'entry:auth' &&
            p.crownJewelId === 'secret:jewel-2' &&
            p.totalBarrier === 2
        )
      ).toBe(true);

      // (b) 3-cycle of internetExposed nodes + directly unauth exposed node behind auth node
      const cycleGraph: AttackSecurityGraph = {
        nodes: [
          {
            id: 'svc:a',
            kind: 'service',
            label: 'a',
            attrs: { internetExposed: true, authRequired: false },
          },
          {
            id: 'svc:b',
            kind: 'service',
            label: 'b',
            attrs: { internetExposed: true, authRequired: false },
          },
          {
            id: 'svc:c',
            kind: 'service',
            label: 'c',
            attrs: { internetExposed: true, authRequired: false },
          },
          {
            id: 'svc:auth-parent',
            kind: 'service',
            label: 'auth-parent',
            attrs: { internetExposed: true, authRequired: true },
          },
          {
            id: 'route:direct-unauth',
            kind: 'route',
            label: 'direct-unauth',
            attrs: { internetExposed: true, authRequired: false },
          },
          {
            id: 'secret:db-cred',
            kind: 'secret',
            label: 'db-cred',
            attrs: { sensitivity: 'critical' },
          },
          {
            id: 'datastore:prod-ledger',
            kind: 'datastore',
            label: 'prod-ledger',
            attrs: { sensitivity: 'critical' },
          },
        ],
        edges: [
          { from: 'svc:a', to: 'svc:b', kind: 'routes_to', barrier: 'unauthenticated' },
          { from: 'svc:b', to: 'svc:c', kind: 'routes_to', barrier: 'unauthenticated' },
          { from: 'svc:c', to: 'svc:a', kind: 'routes_to', barrier: 'unauthenticated' },
          { from: 'svc:c', to: 'secret:db-cred', kind: 'reads_secret', barrier: 'unauthenticated' },
          {
            from: 'svc:auth-parent',
            to: 'route:direct-unauth',
            kind: 'routes_to',
            barrier: 'authenticated',
          },
          {
            from: 'route:direct-unauth',
            to: 'secret:db-cred',
            kind: 'reads_secret',
            barrier: 'unauthenticated',
          },
          // (c) Chained crown jewel: secret:db-cred -> datastore:prod-ledger
          {
            from: 'secret:db-cred',
            to: 'datastore:prod-ledger',
            kind: 'reads_data',
            barrier: 'unauthenticated',
          },
        ],
      };
      const cycleRes = enumerateAttackPaths(cycleGraph);
      expect(cycleRes.entrypointIds).toContain('svc:a');
      expect(cycleRes.entrypointIds).toContain('svc:b');
      expect(cycleRes.entrypointIds).toContain('svc:c');
      expect(cycleRes.entrypointIds).toContain('route:direct-unauth');
      // Both stepping-stone jewel AND downstream chained jewel are discovered!
      expect(cycleRes.paths.some((p) => p.crownJewelId === 'secret:db-cred')).toBe(true);
      expect(
        cycleRes.paths.some(
          (p) => p.crownJewelId === 'datastore:prod-ledger' && p.nodeIds.includes('secret:db-cred')
        )
      ).toBe(true);
      // Direct barrier-0 path starting from route:direct-unauth is preserved
      expect(
        cycleRes.paths.some(
          (p) =>
            p.entrypointId === 'route:direct-unauth' &&
            p.crownJewelId === 'secret:db-cred' &&
            p.totalBarrier === 0
        )
      ).toBe(true);

      // (d) Candidate truncation MUST NEVER emit false removedPaths or verdict: 'improved'
      const baseSimple: AttackSecurityGraph = {
        nodes: [
          {
            id: 'entry:net',
            kind: 'entrypoint',
            label: 'Internet',
            attrs: { internetExposed: true, authRequired: false },
          },
          {
            id: 'secret:s-z',
            kind: 'secret',
            label: 's-z',
            attrs: { sensitivity: 'critical' },
          },
        ],
        edges: [
          { from: 'entry:net', to: 'secret:s-z', kind: 'reads_secret', barrier: 'authenticated' },
        ],
      };
      const candCrowded: AttackSecurityGraph = {
        nodes: [
          ...baseSimple.nodes,
          { id: 'secret:s-a', kind: 'secret', label: 's-a', attrs: { sensitivity: 'critical' } },
          { id: 'secret:s-b', kind: 'secret', label: 's-b', attrs: { sensitivity: 'critical' } },
        ],
        edges: [
          ...baseSimple.edges,
          { from: 'entry:net', to: 'secret:s-a', kind: 'reads_secret', barrier: 'unauthenticated' },
          { from: 'entry:net', to: 'secret:s-b', kind: 'reads_secret', barrier: 'unauthenticated' },
        ],
      };
      const truncReport = computeAttackPathDelta(baseSimple, candCrowded, { maxPaths: 2 });
      expect(truncReport.candidateStats.truncated).toBe(true);
      expect(truncReport.removedPaths).toHaveLength(0);
      expect(truncReport.blastRadiusDelta.newlyProtectedCrownJewels).toHaveLength(0);
      expect(truncReport.verdict).not.toBe('improved');
    });

    it('enforces monotonicity: a brand-new critical/high barrier=1 path blocks instead of downgrading to warn', () => {
      const baseline: AttackSecurityGraph = {
        nodes: [
          {
            id: 'entrypoint:internet',
            kind: 'entrypoint',
            label: 'Internet',
            attrs: { internetExposed: true, authRequired: false },
          },
          {
            id: 'route:auth-v1',
            kind: 'route',
            label: 'Route /v1',
            attrs: { internetExposed: true, authRequired: true },
          },
          {
            id: 'secret:prod-master',
            kind: 'secret',
            label: 'prod-master',
            attrs: { sensitivity: 'critical' },
          },
        ],
        edges: [
          {
            from: 'entrypoint:internet',
            to: 'route:auth-v1',
            kind: 'exposes',
            barrier: 'authenticated', // weight 2
          },
          {
            from: 'route:auth-v1',
            to: 'secret:prod-master',
            kind: 'reads_secret',
            barrier: 'unauthenticated',
          },
        ],
      };

      const candidate = applyGraphPatch(baseline, {
        addNodes: [
          {
            id: 'route:weak-v2',
            kind: 'route',
            label: 'Route /v2',
            attrs: { internetExposed: true, authRequired: true, mfaRequired: false },
          },
        ],
        addEdges: [
          {
            from: 'entrypoint:internet',
            to: 'route:weak-v2',
            kind: 'exposes',
            barrier: 'missing_mfa', // weight 1 (< baselineBarrier 2)
          },
          {
            from: 'route:weak-v2',
            to: 'secret:prod-master',
            kind: 'reads_secret',
            barrier: 'unauthenticated',
          },
        ],
      });

      const report = computeAttackPathDelta(baseline, candidate);
      expect(report.shortenedPaths).toHaveLength(1);
      expect(report.shortenedPaths[0]?.baselineBarrier).toBe(2);
      expect(report.shortenedPaths[0]?.candidateBarrier).toBe(1);
      expect(report.verdict).toBe('block');
    });

    it('anchors Toxic Combo Rule 2 per workload without gluing unrelated sibling services and emits per distinct (workload, kev, role)', () => {
      // (a) Unrelated sibling services behind Internet / shared ingress MUST NOT glue svcA's KEV with svcB's IAM role
      const siblingGraph: AttackSecurityGraph = {
        nodes: [
          {
            id: 'entrypoint:internet',
            kind: 'entrypoint',
            label: 'Internet',
            attrs: { internetExposed: true },
          },
          {
            id: 'route:shared-gw',
            kind: 'route',
            label: 'shared-gw',
            attrs: { internetExposed: true },
          },
          { id: 'svc:a', kind: 'service', label: 'svc-a', attrs: { internetExposed: true } },
          { id: 'svc:b', kind: 'service', label: 'svc-b', attrs: { internetExposed: true } },
          {
            id: 'pkg:kev-1',
            kind: 'package',
            label: 'kev-1',
            attrs: { kev: true, reachableCveEpss: 0.95 },
          },
          {
            id: 'role:admin-b',
            kind: 'role',
            label: 'admin-b',
            attrs: { privilegeLevel: 'admin' },
          },
        ],
        edges: [
          { from: 'entrypoint:internet', to: 'route:shared-gw', kind: 'exposes' },
          { from: 'route:shared-gw', to: 'svc:a', kind: 'routes_to' },
          { from: 'route:shared-gw', to: 'svc:b', kind: 'routes_to' },
          { from: 'svc:a', to: 'pkg:kev-1', kind: 'depends_on' },
          { from: 'svc:b', to: 'role:admin-b', kind: 'assumes_role' },
        ],
      };
      const siblingToxics = detectToxicCombinations(siblingGraph);
      expect(siblingToxics.some((t) => t.ruleId === 'exposed-kev-with-privileged-identity')).toBe(
        false
      );

      // (b) Adding a 2nd KEV package to a workload that already had 1 KEV + admin role MUST surface a NEW toxic combination!
      const baseWithOneKev: AttackSecurityGraph = {
        nodes: [
          {
            id: 'entrypoint:internet',
            kind: 'entrypoint',
            label: 'Internet',
            attrs: { internetExposed: true },
          },
          { id: 'svc:api', kind: 'service', label: 'api', attrs: { internetExposed: true } },
          { id: 'pkg:kev-old', kind: 'package', label: 'kev-old', attrs: { kev: true } },
          { id: 'role:admin', kind: 'role', label: 'admin', attrs: { privilegeLevel: 'admin' } },
        ],
        edges: [
          { from: 'entrypoint:internet', to: 'svc:api', kind: 'exposes', barrier: 'authenticated' },
          { from: 'svc:api', to: 'pkg:kev-old', kind: 'depends_on' },
          { from: 'svc:api', to: 'role:admin', kind: 'assumes_role' },
        ],
      };
      const candWithSecondKev = applyGraphPatch(baseWithOneKev, {
        addNodes: [{ id: 'pkg:kev-new', kind: 'package', label: 'kev-new', attrs: { kev: true } }],
        addEdges: [{ from: 'svc:api', to: 'pkg:kev-new', kind: 'depends_on' }],
      });
      const multiKevDelta = computeAttackPathDelta(baseWithOneKev, candWithSecondKev);
      expect(
        multiKevDelta.newToxicCombinations.some(
          (t) =>
            t.ruleId === 'exposed-kev-with-privileged-identity' && t.nodeIds.includes('pkg:kev-new')
        )
      ).toBe(true);
    });

    it('fixes extractNumberedLines (previousContent line-diff, +++/--- inside hunks) and | edge ID delimiter', () => {
      // (a) previousContent + content computes a real line diff (does not re-flag untouched lines, catches hardening!)
      const prevTf = [
        'resource "aws_s3_bucket_public_access_block" "ledger" {',
        '  bucket            = "northwind-ledger"',
        '  block_public_acls = false',
        '}',
      ].join('\n');
      const nextTf = [
        'resource "aws_s3_bucket_public_access_block" "ledger" {',
        '  bucket            = "northwind-ledger"',
        '  block_public_acls = true',
        '}',
      ].join('\n');
      const extractedHardening = extractGraphPatchFromDiff([
        { path: 'infra/bucket.tf', previousContent: prevTf, content: nextTf },
      ]);
      expect(extractedHardening.patch.removeEdges?.length).toBeGreaterThanOrEqual(1);
      expect(extractedHardening.patch.addEdges).toBeUndefined();

      // (b) Removed '--' SQL comment ('--- ...') inside a hunk is NOT dropped and does not skew line numbers
      const sqlWithRemovedComment = [
        'diff --git a/supabase/migrations/001.sql b/supabase/migrations/001.sql',
        '--- a/supabase/migrations/001.sql',
        '+++ b/supabase/migrations/001.sql',
        '@@ -1,4 +1,4 @@',
        '--- old comment',
        ' CREATE POLICY open_billing ON public.billing_accounts',
        '+  FOR SELECT TO anon USING (true);',
      ].join('\n');
      const sqlExtracted = extractGraphPatchFromDiff(sqlWithRemovedComment);
      expect(sqlExtracted.sources[0]?.line).toBe(2);

      // (c) Edge ID delimiter matches '|' in attack-delta.ts, preventing duplicate parallel edges
      const explicitPatch = extractGraphPatchFromDiff({
        addEdges: [
          {
            from: 'entrypoint:internet',
            to: 'service:svc-billing',
            kind: 'exposes',
            barrier: 'unauthenticated',
          },
        ],
      });
      expect(explicitPatch.patch.addEdges?.[0]?.id).toBe(
        'entrypoint:internet|exposes|service:svc-billing'
      );
      const base = baseIsolatedNorthwindGraph();
      const once = applyGraphPatch(base, explicitPatch.patch);
      const twice = applyGraphPatch(once, explicitPatch.patch);
      expect(twice.edges.filter((e) => e.to === 'service:svc-billing')).toHaveLength(1);
    });

    it('eliminates false positives and false negatives across K8s, Terraform, IAM JSON, Compose, GHA, Supabase config.toml/SQL, and Route Auth parsers', () => {
      // 1. K8s: benign least-privilege RoleBinding + benign Ingress label edit must NOT fire
      const benignK8s = extractGraphPatchFromDiff([
        {
          path: 'k8s/pod-reader-binding.yaml',
          content: [
            'apiVersion: rbac.authorization.k8s.io/v1',
            'kind: RoleBinding',
            'metadata:',
            '  name: read-pods',
            'subjects:',
            '  - kind: ServiceAccount',
            '    name: app-sa',
            'roleRef:',
            '  kind: Role',
            '  name: pod-reader',
          ].join('\n'),
        },
        {
          path: 'k8s/existing-ingress.yaml',
          previousContent: [
            'apiVersion: networking.k8s.io/v1',
            'kind: Ingress',
            'metadata:',
            '  name: web-ingress',
            '  labels:',
            '    team: core',
            'spec:',
            '  rules:',
            '    - host: app.example.com',
          ].join('\n'),
          content: [
            'apiVersion: networking.k8s.io/v1',
            'kind: Ingress',
            'metadata:',
            '  name: web-ingress',
            '  labels:',
            '    team: billing',
            'spec:',
            '  rules:',
            '    - host: app.example.com',
          ].join('\n'),
        },
      ]);
      expect(benignK8s.patch.addNodes).toBeUndefined();
      expect(benignK8s.patch.addEdges).toBeUndefined();

      // 2. Terraform: egress 0.0.0.0/0 + AWS enforce-TLS Deny with Principal "*" must NOT fire; edit preserves resource name
      const benignTf = extractGraphPatchFromDiff([
        {
          path: 'infra/network.tf',
          content: [
            'resource "aws_security_group" "app_sg" {',
            '  ingress {',
            '    cidr_blocks = ["10.0.0.0/8"]',
            '  }',
            '  egress {',
            '    cidr_blocks = ["0.0.0.0/0"]',
            '  }',
            '}',
            'data "aws_iam_policy_document" "enforce_tls" {',
            '  statement {',
            '    effect = "Deny"',
            '    principals {',
            '      type        = "*"',
            '      identifiers = ["*"]',
            '    }',
            '    actions   = ["s3:*"]',
            '    resources = ["*"]',
            '  }',
            '}',
          ].join('\n'),
        },
      ]);
      expect(benignTf.patch.addNodes).toBeUndefined();
      expect(benignTf.patch.addEdges).toBeUndefined();

      // Terraform edit diff preserves resource name from context lines
      const tfEditDiff = [
        'diff --git a/infra/rules.tf b/infra/rules.tf',
        '--- a/infra/rules.tf',
        '+++ b/infra/rules.tf',
        '@@ -1,5 +1,5 @@',
        ' resource "aws_security_group" "payments_sg" {',
        '   ingress {',
        '-    cidr_blocks = ["10.0.0.0/8"]',
        '+    cidr_blocks = ["0.0.0.0/0"]',
        '   }',
        ' }',
      ].join('\n');
      const tfEditExtracted = extractGraphPatchFromDiff(tfEditDiff);
      expect(tfEditExtracted.patch.addNodes?.some((n) => n.id === 'service:tf:payments_sg')).toBe(
        true
      );

      // 3. IAM JSON: Allow (least-privilege) in stmt 1 + Deny with Action "*" / Principal "*" in stmt 2 must NOT fire
      const iamAllowPlusDeny = JSON.stringify(
        {
          Version: '2012-10-17',
          Statement: [
            {
              Sid: 'AllowRead',
              Effect: 'Allow',
              Action: ['s3:GetObject'],
              Resource: 'arn:aws:s3:::docs-bucket/*',
            },
            {
              Sid: 'DenyInsecureTransport',
              Effect: 'Deny',
              Principal: '*',
              Action: 's3:*',
              Resource: '*',
              Condition: { Bool: { 'aws:SecureTransport': 'false' } },
            },
          ],
        },
        null,
        2
      );
      const iamBenign = extractGraphPatchFromDiff([
        { path: 'infra/iam/bucket-policy.json', content: iamAllowPlusDeny },
      ]);
      expect(iamBenign.patch.addNodes).toBeUndefined();
      expect(iamBenign.patch.addEdges).toBeUndefined();

      // 4. Docker Compose: per-service IDs (web port + worker secret don't collide) & benign env vars ignored
      const composeMulti = [
        'services:',
        '  web:',
        '    image: nginx',
        '    ports:',
        '      - "8080:8080"',
        '    environment:',
        '      NEXT_PUBLIC_ANON_KEY: public-key',
        '      MAX_TOKENS: 4096',
        '  worker:',
        '    image: worker',
        '    secrets:',
        '      - prod_db_secret',
      ].join('\n');
      const composeRes = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, [
        { path: 'docker-compose.yml', content: composeMulti },
      ]);
      expect(composeRes.extracted.patch.addNodes?.some((n) => n.id === 'service:compose:web')).toBe(
        true
      );
      expect(
        composeRes.extracted.patch.addNodes?.some((n) => n.id === 'service:compose:worker')
      ).toBe(true);
      expect(composeRes.report.newPaths).toHaveLength(0);
      expect(
        composeRes.report.newToxicCombinations.some(
          (t) => t.ruleId === 'public-unauth-to-crown-jewel'
        )
      ).toBe(false);

      // 5. GitHub Actions: GITHUB_TOKEN excluded on issue_comment; inline `on: [pull_request_target]` detected
      const ghaGithubTokenOnly = [
        'name: Comment Bot',
        'on:',
        '  issue_comment:',
        '    types: [created]',
        'permissions: {}',
        'jobs:',
        '  reply:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - run: echo ok',
        '        env:',
        '          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}',
      ].join('\n');
      const ghaTokenRes = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, [
        { path: '.github/workflows/comment-bot.yml', content: ghaGithubTokenOnly },
      ]);
      expect(
        ghaTokenRes.report.newToxicCombinations.some(
          (t) => t.ruleId === 'ci-untrusted-trigger-to-prod-secret'
        )
      ).toBe(false);

      const ghaInlineList = [
        'name: Inline PR Target',
        'on: [pull_request_target]',
        'jobs:',
        '  deploy:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - run: ./deploy.sh',
        '        env:',
        '          STRIPE_SECRET_KEY: ${{ secrets.STRIPE_SECRET_KEY }}',
      ].join('\n');
      const ghaInlineRes = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, [
        { path: '.github/workflows/inline.yml', content: ghaInlineList },
      ]);
      expect(ghaInlineRes.report.verdict).toBe('block');
      expect(
        ghaInlineRes.report.newToxicCombinations.some(
          (t) => t.ruleId === 'ci-untrusted-trigger-to-prod-secret'
        )
      ).toBe(true);

      // 6. supabase/config.toml: line 185+ hunk + quoted `[functions."billing-export"]` attributed accurately
      const tomlHighLineDiff = [
        'diff --git a/supabase/config.toml b/supabase/config.toml',
        '--- a/supabase/config.toml',
        '+++ b/supabase/config.toml',
        '@@ -183,5 +183,6 @@',
        ' [functions."billing-export"]',
        '+verify_jwt = false',
        ' ',
        ' [functions.health]',
        ' verify_jwt = true',
      ].join('\n');
      const tomlExtracted = extractGraphPatchFromDiff(tomlHighLineDiff);
      expect(
        tomlExtracted.patch.addNodes?.some((n) => n.id === 'route:supabase-fn:billing-export')
      ).toBe(true);
      expect(tomlExtracted.patch.addNodes?.some((n) => n.id === 'route:supabase-fn:health')).toBe(
        false
      );

      // 7. Supabase SQL: TO service_role ignored, TO authenticated is NOT unauth internet,
      // per-statement tables extracted, and GRANT ON ALL TABLES never extracts "ALL"
      const sqlMixed = [
        '-- CREATE POLICY fake ON public.billing_accounts FOR SELECT TO anon USING (true);',
        'CREATE TABLE public.notes (id uuid primary key);',
        'CREATE POLICY svc_only ON public.billing_accounts FOR ALL TO service_role USING (true);',
        'CREATE POLICY auth_only ON public.user_profiles FOR SELECT TO authenticated USING (true);',
        'CREATE POLICY anon_open ON public.api_keys FOR SELECT TO anon USING (true);',
        'GRANT SELECT ON ALL TABLES IN SCHEMA public TO anon;',
      ].join('\n');
      const sqlRes = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, [
        { path: 'supabase/migrations/20261220_mixed.sql', content: sqlMixed },
      ]);
      const sqlNodeIds = (sqlRes.extracted.patch.addNodes ?? []).map((n) => n.id);
      expect(sqlNodeIds).not.toContain('datastore:sql:notes');
      expect(sqlNodeIds).not.toContain('datastore:sql:billing_accounts');
      expect(sqlNodeIds).not.toContain('datastore:sql:all');
      expect(sqlNodeIds).toContain('datastore:sql:api_keys');
      expect(sqlNodeIds).toContain('datastore:sql:schema-public-tables');
      // user_profiles (TO authenticated) must NOT be unauthenticated Internet / toxic!
      const userProfilesNode = sqlRes.extracted.patch.addNodes?.find(
        (n) => n.id === 'datastore:sql:user_profiles'
      );
      expect(userProfilesNode?.attrs.authRequired).toBe(true);
      expect(userProfilesNode?.attrs.internetExposed).toBe(false);
      expect(
        sqlRes.report.newToxicCombinations.some((t) =>
          t.nodeIds.includes('datastore:sql:user_profiles')
        )
      ).toBe(false);

      // 8. Route auth: deleted file ignored, requireAuth -> requireAdmin ignored, per-hunk removal caught!
      const routeDiff = [
        'diff --git a/src/routes/deleted.ts b/src/routes/deleted.ts',
        'deleted file mode 100644',
        '--- a/src/routes/deleted.ts',
        '+++ /dev/null',
        '@@ -1,2 +0,0 @@',
        '-app.get("/old", requireAuth, handler);',
        'diff --git a/src/routes/strengthened.ts b/src/routes/strengthened.ts',
        '--- a/src/routes/strengthened.ts',
        '+++ b/src/routes/strengthened.ts',
        '@@ -1,3 +1,3 @@',
        '-app.post("/admin/export", requireAuth, exportHandler);',
        '+app.post("/admin/export", requireAdmin, exportHandler);',
        'diff --git a/src/routes/mixed.ts b/src/routes/mixed.ts',
        '--- a/src/routes/mixed.ts',
        '+++ b/src/routes/mixed.ts',
        '@@ -5,3 +5,3 @@',
        '-app.get("/api/billing", requireAuth, billingHandler);',
        '+app.get("/api/billing", billingHandler);',
        '@@ -40,3 +40,3 @@',
        '-app.get("/api/reports", reportsHandler);',
        '+app.get("/api/reports", requireAuth, reportsHandler);',
      ].join('\n');
      const routeExtracted = extractGraphPatchFromDiff(routeDiff);
      const routeNodeIds = (routeExtracted.patch.addNodes ?? []).map((n) => n.id);
      expect(routeNodeIds).not.toContain('route:app:deleted');
      expect(routeNodeIds).not.toContain('route:app:strengthened');
      expect(routeNodeIds).toContain('route:app:mixed');
    });
  });

  describe('v2 expanded diff risk scoring (K8s NetworkPolicy, TF non-80/443 ports & IAM, GHA pwn-request/unpinned/OIDC, PG SECURITY DEFINER)', () => {
    it('blocks when a Kubernetes NetworkPolicy is deleted or weakened to allow-all ingress', () => {
      const deletedNpDiff = [
        'diff --git a/k8s/billing-netpol.yaml b/k8s/billing-netpol.yaml',
        'deleted file mode 100644',
        '--- a/k8s/billing-netpol.yaml',
        '+++ /dev/null',
        '@@ -1,10 +0,0 @@',
        '-apiVersion: networking.k8s.io/v1',
        '-kind: NetworkPolicy',
        '-metadata:',
        '-  name: deny-billing-ingress',
        '-spec:',
        '-  podSelector:',
        '-    matchLabels:',
        '-      app: billing-api',
        '-  policyTypes:',
        '-    - Ingress',
      ].join('\n');

      const res = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, deletedNpDiff);
      expect(res.report.verdict).toBe('block');
      expect(res.report.newPaths.length).toBeGreaterThanOrEqual(1);
      expect(
        res.extracted.patch.addNodes?.some(
          (n) => n.id === 'service:k8s:billing-api' && n.attrs.networkPolicyRemoved === true
        )
      ).toBe(true);
    });

    it('scores Terraform 0.0.0.0/0 ingress on non-80/443 ports (5432/22) and IAM Action:* + Resource:* as critical while skipping test fixtures', () => {
      const pgIngressTf = [
        'resource "aws_security_group" "db_sg" {',
        '  ingress {',
        '    from_port   = 5432',
        '    to_port     = 5432',
        '    protocol    = "tcp"',
        '    cidr_blocks = ["0.0.0.0/0"]',
        '  }',
        '}',
        'data "aws_iam_policy_document" "wildcard_admin" {',
        '  statement {',
        '    effect    = "Allow"',
        '    actions   = ["*"]',
        '    resources = ["*"]',
        '  }',
        '}',
      ].join('\n');

      const res = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, [
        { path: 'infra/db.tf', content: pgIngressTf },
        // Test fixture file MUST be skipped!
        { path: 'tests/fixtures/bad.tf', content: pgIngressTf },
      ]);

      expect(res.report.verdict).toBe('block');
      expect(
        res.extracted.patch.addNodes?.some(
          (n) => n.id === 'datastore:tf:db_sg-port-5432' && n.attrs.sensitivity === 'critical'
        )
      ).toBe(true);
      expect(
        res.extracted.patch.addNodes?.some(
          (n) =>
            n.id === 'role:tf:wildcard_admin' &&
            n.attrs.wildcardActions === true &&
            n.attrs.wildcardResource === true &&
            n.attrs.privilegeLevel === 'root'
        )
      ).toBe(true);
      expect(res.extracted.sources.some((s) => s.path.startsWith('tests/'))).toBe(false);
    });

    it('detects GitHub Actions pull_request_target + head checkout, id-token: write on untrusted PR trigger, and unpinned third-party actions', () => {
      const pwnRequestWf = [
        'name: PR Preview',
        'on:',
        '  pull_request_target:',
        'permissions:',
        '  id-token: write',
        '  contents: read',
        'jobs:',
        '  preview:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '        with:',
        '          ref: ${{ github.event.pull_request.head.sha }}',
        '      - uses: thirdparty/deploy-preview@v2',
        '      - run: npm run build',
      ].join('\n');

      const res = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, [
        { path: '.github/workflows/pr-preview.yml', content: pwnRequestWf },
      ]);

      expect(res.report.verdict).toBe('block');
      expect(res.report.newPaths.length).toBeGreaterThanOrEqual(2);
      expect(
        res.extracted.patch.addNodes?.some(
          (n) => n.id === 'service:gha:pr-preview' && n.attrs.ciHeadCheckout === true
        )
      ).toBe(true);
      expect(
        res.extracted.patch.addNodes?.some(
          (n) => n.id === 'package:gha:thirdparty/deploy-preview' && n.attrs.unpinnedAction === true
        )
      ).toBe(true);
      expect(
        res.report.newToxicCombinations.some(
          (t) => t.ruleId === 'ci-untrusted-trigger-to-prod-secret'
        )
      ).toBe(true);
    });

    it('flags PostgreSQL / Supabase SECURITY DEFINER missing SET search_path and recognizes hardened SET search_path = ""', () => {
      const unsafeDefinerSql = [
        'CREATE OR REPLACE FUNCTION public.promote_member(target_user uuid)',
        'RETURNS void',
        'LANGUAGE plpgsql',
        'SECURITY DEFINER',
        'AS $$',
        'BEGIN',
        "  UPDATE public.members SET role = 'admin' WHERE id = target_user;",
        'END;',
        '$$;',
      ].join('\n');

      const safeDefinerSql = [
        'CREATE OR REPLACE FUNCTION public.safe_lookup(target_user uuid)',
        'RETURNS void',
        'LANGUAGE plpgsql',
        'SECURITY DEFINER',
        "SET search_path = ''",
        'AS $$',
        'BEGIN',
        '  PERFORM 1;',
        'END;',
        '$$;',
      ].join('\n');

      const unsafeRes = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, [
        {
          path: 'supabase/migrations/20261221000001_unsafe_definer.sql',
          content: unsafeDefinerSql,
        },
      ]);
      expect(unsafeRes.report.verdict).toBe('block');
      expect(
        unsafeRes.extracted.patch.addNodes?.some(
          (n) =>
            n.id === 'role:sql-definer:promote_member' &&
            n.attrs.securityDefinerUnpinnedSearchPath === true
        )
      ).toBe(true);

      const safeRes = computeAttackPathDeltaFromDiff({ nodes: [], edges: [] }, [
        { path: 'supabase/migrations/20261221000002_safe_definer.sql', content: safeDefinerSql },
      ]);
      expect(safeRes.report.verdict).toBe('pass');
      expect(safeRes.report.newPaths).toHaveLength(0);
    });
  });
});
