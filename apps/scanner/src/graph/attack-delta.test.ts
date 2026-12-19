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

      // 2. Advisory mode (fail-on-new-attack-paths omitted): passes while still emitting SARIF & summary
      const advisoryOpts = parseCliArgs([
        '--attack-delta',
        deltaPath,
        '--fail-on',
        'high',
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
});
