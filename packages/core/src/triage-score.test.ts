import { describe, expect, it } from 'vitest';
import {
  SEVERITY_BASE_SCORES,
  canonicalCorrelationKey,
  compareRiskScores,
  computeFindingRiskScore,
  deduplicateFindings,
  isNonShippedPath,
  normalizeFindingPath,
} from './triage-score.js';

describe('computeFindingRiskScore', () => {
  it('assigns exact base severity anchors and default tiers', () => {
    expect(computeFindingRiskScore({ severity: 'critical' })).toMatchObject({
      score: SEVERITY_BASE_SCORES.critical,
      rawScore: 55,
      tier: 'p1_urgent',
      factors: [{ code: 'base_severity', delta: 55 }],
    });
    expect(computeFindingRiskScore({ severity: 'high' })).toMatchObject({
      score: 38,
      tier: 'p2_scheduled',
    });
    expect(computeFindingRiskScore({ severity: 'medium' })).toMatchObject({
      score: 20,
      tier: 'p3_backlog',
    });
    expect(computeFindingRiskScore({ severity: 'low' })).toMatchObject({
      score: 8,
      tier: 'p3_backlog',
    });
    expect(computeFindingRiskScore({ severity: 'info' })).toMatchObject({
      score: 2,
      tier: 'p3_backlog',
    });
  });

  it('applies CISA KEV, scaled EPSS (0..18), and public exploit threat intel boosts', () => {
    const kevOnly = computeFindingRiskScore({ severity: 'critical', inKev: true });
    expect(kevOnly.score).toBe(80);
    expect(kevOnly.tier).toBe('p0_immediate');
    expect(kevOnly.factors.find((f) => f.code === 'threat_intel_kev')?.delta).toBe(25);

    const epssHalf = computeFindingRiskScore({ severity: 'medium', epss: 0.5 });
    expect(epssHalf.score).toBe(29);
    expect(epssHalf.factors.find((f) => f.code === 'threat_intel_epss')?.delta).toBe(9);

    const epssFull = computeFindingRiskScore({ severity: 'medium', epss: 1 });
    expect(epssFull.score).toBe(38);
    expect(epssFull.factors.find((f) => f.code === 'threat_intel_epss')?.delta).toBe(18);

    const epssClamped = computeFindingRiskScore({ severity: 'low', epss: 2.5 });
    expect(epssClamped.factors.find((f) => f.code === 'threat_intel_epss')?.delta).toBe(18);

    const epssIgnored = computeFindingRiskScore({ severity: 'low', epss: Number.NaN });
    expect(epssIgnored.score).toBe(8);
    expect(epssIgnored.factors.some((f) => f.code === 'threat_intel_epss')).toBe(false);

    const pubExploit = computeFindingRiskScore({ severity: 'high', publicExploit: true });
    expect(pubExploit.score).toBe(52);
    expect(pubExploit.factors.find((f) => f.code === 'threat_intel_public_exploit')?.delta).toBe(
      14
    );
  });

  it('applies exposure, attack-path choke point, and crown-jewel boosts', () => {
    const res = computeFindingRiskScore({
      severity: 'high',
      internetExposed: true,
      attackPathChokePoint: true,
      crownJewel: true,
    });
    // 38 + 12 + 12 + 10 = 72
    expect(res.score).toBe(72);
    expect(res.tier).toBe('p1_urgent');
    expect(res.factors.map((f) => [f.code, f.delta])).toEqual([
      ['base_severity', 38],
      ['exposure_internet_facing', 12],
      ['graph_attack_path_choke_point', 12],
      ['asset_crown_jewel', 10],
    ]);
  });

  it('applies code reachability boosts and non-shipped/unreachable attenuations', () => {
    const direct = computeFindingRiskScore({
      severity: 'medium',
      reachability: 'direct_reachable',
    });
    expect(direct.score).toBe(26);
    expect(direct.tier).toBe('p2_scheduled');

    const unreachable = computeFindingRiskScore({
      severity: 'high',
      reachability: 'unreachable_transitive',
    });
    expect(unreachable.score).toBe(24);
    expect(unreachable.tier).toBe('p3_backlog');

    const testPath = computeFindingRiskScore({
      severity: 'critical',
      filePath: 'apps/api/src/__tests__/auth.test.ts',
    });
    expect(testPath.score).toBe(27);
    expect(testPath.tier).toBe('p2_scheduled');
    expect(testPath.factors.find((f) => f.code === 'deployment_non_shipped')?.delta).toBe(-28);

    // Explicit nonShippedPath: false prevents path-based attenuation.
    const forcedShipped = computeFindingRiskScore({
      severity: 'critical',
      filePath: 'tests/harness.ts',
      nonShippedPath: false,
    });
    expect(forcedShipped.score).toBe(55);
    expect(forcedShipped.factors.some((f) => f.code === 'deployment_non_shipped')).toBe(false);

    // Dev dependency + nonShippedPath never double-attenuates.
    const devAndTest = computeFindingRiskScore({
      severity: 'critical',
      isDevDependency: true,
      nonShippedPath: true,
      filePath: 'tests/helper.spec.ts',
    });
    expect(devAndTest.score).toBe(27);
    expect(devAndTest.factors.filter((f) => f.code === 'deployment_non_shipped')).toHaveLength(1);
  });

  it('applies static package reachability deltas and preserves KEV/active-exploit priority', () => {
    const prod = computeFindingRiskScore({
      severity: 'high',
      reachability: 'direct_prod_imported',
    });
    expect(prod.score).toBe(48);
    expect(prod.factors.find((f) => f.code === 'reachability_direct_prod_imported')?.delta).toBe(
      10
    );

    const devOnly = computeFindingRiskScore({
      severity: 'high',
      reachability: 'dev_or_test_only',
    });
    expect(devOnly.score).toBe(23);
    expect(devOnly.factors.find((f) => f.code === 'reachability_dev_or_test_only')?.delta).toBe(
      -15
    );

    const unusedDirect = computeFindingRiskScore({
      severity: 'high',
      reachability: 'not_imported_in_source',
    });
    expect(unusedDirect.score).toBe(30);
    expect(
      unusedDirect.factors.find((f) => f.code === 'reachability_not_imported_in_source')?.delta
    ).toBe(-8);

    const transitive = computeFindingRiskScore({
      severity: 'high',
      reachability: 'transitive_or_unknown',
    });
    expect(transitive.score).toBe(38);
    expect(
      transitive.factors.find((f) => f.code === 'reachability_transitive_or_unknown')?.delta
    ).toBe(0);

    // KEV and active-exploit findings preserve high priority (negative attenuation suppressed).
    const kevDevOnly = computeFindingRiskScore({
      severity: 'high',
      inKev: true,
      reachability: 'dev_or_test_only',
    });
    expect(kevDevOnly.score).toBe(63);
    expect(kevDevOnly.tier).toBe('p1_urgent');
    expect(kevDevOnly.factors.find((f) => f.code === 'reachability_dev_or_test_only')?.delta).toBe(
      0
    );

    const exploitUnused = computeFindingRiskScore({
      severity: 'high',
      publicExploit: true,
      reachability: 'not_imported_in_source',
    });
    expect(exploitUnused.score).toBe(52);
    expect(
      exploitUnused.factors.find((f) => f.code === 'reachability_not_imported_in_source')?.delta
    ).toBe(0);
  });

  it('applies SLA urgency and duplicate instance boosts (+3..6)', () => {
    expect(computeFindingRiskScore({ severity: 'medium', slaStatus: 'breached' }).score).toBe(32);
    expect(computeFindingRiskScore({ severity: 'medium', slaStatus: 'at_risk' }).score).toBe(26);
    expect(computeFindingRiskScore({ severity: 'medium', slaStatus: 'on_track' }).score).toBe(20);

    expect(computeFindingRiskScore({ severity: 'medium', duplicateInstances: 1 }).score).toBe(20);
    expect(computeFindingRiskScore({ severity: 'medium', duplicateInstances: 2 }).score).toBe(23);
    expect(computeFindingRiskScore({ severity: 'medium', duplicateInstances: 4 }).score).toBe(24);
    expect(computeFindingRiskScore({ severity: 'medium', duplicateInstances: 7 }).score).toBe(25);
    expect(computeFindingRiskScore({ severity: 'medium', duplicateInstances: 15 }).score).toBe(26);
  });

  it('clamps scores cleanly to [0, 100] while preserving exact rawScore and factor ledger sum', () => {
    const maxed = computeFindingRiskScore({
      severity: 'critical',
      inKev: true,
      epss: 0.99,
      publicExploit: true,
      internetExposed: true,
      attackPathChokePoint: true,
      crownJewel: true,
      reachability: 'direct_reachable',
      slaStatus: 'breached',
      duplicateInstances: 12,
    });
    const sumMax = maxed.factors.reduce((acc, f) => acc + f.delta, 0);
    expect(maxed.rawScore).toBe(sumMax);
    expect(maxed.rawScore).toBeGreaterThan(100);
    expect(maxed.score).toBe(100);
    expect(maxed.tier).toBe('p0_immediate');

    const floored = computeFindingRiskScore({
      severity: 'info',
      reachability: 'unreachable_transitive',
      nonShippedPath: true,
    });
    const sumMin = floored.factors.reduce((acc, f) => acc + f.delta, 0);
    expect(floored.rawScore).toBe(-40);
    expect(sumMin).toBe(-40);
    expect(floored.score).toBe(0);
    expect(floored.tier).toBe('p3_backlog');
  });

  it('orders exploited internet-exposed high findings ahead of non-shipped critical findings', () => {
    const exposedHighKev = computeFindingRiskScore({
      severity: 'high',
      inKev: true,
      internetExposed: true,
      reachability: 'direct_reachable',
    });
    const testCritical = computeFindingRiskScore({
      severity: 'critical',
      filePath: 'fixtures/mock-payment.test.ts',
    });
    const mediumBacklog = computeFindingRiskScore({
      severity: 'medium',
      reachability: 'unreachable_transitive',
    });

    const sorted = [mediumBacklog, testCritical, exposedHighKev].sort(compareRiskScores);
    expect(sorted[0]?.score).toBe(81);
    expect(sorted[0]?.tier).toBe('p0_immediate');
    expect(sorted[1]?.score).toBe(27);
    expect(sorted[2]?.score).toBe(6);
  });

  it('detects non-shipped dev/test/fixture paths without flagging production paths', () => {
    expect(isNonShippedPath('apps/api/src/auth.test.ts')).toBe(true);
    expect(isNonShippedPath('services/billing/handler_test.go')).toBe(true);
    expect(isNonShippedPath('python/test_ledger.py')).toBe(true);
    expect(isNonShippedPath('packages/ui/__mocks__/client.ts')).toBe(true);
    expect(isNonShippedPath('docs/examples/demo.ts')).toBe(true);
    expect(isNonShippedPath('e2e/checkout.spec.ts')).toBe(true);

    expect(isNonShippedPath('apps/api/src/auth/session.ts')).toBe(false);
    expect(isNonShippedPath('packages/core/src/triage-score.ts')).toBe(false);
    expect(isNonShippedPath('services/contest/handler.ts')).toBe(false);
  });
});

describe('deduplicateFindings', () => {
  it('normalizes paths and groups findings by rule_id + normalized path + asset/package while preserving occurrences', () => {
    expect(normalizeFindingPath('./apps\\api//src/auth.ts')).toBe('apps/api/src/auth.ts');
    expect(normalizeFindingPath('/src/index.ts/')).toBe('src/index.ts');

    const grouped = deduplicateFindings([
      {
        id: 'f-1',
        rule_id: 'panoptes:sqli',
        path: './apps\\api/src/orders.ts',
        asset_key: 'repo:northwind/ledger',
        branch: 'staging',
        repo: 'northwind/ledger',
        source: 'scanner',
        severity: 'high' as const,
        line: 42,
      },
      {
        id: 'f-2',
        rule_id: 'PANOPTES:SQLI',
        path: 'apps/api/src/orders.ts',
        asset_key: 'repo:northwind/ledger',
        branch: 'main',
        repo: 'northwind/ledger',
        source: 'deep_analysis',
        severity: 'critical' as const,
        line: 42,
      },
      {
        id: 'f-3',
        rule_id: 'CVE-2025-10001',
        path: 'package-lock.json',
        ecosystem: 'npm',
        package: 'lodash',
        branch: 'main',
        repo: 'northwind/ledger',
        source: 'intel',
        severity: 'high' as const,
      },
      {
        id: 'f-4',
        rule_id: 'CVE-2025-10001',
        path: './package-lock.json',
        ecosystem: 'npm',
        package: 'lodash',
        branch: 'release/2.1',
        repo: 'northwind/payments',
        source: 'scanner',
        severity: 'high' as const,
      },
      {
        id: 'f-5',
        rule_id: 'panoptes:sqli',
        path: 'apps/api/src/refunds.ts',
        asset_key: 'repo:northwind/ledger',
        branch: 'main',
        repo: 'northwind/ledger',
        source: 'scanner',
        severity: 'high' as const,
      },
    ]);

    expect(grouped).toHaveLength(3);

    const sqliOrders = grouped[0];
    expect(sqliOrders?.count).toBe(2);
    expect(sqliOrders?.normalizedPath).toBe('apps/api/src/orders.ts');
    expect(sqliOrders?.primary.id).toBe('f-2'); // Highest severity chosen as primary.
    expect(sqliOrders?.branches).toEqual(['main', 'staging']);
    expect(sqliOrders?.sources).toEqual(['deep_analysis', 'scanner']);
    expect(sqliOrders?.occurrences.map((o) => o.id)).toEqual(['f-1', 'f-2']);

    const pkgVuln = grouped[1];
    expect(pkgVuln?.count).toBe(2);
    expect(pkgVuln?.branches).toEqual(['main', 'release/2.1']);
    expect(pkgVuln?.repos).toEqual(['northwind/ledger', 'northwind/payments']);
    expect(pkgVuln?.sources).toEqual(['intel', 'scanner']);

    // Feeds directly into composite risk score duplicate instance boost.
    const scored = computeFindingRiskScore({
      severity: pkgVuln?.primary.severity ?? 'high',
      duplicateInstances: pkgVuln?.count ?? 1,
    });
    expect(scored.factors.find((f) => f.code === 'operational_duplicate_instances')?.delta).toBe(3);

    // Distinct paths stay separate.
    expect(
      canonicalCorrelationKey({
        rule_id: 'panoptes:sqli',
        path: 'apps/api/src/orders.ts',
        asset_key: 'repo:northwind/ledger',
      })
    ).not.toBe(
      canonicalCorrelationKey({
        rule_id: 'panoptes:sqli',
        path: 'apps/api/src/refunds.ts',
        asset_key: 'repo:northwind/ledger',
      })
    );
  });
});
