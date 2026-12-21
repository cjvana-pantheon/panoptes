import { describe, expect, it } from 'vitest';
import { type FindingReachability, untrustedJson } from '@panoptes/core';
import { computeCtemScore } from './ctem.js';
import {
  REACHABILITY_RISK_DELTAS,
  computeCapabilityRiskScore,
  reachabilityRiskAdjustment,
} from './risk-score.js';

const PROD_REACHABILITY: FindingReachability = {
  status: 'direct_prod_imported',
  confidence: 'high',
  package_name: 'axios',
  ecosystem: 'npm',
  direct_dependency: true,
  dev_dependency: false,
  prod_import_count: 3,
  test_import_count: 1,
  import_sites: [{ path: 'src/http/client.ts', line: 4, scope: 'prod' }],
  rationale: 'Imported in 3 production source site(s) (first: src/http/client.ts:4).',
};

describe('composite risk score reachability integration', () => {
  it('applies exact reachability deltas (+10, -15, -8, 0) with clear factor explanations', () => {
    expect(REACHABILITY_RISK_DELTAS).toEqual({
      direct_prod_imported: 10,
      dev_or_test_only: -15,
      not_imported_in_source: -8,
      transitive_or_unknown: 0,
    });

    const prod = computeCapabilityRiskScore({
      severity: 'high',
      reachability: PROD_REACHABILITY,
    });
    expect(prod.score).toBe(48);
    expect(prod.factors).toContainEqual(
      expect.objectContaining({
        code: 'reachability_direct_prod_imported',
        delta: 10,
      })
    );

    const devOnly = computeCapabilityRiskScore({
      severity: 'high',
      reachability: 'dev_or_test_only',
    });
    expect(devOnly.score).toBe(23);
    expect(devOnly.factors).toContainEqual(
      expect.objectContaining({
        code: 'reachability_dev_or_test_only',
        delta: -15,
      })
    );

    const notImported = computeCapabilityRiskScore({
      severity: 'high',
      reachability: 'not_imported_in_source',
    });
    expect(notImported.score).toBe(30);
    expect(notImported.factors).toContainEqual(
      expect.objectContaining({
        code: 'reachability_not_imported_in_source',
        delta: -8,
      })
    );

    const transitive = computeCapabilityRiskScore({
      severity: 'high',
      reachability: 'transitive_or_unknown',
    });
    expect(transitive.score).toBe(38);
    expect(transitive.factors).toContainEqual(
      expect.objectContaining({
        code: 'reachability_transitive_or_unknown',
        delta: 0,
      })
    );
  });

  it('extracts reachability automatically from raw JSONB or untrusted evidence wrappers', () => {
    const fromRaw = computeCapabilityRiskScore({
      severity: 'medium',
      evidence: { package: 'axios', reachability: PROD_REACHABILITY },
    });
    expect(fromRaw.score).toBe(30);
    expect(
      fromRaw.factors.find((f) => f.code === 'reachability_direct_prod_imported')?.reason
    ).toContain('production');

    const fromUntrusted = computeCapabilityRiskScore({
      severity: 'medium',
      evidence: untrustedJson({ package: 'axios', reachability: PROD_REACHABILITY }),
    });
    expect(fromUntrusted.score).toBe(30);

    const withoutReachability = computeCapabilityRiskScore({
      severity: 'medium',
      evidence: { package: 'axios' },
    });
    expect(withoutReachability.score).toBe(20);
  });

  it('preserves KEV, active public exploit, and malicious package priority and clamps to 0..100', () => {
    const kevDev = computeCapabilityRiskScore({
      severity: 'critical',
      inKev: true,
      reachability: 'dev_or_test_only',
    });
    expect(kevDev.score).toBe(80);
    expect(kevDev.tier).toBe('p0_immediate');
    expect(kevDev.factors.find((f) => f.code === 'reachability_dev_or_test_only')?.delta).toBe(0);

    const exploitUnused = computeCapabilityRiskScore({
      severity: 'high',
      publicExploit: true,
      reachability: 'not_imported_in_source',
    });
    expect(exploitUnused.score).toBe(52);
    expect(
      exploitUnused.factors.find((f) => f.code === 'reachability_not_imported_in_source')?.delta
    ).toBe(0);

    const maliciousDev = reachabilityRiskAdjustment('dev_or_test_only', {
      maliciousPackage: true,
    });
    expect(maliciousDev?.delta).toBe(0);
    expect(maliciousDev?.reason).toContain('KEV/active-exploit');

    const clampedHigh = computeCapabilityRiskScore({
      severity: 'critical',
      inKev: true,
      epss: 1,
      publicExploit: true,
      internetExposed: true,
      reachability: 'direct_prod_imported',
    });
    expect(clampedHigh.score).toBe(100);

    const clampedLow = computeCapabilityRiskScore({
      severity: 'info',
      reachability: 'dev_or_test_only',
    });
    expect(clampedLow.score).toBe(0);
  });

  it('integrates reachability adjustments cleanly into CTEM composite scoring', () => {
    const baseInput = {
      severity: 'high' as const,
      source: 'scanner' as const,
      rule_id: 'osv:GHSA-1111-2222-3333',
      internet_exposed: false,
      live_in_prod: false,
      staging_only: false,
      authenticated_exposure: false,
      direct_crown_jewel: false,
      blast_radius_nodes: 0,
      reachable_crown_jewels: 0,
      kev: false,
      malicious_package: false,
      epss: null,
      sla_breached: false,
      sla_at_risk: false,
      pqc_deprecated: false,
      pqc_vulnerable_2030: false,
    };

    const baseline = computeCtemScore(baseInput);
    const prod = computeCtemScore({ ...baseInput, reachability: 'direct_prod_imported' });
    const devOnly = computeCtemScore({ ...baseInput, reachability: 'dev_or_test_only' });
    const unused = computeCtemScore({ ...baseInput, reachability: 'not_imported_in_source' });
    const transitive = computeCtemScore({ ...baseInput, reachability: 'transitive_or_unknown' });
    const kevDevOnly = computeCtemScore({
      ...baseInput,
      kev: true,
      reachability: 'dev_or_test_only',
    });

    expect(baseline.composite_score).toBe(32);
    expect(prod.composite_score).toBe(42);
    expect(prod.factors.reachability_delta).toBe(10);
    expect(prod.factors.reachability_status).toBe('direct_prod_imported');

    expect(devOnly.composite_score).toBe(17);
    expect(devOnly.factors.reachability_delta).toBe(-15);

    expect(unused.composite_score).toBe(24);
    expect(unused.factors.reachability_delta).toBe(-8);

    expect(transitive.composite_score).toBe(32);
    expect(transitive.factors.reachability_delta).toBe(0);

    // KEV finding stays elevated (32 + 15 = 47, not reduced by -15).
    expect(kevDevOnly.composite_score).toBe(47);
    expect(kevDevOnly.factors.reachability_delta).toBe(0);
  });
});
