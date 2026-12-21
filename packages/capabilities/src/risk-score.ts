// Capability-layer composite risk scoring helpers bridging deterministic static package
// reachability evidence (`findings.evidence.reachability`) into composite priority scores
// and CTEM risk-factor explanations.

import {
  REACHABILITY_RISK_DELTAS,
  type FindingReachability,
  type ReachabilityState,
  type ReachabilityStatus,
  type RiskScoreInput,
  type RiskScoreResult,
  computeFindingRiskScore,
  extractFindingReachability,
} from '@panoptes/core';

export { REACHABILITY_RISK_DELTAS };

export interface ReachabilityRiskAdjustment {
  readonly status: ReachabilityStatus;
  readonly delta: number;
  readonly reason: string;
}

export interface ReachabilityRiskOptions {
  readonly inKev?: boolean;
  readonly publicExploit?: boolean;
  readonly maliciousPackage?: boolean;
}

/**
 * Computes the deterministic composite risk-score adjustment and human-readable factor
 * explanation for a static package reachability status. Preserves high priority when CISA
 * KEV, an active public exploit, or a malicious package advisory is present by suppressing
 * negative reachability attenuation.
 */
export function reachabilityRiskAdjustment(
  reachability: ReachabilityStatus | FindingReachability | null | undefined,
  options: ReachabilityRiskOptions = {}
): ReachabilityRiskAdjustment | null {
  if (reachability === null || reachability === undefined) return null;
  const status: ReachabilityStatus =
    typeof reachability === 'string' ? reachability : reachability.status;
  const highThreatActive =
    options.inKev === true || options.publicExploit === true || options.maliciousPackage === true;

  switch (status) {
    case 'direct_prod_imported':
      return {
        status,
        delta: REACHABILITY_RISK_DELTAS.direct_prod_imported,
        reason: 'Package is directly imported in production source code (+10).',
      };
    case 'dev_or_test_only':
      return {
        status,
        delta: highThreatActive ? 0 : REACHABILITY_RISK_DELTAS.dev_or_test_only,
        reason: highThreatActive
          ? 'Package is only referenced in dev/test code; negative attenuation suppressed to preserve KEV/active-exploit priority.'
          : 'Package is only referenced in dev or test code (-15).',
      };
    case 'not_imported_in_source':
      return {
        status,
        delta: highThreatActive ? 0 : REACHABILITY_RISK_DELTAS.not_imported_in_source,
        reason: highThreatActive
          ? 'Direct dependency has no static source import; negative attenuation suppressed to preserve KEV/active-exploit priority.'
          : 'Declared direct dependency has no static source import (-8; dynamic loading remains possible).',
      };
    case 'transitive_or_unknown':
      return {
        status,
        delta: REACHABILITY_RISK_DELTAS.transitive_or_unknown,
        reason:
          'Package is transitive or static reachability could not be confirmed (no score adjustment).',
      };
  }
}

export interface FindingCompositeRiskInput extends Omit<RiskScoreInput, 'reachability'> {
  /** Explicit reachability status or structured reachability object. */
  readonly reachability?: ReachabilityState | FindingReachability | null;
  /** Optional raw or untrusted finding `evidence` payload used when `reachability` is omitted. */
  readonly evidence?: unknown;
}

/**
 * Computes a clamped `0..100` composite finding risk score with an explicit factor ledger,
 * automatically reading `evidence.reachability` when `reachability` is not passed directly.
 */
export function computeCapabilityRiskScore(input: FindingCompositeRiskInput): RiskScoreResult {
  const { evidence, reachability, ...rest } = input;
  let resolvedReachability: ReachabilityState | undefined;
  if (typeof reachability === 'string') {
    resolvedReachability = reachability;
  } else if (reachability !== null && reachability !== undefined) {
    resolvedReachability = reachability.status;
  } else if (evidence !== undefined) {
    resolvedReachability = extractFindingReachability(evidence)?.status;
  }

  return computeFindingRiskScore({
    ...rest,
    ...(resolvedReachability === undefined ? {} : { reachability: resolvedReachability }),
  });
}
