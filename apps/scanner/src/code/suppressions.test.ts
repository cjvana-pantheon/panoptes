// Scanner workspace suppression evaluator unit tests (fail-closed safety, actions, precedence).

import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  type ActiveSuppressionRule,
  evaluateSuppression,
  matchesPathGlob,
  matchesRulePattern,
} from './suppressions.js';

const NOW = new Date('2026-12-19T00:00:00.000Z');
const FUTURE = new Date('2027-03-19T00:00:00.000Z');
const PAST = new Date('2026-12-18T00:00:00.000Z');

function rule(overrides: Partial<ActiveSuppressionRule> = {}): ActiveSuppressionRule {
  return {
    id: randomUUID(),
    name: 'Test rule',
    repo_name: 'acme.example',
    source: 'scanner',
    rule_pattern: 'gitleaks:generic-api-key',
    path_glob: 'apps/hub/src/features/*/data/**',
    action: 'suppress_at_scan',
    target_severity: null,
    reason: 'AV hardware catalog identifiers',
    expires_at: FUTURE,
    allow_critical: false,
    ...overrides,
  };
}

describe('scanner evaluateSuppression', () => {
  it('supports suppress_at_scan, auto_false_positive, and lower_severity with deterministic precedence', () => {
    const lower = rule({
      action: 'lower_severity',
      target_severity: 'info',
      name: 'Lower',
    });
    const autoFp = rule({
      action: 'auto_false_positive',
      name: 'Auto FP',
    });
    const suppress = rule({
      action: 'suppress_at_scan',
      name: 'Suppress',
    });
    const candidate = {
      repoName: 'acme.example',
      source: 'scanner',
      ruleId: 'gitleaks:generic-api-key',
      path: 'apps/hub/src/features/catalog/data/itemsCatalog.ts',
      severity: 'medium' as const,
      secretFormat: null,
    };

    expect(evaluateSuppression(candidate, [lower], NOW)).toEqual({
      kind: 'lower_severity',
      rule: lower,
      severity: 'info',
    });
    const fpDecision = evaluateSuppression(candidate, [lower, autoFp], NOW);
    expect(fpDecision.kind).toBe('auto_false_positive');
    if (fpDecision.kind === 'auto_false_positive') {
      expect(fpDecision.rule).toEqual(autoFp);
      expect(fpDecision.reason).toContain('Workspace suppression (Auto FP)');
    }
    expect(evaluateSuppression(candidate, [lower, autoFp, suppress], NOW)).toEqual({
      kind: 'suppress_at_scan',
      rule: suppress,
    });
  });

  it('ignores expired rules and enforces fail-closed protection on stripe_live_secret and private keys', () => {
    const expired = rule({ expires_at: PAST });
    const broad = rule({ rule_pattern: 'gitleaks:*', path_glob: null });
    const broadAllowCrit = rule({
      rule_pattern: 'gitleaks:*',
      path_glob: null,
      allow_critical: true,
    });

    expect(
      evaluateSuppression(
        {
          repoName: 'acme.example',
          source: 'scanner',
          ruleId: 'gitleaks:generic-api-key',
          path: 'apps/hub/src/features/catalog/data/itemsCatalog.ts',
          severity: 'medium',
        },
        [expired],
        NOW
      )
    ).toEqual({ kind: 'none' });

    expect(
      evaluateSuppression(
        {
          repoName: 'acme.example',
          source: 'scanner',
          ruleId: 'gitleaks:stripe-access-token',
          path: 'apps/hub/billing.ts',
          severity: 'high',
          secretFormat: 'stripe_live_secret',
        },
        [broad],
        NOW
      )
    ).toEqual({ kind: 'none' });

    expect(
      evaluateSuppression(
        {
          repoName: 'acme.example',
          source: 'scanner',
          ruleId: 'gitleaks:private-key',
          path: 'apps/hub/key.pem',
          severity: 'high',
        },
        [broad],
        NOW
      )
    ).toEqual({ kind: 'none' });

    expect(
      evaluateSuppression(
        {
          repoName: 'acme.example',
          source: 'scanner',
          ruleId: 'gitleaks:private-key',
          path: 'apps/hub/key.pem',
          severity: 'high',
        },
        [broadAllowCrit],
        NOW
      )
    ).toEqual({ kind: 'suppress_at_scan', rule: broadAllowCrit });
  });

  it('re-exports bounded rule and glob matchers', () => {
    expect(matchesRulePattern('history:*', 'history:generic-api-key')).toBe(true);
    expect(matchesPathGlob('**/fixtures/**', 'apps/scanner/src/inventory/fixtures/a.txt')).toBe(
      true
    );
  });
});
