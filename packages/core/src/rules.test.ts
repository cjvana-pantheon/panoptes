import { describe, expect, it } from 'vitest';
import {
  MATCH_KINDS,
  matchKindOf,
  parseDuration,
  ruleListNames,
  validateRuleDocument,
} from './rules.js';

const baseRule = {
  key: 'behavioral_velocity_spike',
  title: 'Behavioral velocity spike',
  description: 'Detects sustained activity far above an identity baseline.',
  severity: 'high' as const,
  events: {
    actions: ['bulk_read', 'export'] as const,
    where: [{ field: 'outcome' as const, equals: 'success' }],
  },
  alert: {
    subject: ['identity' as const],
    title: 'Behavioral velocity spike ({count} records in {minutes}m)',
    severity_for_team_admins: 'critical' as const,
  },
};

describe('rule document DSL and anomaly match kind', () => {
  it('declares anomaly as the 5th match kind while preserving legacy match kinds', () => {
    expect(MATCH_KINDS).toEqual(['single', 'threshold', 'sequence', 'first_seen', 'anomaly']);
  });

  it('validates anomaly rules across velocity, MAD z-score, off-hours, spray entropy, and beaconing', () => {
    const velocity = validateRuleDocument({
      ...baseRule,
      match: {
        anomaly: {
          window: '1h',
          by: 'identity',
          min_events: 10,
          baseline_multiplier: 4.5,
          mad_zscore_min: 3.5,
          off_hours_circadian_min: 0.5,
          needs_history: true,
        },
      },
    });
    expect(velocity.ok).toBe(true);
    if (velocity.ok) {
      expect(matchKindOf(velocity.document)).toBe('anomaly');
      expect(velocity.document.match.anomaly?.baseline_multiplier).toBe(4.5);
    }

    const spray = validateRuleDocument({
      ...baseRule,
      key: 'network_spray_entropy',
      alert: {
        subject: ['network'],
        title: 'Network spray entropy ({count} records)',
      },
      match: {
        anomaly: {
          window: '15m',
          by: 'network',
          spray_entropy: {
            field: 'identity',
            min_distinct: 8,
            min_entropy: 0.75,
          },
          needs_history: false,
        },
      },
    });
    expect(spray.ok).toBe(true);
    if (spray.ok) expect(matchKindOf(spray.document)).toBe('anomaly');

    const beaconing = validateRuleDocument({
      ...baseRule,
      key: 'target_beaconing_cadence',
      alert: {
        subject: ['target'],
        title: 'Beaconing against target ({count} records)',
      },
      match: {
        anomaly: {
          window: '6h',
          by: 'target',
          beaconing: {
            max_cv: 0.2,
            min_regularity: 0.75,
            min_intervals: 6,
          },
          needs_history: false,
        },
      },
    });
    expect(beaconing.ok).toBe(true);
    if (beaconing.ok) expect(matchKindOf(beaconing.document)).toBe('anomaly');
  });

  it('rejects malformed anomaly clauses, mismatched subjects, empty criteria, and dual match kinds', () => {
    // Missing any anomaly criterion
    const noCriteria = validateRuleDocument({
      ...baseRule,
      match: { anomaly: { window: '1h', by: 'identity' } },
    });
    expect(noCriteria.ok).toBe(false);
    if (!noCriteria.ok) {
      expect(noCriteria.issues).toContain('Specify at least one anomaly criterion.');
    }

    // Subject mismatch with anomaly.by
    const wrongSubject = validateRuleDocument({
      ...baseRule,
      alert: { subject: ['network'], title: 'Mismatch ({count} records)' },
      match: {
        anomaly: { window: '1h', by: 'identity', baseline_multiplier: 3 },
      },
    });
    expect(wrongSubject.ok).toBe(false);
    if (!wrongSubject.ok) {
      expect(wrongSubject.issues).toContain('Use one subject matching the anomaly key.');
    }

    // Multiple subjects for anomaly
    const multiSubject = validateRuleDocument({
      ...baseRule,
      alert: { subject: ['identity', 'network'], title: 'Too many subjects ({count} records)' },
      match: {
        anomaly: { window: '1h', by: 'identity', baseline_multiplier: 3 },
      },
    });
    expect(multiSubject.ok).toBe(false);

    // Combining two match kinds must fail
    const dualMatch = validateRuleDocument({
      ...baseRule,
      match: {
        single: {},
        anomaly: { window: '1h', by: 'identity', baseline_multiplier: 3 },
      },
    });
    expect(dualMatch.ok).toBe(false);

    // Out-of-bounds parameter values & unknown fields rejected by strictObject
    for (const badAnomaly of [
      { window: '1h', by: 'identity', baseline_multiplier: 1.1 },
      { window: '1h', by: 'identity', baseline_multiplier: 101 },
      { window: '1h', by: 'identity', mad_zscore_min: 0.5 },
      { window: '1h', by: 'identity', off_hours_circadian_min: 1.5 },
      { window: '91d', by: 'identity', baseline_multiplier: 3 },
      { window: '1h', by: 'identity', beaconing: { min_regularity: 0.1 } },
      { window: '1h', by: 'identity', beaconing: { max_cv: 0, min_regularity: 0.8 } },
      { window: '1h', by: 'identity', spray_entropy: { field: 'address_lists', min_distinct: 5 } },
      { window: '1h', by: 'identity', spray_entropy: { field: 'target_id', min_distinct: 1 } },
      { window: '1h', by: 'identity', baseline_multiplier: 3, script: 'eval(1)' },
    ]) {
      expect(
        validateRuleDocument({
          ...baseRule,
          match: { anomaly: badAnomaly },
        }).ok
      ).toBe(false);
    }
  });

  it('preserves backwards compatibility for single, threshold, sequence, first_seen, and helpers', () => {
    expect(parseDuration('15m')).toBe(900_000);
    expect(parseDuration('2h')).toBe(7_200_000);
    expect(() => parseDuration('invalid')).toThrow();

    const seq = validateRuleDocument({
      key: 'legacy_sequence_rule',
      title: 'Legacy sequence rule',
      description: 'Validates legacy sequence support.',
      severity: 'medium',
      events: {
        actions: ['role_change', 'export'],
        where: [{ field: 'identity', not_in_list: 'service_accounts' }],
      },
      match: {
        sequence: {
          by: 'identity',
          window: '1h',
          steps: [
            { name: 'elevate', actions: ['role_change'] },
            { name: 'exfil', actions: ['export'], count: 2 },
          ],
        },
      },
      alert: { subject: ['identity'], title: 'Legacy sequence ({count} records)' },
    });
    expect(seq.ok).toBe(true);
    if (seq.ok) {
      expect(matchKindOf(seq.document)).toBe('sequence');
      expect(ruleListNames(seq.document)).toEqual(['service_accounts']);
    }
  });

  it('validates events.action_where, per-step sequence conditions, and threshold.distinct fallbacks', () => {
    const withActionWhere = validateRuleDocument({
      ...baseRule,
      events: {
        actions: ['cloud_config_changed', 'catalog_rls_disabled'],
        where: [{ field: 'outcome', equals: 'success' }],
        action_where: {
          cloud_config_changed: [
            { field: 'target_kind', in: ['audit_log', 'cloudtrail'] },
            { field: 'target_id', not_in_list: 'allowed_trails' },
          ],
        },
      },
      match: { threshold: { window: '30m', group_by: ['identity'], count: 2 } },
    });
    expect(withActionWhere.ok).toBe(true);
    if (withActionWhere.ok) {
      expect(ruleListNames(withActionWhere.document)).toEqual(['allowed_trails']);
    }

    // action_where referencing an unselected action must fail
    const badActionWhere = validateRuleDocument({
      ...baseRule,
      events: {
        actions: ['catalog_rls_disabled'],
        action_where: {
          cloud_config_changed: [{ field: 'target_kind', equals: 'audit_log' }],
        },
      },
      match: { single: {} },
    });
    expect(badActionWhere.ok).toBe(false);

    // Per-step sequence conditions and list references
    const stepFiltered = validateRuleDocument({
      key: 'step_filtered_sequence',
      title: 'Step filtered sequence',
      description: 'Validates per-step where and unless conditions.',
      severity: 'high',
      events: { actions: ['rate_limit_counted', 'bulk_read'] },
      match: {
        sequence: {
          by: 'network',
          window: '15m',
          steps: [
            { name: 'edge_block', actions: ['rate_limit_counted'] },
            {
              name: 'origin_success',
              actions: ['bulk_read'],
              count: 2,
              where: [{ field: 'outcome', equals: 'success' }],
              unless: [{ field: 'identity', in_list: 'allowed_crawlers' }],
            },
          ],
        },
      },
      alert: { subject: ['network'], title: 'Step filtered ({count} records)' },
    });
    expect(stepFiltered.ok).toBe(true);
    if (stepFiltered.ok) {
      expect(ruleListNames(stepFiltered.document)).toEqual(['allowed_crawlers']);
    }

    // threshold.distinct fallback accepts single-value fields and rejects set fields
    const distinctFallback = validateRuleDocument({
      key: 'distinct_fallback_rule',
      title: 'Distinct fallback rule',
      description: 'Validates fallback fields on distinct thresholds.',
      severity: 'high',
      events: { actions: ['sign_in_failed'] },
      match: {
        threshold: {
          window: '10m',
          group_by: ['network'],
          count: 5,
          distinct: [{ field: 'target_identity', fallback: ['identity', 'target_id'], count: 5 }],
        },
      },
      alert: { subject: ['network'], title: 'Spray ({count} records)' },
    });
    expect(distinctFallback.ok).toBe(true);

    const badDistinctFallback = validateRuleDocument({
      key: 'bad_distinct_fallback_rule',
      title: 'Bad distinct fallback rule',
      description: 'Rejects set fields inside distinct fallback.',
      severity: 'high',
      events: { actions: ['sign_in_failed'] },
      match: {
        threshold: {
          window: '10m',
          group_by: ['network'],
          count: 5,
          distinct: [{ field: 'target_identity', fallback: ['address_lists'], count: 5 }],
        },
      },
      alert: { subject: ['network'], title: 'Spray ({count} records)' },
    });
    expect(badDistinctFallback.ok).toBe(false);
  });
});
