import { describe, expect, it } from 'vitest';
import { crownJewelsSummarySchema, scoredKpi } from './attack-paths.js';

// The shape ctem.crown_jewels_summary returns, with synthetic values.
const summary = {
  as_of: '2026-07-01T12:00:00.000Z',
  counts: {
    cloud_crown_jewels: 2,
    dspm_sensitive_stores: 1,
    graph_marked_targets: 1,
    critical_services: 0,
    total_crown_jewels: 4,
    scored_open_findings: 5,
    findings_reaching_crown_jewels: 3,
    sla_breached_findings: 0,
    max_composite_score: 91.5,
    avg_composite_score: 44.2,
  },
  crown_jewels: [
    {
      origin: 'cloud_resource',
      name: { untrusted: true, text: 'acme-ledger-db' },
      detail: { untrusted: true, text: 'aws rds_instance' },
      exposure: 'private',
    },
  ],
  top_risks: [],
};

describe('attack path summary counts from CTEM scores', () => {
  it('reads the counts and shows findings that reach a crown jewel', () => {
    const { counts } = crownJewelsSummarySchema.parse(summary);
    expect(scoredKpi(counts, 'findings_reaching_crown_jewels')).toEqual({
      value: 3,
      tone: 'stop',
    });
    expect(scoredKpi(counts, 'sla_breached_findings')).toEqual({ value: 0, tone: 'neutral' });
  });

  it('never reports zero when no finding has been scored or the read has no data', () => {
    const { counts } = crownJewelsSummarySchema.parse(summary);
    const unscored = {
      ...counts,
      scored_open_findings: 0,
      findings_reaching_crown_jewels: 0,
      sla_breached_findings: 0,
    };
    for (const field of ['findings_reaching_crown_jewels', 'sla_breached_findings'] as const) {
      expect(scoredKpi(unscored, field)).toEqual({ value: 'Not scored', tone: 'neutral' });
      expect(scoredKpi(undefined, field)).toEqual({ value: '-', tone: 'neutral' });
    }
  });
});
