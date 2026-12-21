import { describe, expect, it } from 'vitest';
import {
  REACHABILITY_RISK_DELTAS,
  REACHABILITY_STATUSES,
  REACHABILITY_SYMBOL_STATUSES,
  extractFindingReachability,
  findingReachabilitySchema,
} from './reachability.js';
import { untrustedJson } from './untrusted.js';

const SAMPLE_REACHABILITY = {
  status: 'direct_prod_imported' as const,
  confidence: 'high' as const,
  package_name: 'lodash',
  ecosystem: 'npm' as const,
  direct_dependency: true,
  dev_dependency: false,
  prod_import_count: 2,
  test_import_count: 1,
  import_sites: [
    { path: 'src/api/orders.ts', line: 3, scope: 'prod' as const },
    { path: 'src/lib/merge.ts', line: 12, scope: 'prod' as const },
  ],
  rationale: 'Imported in 2 production source site(s) (first: src/api/orders.ts:3).',
};

describe('findingReachabilitySchema', () => {
  it('validates canonical reachability evidence and rejects out-of-bounds payloads', () => {
    expect(REACHABILITY_STATUSES).toEqual([
      'direct_prod_imported',
      'dev_or_test_only',
      'not_imported_in_source',
      'transitive_or_unknown',
    ]);
    expect(REACHABILITY_RISK_DELTAS).toEqual({
      direct_prod_imported: 10,
      dev_or_test_only: -15,
      not_imported_in_source: -8,
      transitive_or_unknown: 0,
    });

    const parsed = findingReachabilitySchema.parse(SAMPLE_REACHABILITY);
    expect(parsed).toEqual(SAMPLE_REACHABILITY);

    expect(
      findingReachabilitySchema.safeParse({
        ...SAMPLE_REACHABILITY,
        package_name: 'a'.repeat(201),
      }).success
    ).toBe(false);

    expect(
      findingReachabilitySchema.safeParse({
        ...SAMPLE_REACHABILITY,
        rationale: 'r'.repeat(301),
      }).success
    ).toBe(false);

    expect(
      findingReachabilitySchema.safeParse({
        ...SAMPLE_REACHABILITY,
        import_sites: Array.from({ length: 6 }, (_, i) => ({
          path: `src/f${String(i)}.ts`,
          line: i + 1,
          scope: 'prod',
        })),
      }).success
    ).toBe(false);

    expect(
      findingReachabilitySchema.safeParse({
        ...SAMPLE_REACHABILITY,
        import_sites: [{ path: 'src/a.ts', line: 0, scope: 'prod' }],
      }).success
    ).toBe(false);

    expect(
      findingReachabilitySchema.safeParse({
        ...SAMPLE_REACHABILITY,
        prod_import_count: -1,
      }).success
    ).toBe(false);
  });

  it('extracts reachability safely from plain JSONB objects, JSON strings, and untrusted JSON wrappers', () => {
    expect(
      extractFindingReachability({ engine: 'osv_scanner', reachability: SAMPLE_REACHABILITY })
    ).toEqual(SAMPLE_REACHABILITY);
    expect(
      extractFindingReachability(JSON.stringify({ reachability: SAMPLE_REACHABILITY }))
    ).toEqual(SAMPLE_REACHABILITY);
    expect(
      extractFindingReachability(
        untrustedJson({ engine: 'trivy', reachability: SAMPLE_REACHABILITY })
      )
    ).toEqual(SAMPLE_REACHABILITY);

    expect(extractFindingReachability(null)).toBeNull();
    expect(extractFindingReachability(undefined)).toBeNull();
    expect(extractFindingReachability('not-json')).toBeNull();
    expect(extractFindingReachability({ engine: 'osv_scanner' })).toBeNull();
    expect(extractFindingReachability({ reachability: { status: 'invalid' } })).toBeNull();
  });

  it('validates optional symbol reachability and transitive chain fields while staying backwards compatible', () => {
    expect(REACHABILITY_SYMBOL_STATUSES).toEqual([
      'symbol_invoked_in_prod',
      'package_imported_symbol_unused',
      'symbol_unknown',
    ]);

    const enriched = {
      ...SAMPLE_REACHABILITY,
      symbol_reachability: 'symbol_invoked_in_prod' as const,
      vulnerable_symbols: ['template', 'merge'],
      invoked_symbols: ['merge'],
      transitive_chain: ['multer', 'busboy', 'dicer'],
      via_direct_prod_import: true,
    };
    expect(findingReachabilitySchema.parse(enriched)).toEqual(enriched);

    expect(
      findingReachabilitySchema.safeParse({
        ...SAMPLE_REACHABILITY,
        symbol_reachability: 'invalid_symbol_state',
      }).success
    ).toBe(false);

    expect(
      findingReachabilitySchema.safeParse({
        ...SAMPLE_REACHABILITY,
        vulnerable_symbols: Array.from({ length: 9 }, (_, i) => `fn_${String(i)}`),
      }).success
    ).toBe(false);

    expect(
      findingReachabilitySchema.safeParse({
        ...SAMPLE_REACHABILITY,
        vulnerable_symbols: ['s'.repeat(121)],
      }).success
    ).toBe(false);

    expect(
      findingReachabilitySchema.safeParse({
        ...SAMPLE_REACHABILITY,
        transitive_chain: Array.from({ length: 9 }, (_, i) => `pkg-${String(i)}`),
      }).success
    ).toBe(false);

    expect(
      findingReachabilitySchema.safeParse({
        ...SAMPLE_REACHABILITY,
        transitive_chain: ['p'.repeat(161)],
      }).success
    ).toBe(false);
  });
});
