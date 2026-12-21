import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import type { FindingReachability } from '@panoptes/core/reachability';
import {
  ReachabilityCard,
  formatImportSiteCitation,
  formatTransitiveChain,
  reachabilityConfidenceLabel,
  reachabilityDependencySummary,
  reachabilityEcosystemLabel,
  reachabilityPillDisplay,
  resolveFindingReachability,
  symbolReachabilityDisplay,
} from './reachability-badge.js';

const PROD_FIXTURE: FindingReachability = {
  status: 'direct_prod_imported',
  confidence: 'high',
  package_name: '@northwind/ledger-client',
  ecosystem: 'npm',
  direct_dependency: true,
  dev_dependency: false,
  prod_import_count: 3,
  test_import_count: 1,
  import_sites: [
    { path: 'apps/api/src/orders.ts', line: 7, scope: 'prod' },
    { path: 'apps/api/src/refunds.ts', line: 14, scope: 'prod' },
  ],
  rationale: 'Imported in 3 production source sites (first: apps/api/src/orders.ts:7).',
};

describe('reachability badge view helpers', () => {
  it('maps all four reachability statuses to concise badges and brand tones', () => {
    expect(reachabilityPillDisplay(null)).toBeNull();
    expect(reachabilityPillDisplay(undefined)).toBeNull();

    expect(reachabilityPillDisplay(PROD_FIXTURE)).toEqual({
      label: 'Prod imported',
      tone: 'stop',
      title: PROD_FIXTURE.rationale,
      dot: true,
    });

    expect(
      reachabilityPillDisplay({
        ...PROD_FIXTURE,
        status: 'dev_or_test_only',
        prod_import_count: 0,
        test_import_count: 2,
      })
    ).toMatchObject({
      label: 'Test/dev only',
      tone: 'neutral',
      dot: false,
    });

    expect(
      reachabilityPillDisplay({
        ...PROD_FIXTURE,
        status: 'not_imported_in_source',
        confidence: 'medium',
        prod_import_count: 0,
        test_import_count: 0,
        import_sites: [],
      })
    ).toMatchObject({
      label: 'Unused direct dep',
      tone: 'warn',
      dot: false,
    });

    expect(
      reachabilityPillDisplay({
        ...PROD_FIXTURE,
        status: 'transitive_or_unknown',
        confidence: 'low',
        direct_dependency: false,
        dev_dependency: false,
        prod_import_count: 0,
        test_import_count: 0,
        import_sites: [],
      })
    ).toMatchObject({
      label: 'Transitive',
      tone: 'neutral',
      dot: false,
    });
  });

  it('resolves reachability from direct capability fields or untrusted evidence JSON', () => {
    expect(resolveFindingReachability(PROD_FIXTURE, null)).toEqual(PROD_FIXTURE);
    expect(
      resolveFindingReachability(null, {
        untrusted: true,
        text: JSON.stringify({ engine: 'osv_scanner', reachability: PROD_FIXTURE }),
      })
    ).toEqual(PROD_FIXTURE);
    expect(resolveFindingReachability(undefined, { untrusted: true, text: '{}' })).toBeNull();
    expect(resolveFindingReachability(null, undefined)).toBeNull();
  });

  it('formats import site citations, confidence labels, ecosystems, and manifest scope', () => {
    expect(
      formatImportSiteCitation({ path: 'services/api/main.py', line: 42, scope: 'prod' })
    ).toBe('services/api/main.py:42');
    expect(reachabilityConfidenceLabel('high')).toBe('High confidence');
    expect(reachabilityConfidenceLabel('medium')).toBe('Medium confidence');
    expect(reachabilityConfidenceLabel('low')).toBe('Low confidence');

    expect(reachabilityEcosystemLabel('npm')).toBe('npm');
    expect(reachabilityEcosystemLabel('pypi')).toBe('PyPI');
    expect(reachabilityEcosystemLabel('go')).toBe('Go');
    expect(reachabilityEcosystemLabel('cargo')).toBe('Cargo');
    expect(reachabilityEcosystemLabel('unknown')).toBe('Unknown');

    expect(reachabilityDependencySummary(PROD_FIXTURE)).toBe('Direct dependency');
    expect(
      reachabilityDependencySummary({
        ...PROD_FIXTURE,
        direct_dependency: true,
        dev_dependency: true,
      })
    ).toBe('Direct and dev dependency');
    expect(
      reachabilityDependencySummary({
        ...PROD_FIXTURE,
        direct_dependency: false,
        dev_dependency: true,
      })
    ).toBe('Dev dependency only');
    expect(
      reachabilityDependencySummary({
        ...PROD_FIXTURE,
        direct_dependency: false,
        dev_dependency: false,
      })
    ).toBe('Transitive (not declared directly)');
    expect(
      reachabilityDependencySummary({
        ...PROD_FIXTURE,
        direct_dependency: null,
        dev_dependency: null,
      })
    ).toBe('Manifest declaration unavailable');
  });

  it('formats transitive dependency chains and symbol reachability pills cleanly', () => {
    expect(formatTransitiveChain(undefined)).toBeNull();
    expect(formatTransitiveChain([])).toBeNull();
    expect(formatTransitiveChain(['multer', 'busboy', 'dicer'])).toBe('multer -> busboy -> dicer');

    expect(symbolReachabilityDisplay(null)).toBeNull();
    expect(symbolReachabilityDisplay(PROD_FIXTURE)).toBeNull();
    expect(
      symbolReachabilityDisplay({ ...PROD_FIXTURE, symbol_reachability: 'symbol_unknown' })
    ).toBeNull();
    expect(
      symbolReachabilityDisplay({
        ...PROD_FIXTURE,
        symbol_reachability: 'symbol_invoked_in_prod',
      })
    ).toEqual({
      label: 'Vulnerable symbol invoked',
      tone: 'stop',
      dot: true,
    });
    expect(
      symbolReachabilityDisplay({
        ...PROD_FIXTURE,
        symbol_reachability: 'package_imported_symbol_unused',
      })
    ).toEqual({
      label: 'Symbol not matched statically',
      tone: 'warn',
      dot: false,
    });

    const symbolHtml = renderToStaticMarkup(
      createElement(ReachabilityCard, {
        reachability: {
          ...PROD_FIXTURE,
          package_name: 'lodash',
          symbol_reachability: 'package_imported_symbol_unused',
          vulnerable_symbols: ['template'],
          invoked_symbols: [],
          rationale:
            'Package lodash imported in prod, but vulnerable symbol template() was not matched statically (verify dynamic usage before dismissing).',
        },
      })
    );
    expect(symbolHtml).toContain('Symbol not matched statically');
    expect(symbolHtml).toContain('template()');

    const chainHtml = renderToStaticMarkup(
      createElement(ReachabilityCard, {
        reachability: {
          ...PROD_FIXTURE,
          status: 'transitive_or_unknown',
          confidence: 'medium',
          package_name: 'dicer',
          direct_dependency: false,
          dev_dependency: false,
          prod_import_count: 0,
          test_import_count: 0,
          import_sites: [],
          transitive_chain: ['multer', 'busboy', 'dicer'],
          via_direct_prod_import: true,
          rationale:
            'Transitive via prod-imported direct dependency: multer -> busboy -> dicer (imported at src/upload.ts:14).',
        },
      })
    );
    expect(chainHtml).toContain('Transitive dependency chain');
    expect(chainHtml).toContain('Root imported in prod');
    expect(chainHtml).toContain('multer -&gt; busboy -&gt; dicer');
  });
});
