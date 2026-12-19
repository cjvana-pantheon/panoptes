// The refinement rule: where a matched package ships, and how far that lowers its finding.

import { describe, expect, it } from 'vitest';
import { lowestFix, refinedSeverity, shipping } from './refine.js';

describe('shipping', () => {
  it('ships when any hit is prod or unknown', () => {
    expect(
      shipping(
        [
          { scope: 'dev', importers: [], sourcePath: 'pnpm-lock.yaml' },
          { scope: 'prod', importers: ['apps/hub'], sourcePath: 'pnpm-lock.yaml' },
        ],
        []
      )
    ).toEqual({ scope: 'prod', reason: null, shippedIn: ['apps/hub'] });
    expect(
      shipping([{ scope: 'unknown', importers: [], sourcePath: 'native/Cargo.lock' }], [])
    ).toEqual({ scope: 'unknown', reason: null, shippedIn: [] });
    expect(
      shipping(
        [
          { scope: 'unknown', importers: [], sourcePath: 'deno.lock' },
          { scope: 'prod', importers: ['apps/hub'], sourcePath: 'pnpm-lock.yaml' },
        ],
        []
      )
    ).toEqual({ scope: 'prod', reason: null, shippedIn: ['apps/hub'] });
    expect(
      shipping(
        [
          { scope: 'unknown', importers: [], sourcePath: 'deno.lock' },
          { scope: 'prod', importers: ['tools/canary'], sourcePath: 'pnpm-lock.yaml' },
        ],
        ['tools']
      )
    ).toEqual({ scope: 'unknown', reason: null, shippedIn: ['tools/canary'] });
  });

  it('is dev-only when every hit is dev', () => {
    expect(
      shipping(
        [
          { scope: 'dev', importers: [], sourcePath: 'pnpm-lock.yaml' },
          { scope: 'dev', importers: [], sourcePath: 'plugins/ui/pnpm-lock.yaml' },
        ],
        []
      )
    ).toEqual({ scope: 'dev', reason: 'dev_only', shippedIn: [] });
  });

  it('does not ship when every prod importer sits under a not-shipped root', () => {
    expect(
      shipping(
        [
          { scope: 'prod', importers: ['tools/canary'], sourcePath: 'pnpm-lock.yaml' },
          { scope: 'prod', importers: ['.'], sourcePath: 'tools/odd/package-lock.json' },
        ],
        ['tools']
      )
    ).toEqual({
      scope: 'prod',
      reason: 'not_shipped',
      shippedIn: ['tools/canary', 'tools/odd'],
    });
    expect(
      shipping(
        [{ scope: 'prod', importers: ['apps/hub', 'tools/canary'], sourcePath: 'pnpm-lock.yaml' }],
        ['tools/']
      ).reason
    ).toBeNull();
  });
});

describe('refinedSeverity', () => {
  it('lowers a package that does not ship two levels, never below low', () => {
    expect(refinedSeverity('critical', { reason: 'dev_only', kev: false, malicious: false })).toBe(
      'medium'
    );
    expect(refinedSeverity('high', { reason: 'dev_only', kev: false, malicious: false })).toBe(
      'low'
    );
    expect(refinedSeverity('medium', { reason: 'not_shipped', kev: false, malicious: false })).toBe(
      'low'
    );
    expect(refinedSeverity('low', { reason: 'dev_only', kev: false, malicious: false })).toBe(
      'low'
    );
  });

  it('leaves a shipping package as the signals made it', () => {
    expect(refinedSeverity('high', { reason: null, kev: false, malicious: false })).toBe('high');
  });

  it('never lowers a known-exploited advisory below high', () => {
    expect(refinedSeverity('critical', { reason: 'dev_only', kev: true, malicious: false })).toBe(
      'high'
    );
  });

  it('never lowers a malicious-package record', () => {
    expect(refinedSeverity('critical', { reason: 'dev_only', kev: false, malicious: true })).toBe(
      'critical'
    );
  });
});

describe('lowestFix', () => {
  const affected = [
    {
      ecosystem: 'npm',
      package: 'undici',
      versions: [],
      ranges: [
        { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '6.23.0' }] },
        { type: 'SEMVER', events: [{ introduced: '7.0.0' }, { fixed: '7.18.2' }] },
      ],
    },
  ];

  it('takes the fix of the range that holds each installed version, the highest across them', () => {
    expect(lowestFix(affected, 'npm', 'undici', ['6.21.0'])).toBe('6.23.0');
    expect(lowestFix(affected, 'npm', 'undici', ['7.10.0'])).toBe('7.18.2');
    expect(lowestFix(affected, 'npm', 'undici', ['6.21.0', '7.10.0'])).toBe('7.18.2');
  });

  it('names no fix when a version has none', () => {
    const open = [
      {
        ecosystem: 'npm',
        package: 'x',
        versions: [],
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }],
      },
    ];
    expect(lowestFix(open, 'npm', 'x', ['1.0.0'])).toBeNull();
  });
});
