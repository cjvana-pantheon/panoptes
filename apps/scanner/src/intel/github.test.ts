// GitHub's version ranges as OSV range events, and an advisory in the OSV shape the platform stores.

import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { osvShape, rangeEvents } from './github.js';
import { affectedSchema, verdict } from './range.js';

describe('GitHub advisories', () => {
  it('turns each comparator GitHub writes into OSV events', () => {
    expect(rangeEvents('>= 7.5.0, < 8.0.0')).toEqual([{ introduced: '7.5.0' }, { fixed: '8.0.0' }]);
    expect(rangeEvents('< 8.0.2')).toEqual([{ introduced: '0' }, { fixed: '8.0.2' }]);
    expect(rangeEvents('<= 3.1.0')).toEqual([{ introduced: '0' }, { last_affected: '3.1.0' }]);
    expect(rangeEvents('= 1.0.0')).toEqual([{ introduced: '1.0.0' }, { last_affected: '1.0.0' }]);
    expect(rangeEvents('> 1.0.0')).toBeUndefined();
  });

  it('stores an advisory so the matcher decides it by package and range', () => {
    const record = osvShape({
      ghsa_id: 'GHSA-aaaa-bbbb-cccc',
      cve_id: 'CVE-2026-1',
      type: 'unreviewed',
      severity: 'high',
      updated_at: '2026-12-01T00:00:00Z',
      identifiers: [
        { type: 'GHSA', value: 'GHSA-aaaa-bbbb-cccc' },
        { type: 'CVE', value: 'CVE-2026-1' },
      ],
      vulnerabilities: [
        { package: { ecosystem: 'rust', name: 'bumpalo' }, vulnerable_version_range: '< 3.11.1' },
        { package: { ecosystem: 'npm', name: 'odd' }, vulnerable_version_range: '> 1.0.0' },
      ],
    });
    expect(record).toMatchObject({
      id: 'GHSA-aaaa-bbbb-cccc',
      aliases: ['CVE-2026-1'],
      database_specific: { severity: 'HIGH' },
    });
    const affected = z.array(affectedSchema).parse(
      (record.affected ?? []).map((entry) => ({
        ecosystem: entry.package?.ecosystem,
        package: entry.package?.name,
        versions: [],
        ranges: entry.ranges,
      }))
    );
    expect(verdict(affected, 'cargo', 'bumpalo', '3.11.0')).toBe('affected');
    expect(verdict(affected, 'cargo', 'bumpalo', '3.20.3')).toBe('unaffected');
    // A range OSV cannot say keeps GitHub's verdict, as an OSV range the platform cannot order does.
    expect(verdict(affected, 'npm', 'odd', '2.0.0')).toBe('unknown');
  });
});
