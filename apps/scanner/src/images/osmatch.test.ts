import { describe, expect, it } from 'vitest';
import type { Affected } from '../intel/range.js';
import { osFixed, osVerdict } from './osmatch.js';

const DEBIAN: Affected[] = [
  {
    ecosystem: 'Debian:12',
    package: 'openssl',
    ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.15-1~deb12u1' }] }],
    versions: [],
  },
  {
    ecosystem: 'Debian:11',
    package: 'openssl',
    ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.1.1w-0+deb11u1' }] }],
    versions: [],
  },
];

describe('osVerdict and osFixed', () => {
  it('orders Debian versions itself, by the release named', () => {
    expect(osVerdict(DEBIAN, 'Debian:12', 'openssl', '3.0.14-1~deb12u2')).toBe('affected');
    expect(osVerdict(DEBIAN, 'Debian:12', 'openssl', '3.0.15-1~deb12u1')).toBe('unaffected');
    expect(osVerdict(DEBIAN, 'Debian:12', 'openssl', '3.0.16-1~deb12u1')).toBe('unaffected');
    expect(osVerdict(DEBIAN, 'Debian:12', 'zlib', '1.0-1')).toBe('unaffected');
    expect(osFixed(DEBIAN, 'Debian:12', 'openssl')).toEqual(['3.0.15-1~deb12u1']);
  });

  it('orders Alpine versions itself too, and an exact listed version is affected', () => {
    const alpine: Affected[] = [
      {
        ecosystem: 'Alpine:v3.20',
        package: 'openssl',
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '3.3.0' }, { fixed: '3.3.2-r0' }] }],
        versions: ['3.3.1-r0'],
      },
    ];
    expect(osVerdict(alpine, 'Alpine:v3.20', 'openssl', '3.3.0-r3')).toBe('affected');
    expect(osVerdict(alpine, 'Alpine:v3.20', 'openssl', '3.3.1-r0')).toBe('affected');
    expect(osVerdict(alpine, 'Alpine:v3.20', 'openssl', '3.3.2-r0')).toBe('unaffected');
    expect(osVerdict(alpine, 'Alpine:v3.20', 'openssl', '3.2.2-r1')).toBe('unaffected');
    expect(osVerdict(alpine, 'Alpine:v3.20', 'openssl', 'not-a-version')).toBe('unknown');
    expect(osFixed(alpine, 'Alpine:v3.20', 'openssl')).toEqual(['3.3.2-r0']);
  });

  it('is unknown for a version or a bound it cannot order', () => {
    const odd: Affected[] = [
      {
        ecosystem: 'Debian:12',
        package: 'x',
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: 'not a version' }] }],
        versions: [],
      },
    ];
    expect(osVerdict(odd, 'Debian:12', 'x', '1.0-1')).toBe('unknown');
    expect(osVerdict(DEBIAN, 'Debian:12', 'openssl', 'weird')).toBe('unknown');
  });
});
