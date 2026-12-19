import { describe, expect, it } from 'vitest';
import { compareDpkg, parseDpkgVersion } from './dpkg.js';

describe('compareDpkg', () => {
  it('orders as Debian Policy 5.6.12 says', () => {
    const ordered = [
      '1.0~rc1-1',
      '1.0-1',
      '1.0-1+deb12u1',
      '1.0-2',
      '1.0a-1',
      '1.0.1-1',
      '1.2-1',
      '1.10-1',
      '1:0.5-1',
    ];
    for (let k = 0; k + 1 < ordered.length; k += 1) {
      expect({
        a: ordered[k],
        b: ordered[k + 1],
        c: compareDpkg(ordered[k] ?? '', ordered[k + 1] ?? ''),
      }).toEqual({
        a: ordered[k],
        b: ordered[k + 1],
        c: -1,
      });
      expect(compareDpkg(ordered[k + 1] ?? '', ordered[k] ?? '')).toBe(1);
    }
    expect(compareDpkg('3.0.15-1~deb12u1', '3.0.15-1')).toBe(-1);
    expect(compareDpkg('2.36-9+deb12u7', '2.36-9+deb12u10')).toBe(-1);
    expect(compareDpkg('1.01', '1.1')).toBe(0);
    expect(compareDpkg('0:1.0', '1.0')).toBe(0);
    expect(compareDpkg('1.0~', '1.0')).toBe(-1);
  });

  it('refuses what is not a Debian version', () => {
    for (const text of ['', 'abc', 'x1.0', '1.0 2', '1:2:3:x y']) {
      expect(compareDpkg(text, '1.0')).toBeUndefined();
    }
    expect(parseDpkgVersion('2:1.2.3-4ubuntu1')).toEqual({
      epoch: 2,
      upstream: '1.2.3',
      revision: '4ubuntu1',
    });
  });
});
