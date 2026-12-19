import { describe, expect, it } from 'vitest';
import { compareApk, parseApkVersion } from './apk.js';

function ascending(ordered: readonly string[]): void {
  for (let k = 0; k + 1 < ordered.length; k += 1) {
    const a = ordered[k] ?? '';
    const b = ordered[k + 1] ?? '';
    expect({ a, b, c: compareApk(a, b) }).toEqual({ a, b, c: -1 });
    expect({ a: b, b: a, c: compareApk(b, a) }).toEqual({ a: b, b: a, c: 1 });
  }
}

describe('compareApk', () => {
  it('orders numbers numerically and the build revision last', () => {
    ascending(['3.3.0-r3', '3.3.1-r0', '3.3.1-r3', '3.3.2-r0', '3.3.2-r1', '3.3.10-r0']);
    ascending(['1.36.1-r29', '1.36.1-r31', '1.37.0-r12']);
    ascending(['20240705-r0', '20241121-r1']);
    expect(compareApk('3.3.2', '3.3.2-r0')).toBe(0);
  });

  it('puts alpha, beta, pre, rc before no suffix and cvs, svn, git, hg, p after', () => {
    ascending([
      '1.2.3_alpha',
      '1.2.3_alpha2',
      '1.2.3_beta1',
      '1.2.3_pre1',
      '1.2.3_rc1',
      '1.2.3',
      '1.2.3_cvs20230101',
      '1.2.3_svn1',
      '1.2.3_git20240405',
      '1.2.3_hg1',
      '1.2.3_p1',
      '1.2.3_p2',
    ]);
    ascending(['2.4.7-r0', '2.4.7_p20230109-r0']);
    ascending(['0.9.1_git20230830-r0', '0.9.1_git20231114-r0', '0.9.2-r0']);
  });

  it('puts a letter after the numbers it follows, and a longer number list after a shorter', () => {
    ascending(['1.1.1w-r0', '1.1.1x-r0', '1.1.2-r0']);
    ascending(['2.4-r0', '2.4a-r0', '2.4.1-r0']);
    ascending(['1.0', '1.0.0']);
  });

  it('compares a later number with a leading zero as text, as Gentoo does', () => {
    ascending(['1.01', '1.1']);
    ascending(['1.001', '1.01']);
  });

  it('cannot order a hash alone, and refuses what is not an apk version', () => {
    expect(compareApk('1.0~abc1-r0', '1.0~def2-r0')).toBeUndefined();
    expect(compareApk('1.0~abc1-r0', '1.0~abc1-r0')).toBe(0);
    for (const text of ['', 'abc', 'v1.0', '1.0_foo1', '1.0-1', '1.0 2', '1..2', '1.0A']) {
      expect({ text, c: compareApk(text, '1.0') }).toEqual({ text, c: undefined });
    }
    expect(parseApkVersion('1.2.3a_rc1_p2~ab12-r4')).toEqual({
      numbers: ['1', '2', '3'],
      letter: 'a',
      suffixes: [
        { name: 'rc', number: 1 },
        { name: 'p', number: 2 },
      ],
      hash: 'ab12',
      revision: 4,
    });
  });
});
