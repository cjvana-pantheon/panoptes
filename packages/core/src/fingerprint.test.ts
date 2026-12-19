import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { fingerprint, codeAnchor } from './fingerprint.js';

describe('stable report locations', () => {
  const parts = { source: 'a', ruleId: 'bc', assetKey: 'd' };
  it('prefixes the four UTF-8 lengths separately', () => {
    const expected = createHash('sha256')
      .update(
        Buffer.from([0, 0, 0, 1, 97, 0, 0, 0, 2, 98, 99, 0, 0, 0, 1, 100, 0, 0, 0, 2, 195, 169])
      )
      .digest('hex');
    expect(fingerprint({ ...parts, anchor: String.fromCharCode(233) })).toBe(expected);
    expect(fingerprint(parts)).toBe(fingerprint({ ...parts, anchor: '' }));
    expect(fingerprint(parts)).not.toBe(fingerprint({ ...parts, source: 'ab', ruleId: 'c' }));
  });
  it('normalizes whitespace and distinguishes repeated excerpts', () => {
    const one = codeAnchor('file.ts', 'one two');
    expect(codeAnchor('file.ts', ' one\n two ')).toBe(one);
    expect(codeAnchor('file.ts', 'one two', 1)).not.toBe(one);
    expect(codeAnchor('other.ts', 'one two')).not.toBe(one);
    for (const n of [-1, 0.5, Infinity])
      expect(() => codeAnchor('file.ts', '', n)).toThrow(RangeError);
  });
});
