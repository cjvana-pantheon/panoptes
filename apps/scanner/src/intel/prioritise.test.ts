// A finding's severity from its advisory and the signals (match.ts prioritised and exploitSources):
// CISA KEV makes it critical; a high EPSS score or a public exploit raises it one step, once
// whichever of the two holds.

import { describe, expect, it } from 'vitest';
import { exploitSourcesOf, prioritised } from './match.js';

describe('prioritised', () => {
  it('raises a finding one step when a public exploit is known, and KEV to critical', () => {
    expect(prioritised('medium', false, null)).toBe('medium');
    expect(prioritised('medium', false, null, true)).toBe('high');
    expect(prioritised(null, false, null, true)).toBe('high');
    expect(prioritised('high', false, null, true)).toBe('critical');
    expect(prioritised('low', false, 0.9, true)).toBe('medium');
    expect(prioritised('low', true, null, false)).toBe('critical');
  });
});

describe('exploitSourcesOf', () => {
  it('names CISA KEV and each collection that holds one of the CVEs, once each', () => {
    const signals = new Map([
      ['CVE-2021-44228', { kev: true, exploit_sources: ['metasploit', 'exploit_db'] }],
      ['CVE-2021-45046', { kev: false, exploit_sources: ['exploit_db', 'nuclei_templates'] }],
      ['CVE-2020-0001', { kev: false, exploit_sources: [] }],
    ]);
    expect(exploitSourcesOf(['CVE-2021-44228', 'CVE-2021-45046'], signals)).toEqual([
      'cisa_kev',
      'exploit_db',
      'metasploit',
      'nuclei_templates',
    ]);
    expect(exploitSourcesOf(['CVE-2020-0001', 'CVE-2099-1'], signals)).toEqual([]);
  });
});
