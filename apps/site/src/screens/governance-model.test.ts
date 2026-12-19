import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  caption,
  classes,
  decisionSchema,
  grantStates,
  labelStates,
  parseIds,
  quantity,
} from './governance-model.js';

describe('governance review editor', () => {
  it('allows a blank scope and normalizes pasted IDs', () => {
    const first = randomUUID();
    const second = randomUUID();
    expect(parseIds('  \n   ')).toEqual([]);
    expect(parseIds('  ' + first.toUpperCase() + ',\n  ' + second + '\n')).toEqual([first, second]);
  });
  it('rejects mistyped IDs, an empty comma list and duplicates', () => {
    const id = randomUUID();
    expect(parseIds(id + ',unknown')).toBeNull();
    expect(parseIds(' , , ')).toBeNull();
    expect(parseIds(id + '\n' + id.toUpperCase())).toBeNull();
  });
  it('accepts the maximum size and rejects larger scopes', () => {
    const ids = Array.from({ length: 250 }, () => randomUUID());
    expect(parseIds(ids.join(' '))).toEqual(ids);
    expect(parseIds([...ids, randomUUID()].join(' '))).toBeNull();
  });
  it('labels every class and review state in the interface', () => {
    for (const item of [
      ...classes,
      ...grantStates,
      ...labelStates,
      'user',
      'api_key',
      'keep',
      'due',
    ]) {
      expect(caption(item)).toMatch(/^[A-Z]/);
      expect(caption(item)).not.toContain('_');
    }
    expect(quantity(1, 'entry', 'entries')).toBe('1 entry');
    expect(quantity(2, 'entry', 'entries')).toBe('2 entries');
    expect(quantity(0, 'review')).toBe('0 reviews');
  });
  it('rejects invalid decision metadata before it is displayed', () => {
    const sample = {
      id: '3',
      kind: 'grant',
      subject: 'a'.repeat(64),
      revision: 'b'.repeat(64),
      decision: 'keep',
      reviewer_id: randomUUID(),
      reviewed_at: '2026-08-01T01:00:00Z',
      expires_at: '2026-08-12T01:00:00Z',
      reason: { untrusted: true, text: 'Weekly rotation' },
    };
    expect(decisionSchema.parse(sample)).toEqual(sample);
    expect(decisionSchema.safeParse({ ...sample, reason: 'Weekly rotation' }).success).toBe(false);
    expect(decisionSchema.safeParse({ ...sample, reviewer_id: 'example' }).success).toBe(false);
    expect(decisionSchema.safeParse({ ...sample, decision: 'invalid' }).success).toBe(false);
  });
});
