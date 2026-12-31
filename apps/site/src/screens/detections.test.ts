import { describe, expect, it } from 'vitest';
import { formatRuleSubjects, ruleSubjectsOf } from './detections.js';

describe('DetectionsScreen subject helpers', () => {
  it('extracts valid alert subjects including target from a rule JSON document', () => {
    const doc = JSON.stringify({
      key: 'share_token_probing',
      alert: { subject: ['target'], title: 'Share token probing' },
    });
    expect(ruleSubjectsOf(doc)).toEqual(['target']);
    expect(formatRuleSubjects(['target'])).toBe('Target (target_kind:target_id)');
    expect(formatRuleSubjects(['user_agent'])).toBe('User-Agent');
    expect(formatRuleSubjects(['identity', 'network'])).toBe('Identity, Network');
    expect(ruleSubjectsOf(JSON.stringify({ alert: { subject: ['user_agent'] } }))).toEqual([
      'user_agent',
    ]);
  });

  it('returns an empty list for malformed JSON or unknown subjects', () => {
    expect(ruleSubjectsOf('not json')).toEqual([]);
    expect(ruleSubjectsOf(JSON.stringify({ alert: { subject: ['unknown'] } }))).toEqual([]);
  });
});
