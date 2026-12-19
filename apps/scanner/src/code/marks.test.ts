// Marks in scanned code: `nosemgrep` or `noopengrep`, with the rule ids it names and the reason after
// ` -- `, on the hit's line or alone on the line above. A mark suppresses a hit only when it names
// one of the rule's ids and gives a reason; the shapes are the ones acme.example's staging branch
// holds (counted read-only on 2026-12-10: 324 marks, 299 alone on the line above, 14 naming
// several ids, 2 with no reason).

import { describe, expect, it } from 'vitest';
import { MARK_REASON_MAX, judgeMark, judgeMarks, markFor } from './marks.js';

const lines = (...text: string[]): string[] => text;

describe('reading a mark', () => {
  it('takes a mark alone on the line above, or after code on the hit line', () => {
    const file = lines(
      '// nosemgrep: AIK_js_ssrf -- the host is fixed by the caller',
      'await fetch(target);',
      'await fetch(other); // noopengrep: panoptes-ts-ssrf -- reviewed: constant host',
      'const x = 1; // nosemgrep: panoptes-ts-ssrf -- for the line it is on',
      'await fetch(third);'
    );
    expect(markFor(file, 2)).toEqual({
      ids: ['AIK_js_ssrf'],
      reason: 'the host is fixed by the caller',
    });
    expect(markFor(file, 3)).toEqual({
      ids: ['panoptes-ts-ssrf'],
      reason: 'reviewed: constant host',
    });
    // A mark after code on the line above belongs to that line, not to the hit below it.
    expect(markFor(file, 5)).toBeUndefined();
  });

  it('reads several ids, every comment style, and a mark with no reason or no id', () => {
    const file = lines(
      '{/* nosemgrep: insecure-document-method, insecure-innerhtml -- test renders trusted markup */}',
      '<div dangerouslySetInnerHTML={{ __html: html }} />',
      '# nosemgrep: AIK_yaml_github-workflow-pull-request-target -- base commit only',
      'on: pull_request_target',
      '-- noopengrep: panoptes-sql-grant-to-public -- read-only view for the dashboard',
      'grant select on public.stats to public;',
      '// nosemgrep: AIK_ts_node_timing_attack',
      'return a === token;',
      '// nosemgrep',
      'return b === token;',
      '<!-- nosemgrep: panoptes-ts-inner-html-variable -- static page -->',
      '<p>x</p>'
    );
    expect(markFor(file, 2)?.ids).toEqual(['insecure-document-method', 'insecure-innerhtml']);
    expect(markFor(file, 2)?.reason).toBe('test renders trusted markup');
    expect(markFor(file, 4)?.reason).toBe('base commit only');
    expect(markFor(file, 6)).toEqual({
      ids: ['panoptes-sql-grant-to-public'],
      reason: 'read-only view for the dashboard',
    });
    expect(markFor(file, 8)).toEqual({ ids: ['AIK_ts_node_timing_attack'], reason: null });
    expect(markFor(file, 10)).toEqual({ ids: [], reason: null });
    expect(markFor(file, 12)?.reason).toBe('static page');
  });

  it('bounds the reason and keeps it storable', () => {
    const long = 'x'.repeat(MARK_REASON_MAX + 50);
    const file = lines(`// nosemgrep: panoptes-ts-ssrf -- ${long}`, 'fetch(a);');
    expect(markFor(file, 2)?.reason).toHaveLength(MARK_REASON_MAX);
    const nul = String.fromCharCode(0);
    const withNul = lines(`// nosemgrep: panoptes-ts-ssrf -- a${nul}b`, 'fetch(a);');
    expect(markFor(withNul, 2)?.reason).not.toContain(nul);
  });

  it('ignores the words in a string or a line with no comment', () => {
    const file = lines("const note = 'nosemgrep: panoptes-ts-ssrf -- not a comment';", 'fetch(a);');
    expect(markFor(file, 2)).toBeUndefined();
    expect(markFor(file, 1)).toBeUndefined();
  });
});

describe('judging a mark', () => {
  const ids = ['panoptes-ts-ssrf', 'opengrep:panoptes-ts-ssrf', 'AIK_js_ssrf'];
  it('suppresses with the reason only when an id of the rule is named and a reason given', () => {
    expect(judgeMark({ ids: ['AIK_js_ssrf'], reason: 'fixed host' }, ids)).toEqual({
      outcome: 'suppressed',
      reason: 'fixed host',
    });
    expect(judgeMark({ ids: ['opengrep:panoptes-ts-ssrf'], reason: 'fixed host' }, ids)).toEqual({
      outcome: 'suppressed',
      reason: 'fixed host',
    });
    expect(judgeMark({ ids: ['AIK_js_ssrf'], reason: null }, ids)).toEqual({
      outcome: 'no_reason',
    });
    expect(judgeMark({ ids: [], reason: 'everything here is fine' }, ids)).toEqual({
      outcome: 'other_rule',
    });
    expect(judgeMark({ ids: ['AIK_js_xss_location'], reason: 'reviewed' }, ids)).toEqual({
      outcome: 'other_rule',
    });
    expect(judgeMark(undefined, ids)).toEqual({ outcome: 'none' });
  });

  it('suppresses a finding of several lines only when every line is marked', () => {
    const ok = (reason: string) => ({ ids: ['AIK_js_ssrf'], reason });
    expect(judgeMarks([ok('fixed host'), ok('allow list')], ids)).toEqual({
      outcome: 'suppressed',
      reason: 'fixed host; allow list',
    });
    expect(judgeMarks([ok('same'), ok('same')], ids)).toEqual({
      outcome: 'suppressed',
      reason: 'same',
    });
    expect(judgeMarks([ok('fixed host'), undefined], ids)).toEqual({ outcome: 'none' });
    expect(judgeMarks([ok('fixed host'), { ids: ['AIK_js_ssrf'], reason: null }], ids)).toEqual({
      outcome: 'no_reason',
    });
  });
});
