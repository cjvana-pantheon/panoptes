import { renderToStaticMarkup } from 'react-dom/server';
import { createElement } from 'react';
import { describe, expect, it } from 'vitest';
import {
  PathChips,
  SteppedAttackPath,
  edgeVerb,
  formatCapMicros,
  formatMicros,
  nodeKindLabel,
  safeJsonParse,
} from './parity-ui.js';

describe('parity backstage helpers', () => {
  it('formats micro-dollar amounts and whole-dollar caps cleanly', () => {
    expect(formatMicros(0)).toBe('$0.00');
    expect(formatMicros(125_000)).toBe('$0.13');
    expect(formatMicros(2_500)).toBe('$0.0025');
    expect(formatMicros(12_340_000)).toBe('$12.34');
    expect(formatCapMicros(100_000_000)).toBe('$100');
    expect(formatCapMicros(10_500_000)).toBe('$10.50');
  });

  it('maps closed graph edge and node kinds to readable labels', () => {
    expect(edgeVerb('may_call')).toBe('calls');
    expect(edgeVerb('acts_as')).toBe('acts as');
    expect(edgeVerb('may_write')).toBe('writes');
    expect(edgeVerb(null)).toBe('');
    expect(nodeKindLabel('edge_function')).toBe('Edge function');
    expect(nodeKindLabel('db_function')).toBe('DB function');
  });

  it('parses valid json and returns null on malformed input', () => {
    expect(safeJsonParse('{"ok":true}')).toEqual({ ok: true });
    expect(safeJsonParse('{bad')).toBeNull();
  });

  it('renders untrusted attack path labels escaped inside ph-no-capture', () => {
    const xss = '<img src=x onerror=alert(1)>';
    const steps = [
      {
        kind: 'entry',
        label: { untrusted: true as const, text: 'An anonymous visitor' },
        via: null,
      },
      { kind: 'edge_function', label: { untrusted: true as const, text: xss }, via: 'may_call' },
      {
        kind: 'table',
        label: { untrusted: true as const, text: 'public.billing_accounts' },
        via: 'may_write',
      },
    ];
    const chipsHtml = renderToStaticMarkup(createElement(PathChips, { steps }));
    expect(chipsHtml).toContain('ph-no-capture');
    expect(chipsHtml).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(chipsHtml).not.toContain('<img ');

    const diagramHtml = renderToStaticMarkup(createElement(SteppedAttackPath, { steps }));
    expect(diagramHtml).toContain('ph-no-capture');
    expect(diagramHtml).toContain('calls');
    expect(diagramHtml).toContain('writes');
    expect(diagramHtml).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(diagramHtml).not.toContain('<img ');
  });
});
