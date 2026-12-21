import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { OneTimeTokenReveal, maskOneTimeToken } from './tokens.js';

const SAMPLE_SECRET = 'panoptes_Ab12Cd34_SecretTail99887766554433221100AA';

describe('accessible one-time API token masking (/tokens)', () => {
  it('masks freshly minted panoptes tokens to panoptes_...**** without leaking secret material', () => {
    expect(maskOneTimeToken(SAMPLE_SECRET)).toBe('panoptes_...****');
    expect(maskOneTimeToken('opaque-token-value')).toBe('****');
  });

  it('renders masked by default inside aria-live="off" with aria-pressed Show/Hide toggle', () => {
    const html = renderToStaticMarkup(
      createElement(OneTimeTokenReveal, {
        name: 'CI uploader',
        value: SAMPLE_SECRET,
        expiresAt: '2027-01-15T00:00:00.000Z',
        revealed: false,
        copy: 'idle',
        onToggleReveal: () => undefined,
        onCopy: () => undefined,
        onDone: () => undefined,
      })
    );

    expect(html).toContain('data-testid="token-value"');
    expect(html).toContain('data-masked="true"');
    expect(html).toContain('aria-live="off"');
    expect(html).toContain('panoptes_...****');
    expect(html).toContain('aria-pressed="false"');
    expect(html).toContain('Show token');
    expect(html).toContain('ph-no-capture');
    // Raw secret material must never appear in DOM while masked.
    expect(html).not.toContain('Ab12Cd34');
    expect(html).not.toContain('SecretTail');
    expect(html).not.toContain(SAMPLE_SECRET);
  });

  it('announces "Token copied to clipboard" via role="status" without ever speaking the raw secret', () => {
    const maskedCopiedHtml = renderToStaticMarkup(
      createElement(OneTimeTokenReveal, {
        name: 'CI uploader',
        value: SAMPLE_SECRET,
        expiresAt: '2027-01-15T00:00:00.000Z',
        revealed: false,
        copy: 'copied',
        onToggleReveal: () => undefined,
        onCopy: () => undefined,
        onDone: () => undefined,
      })
    );
    expect(maskedCopiedHtml).toContain('role="status"');
    expect(maskedCopiedHtml).toContain('Token copied to clipboard');
    expect(maskedCopiedHtml).not.toContain(SAMPLE_SECRET);
    expect(maskedCopiedHtml).not.toContain('SecretTail');

    const revealedCopiedHtml = renderToStaticMarkup(
      createElement(OneTimeTokenReveal, {
        name: 'CI uploader',
        value: SAMPLE_SECRET,
        expiresAt: '2027-01-15T00:00:00.000Z',
        revealed: true,
        copy: 'copied',
        onToggleReveal: () => undefined,
        onCopy: () => undefined,
        onDone: () => undefined,
      })
    );
    expect(revealedCopiedHtml).toContain('data-masked="false"');
    expect(revealedCopiedHtml).toContain('aria-pressed="true"');
    expect(revealedCopiedHtml).toContain('Hide token');
    expect(revealedCopiedHtml).toContain(SAMPLE_SECRET);
    // Extract the role="status" element and confirm the secret is NEVER inside it.
    const statusMatch = revealedCopiedHtml.match(/<p[^>]*role="status"[^>]*>(.*?)<\/p>/);
    expect(statusMatch?.[1]).toBe('Token copied to clipboard');
    expect(statusMatch?.[1]).not.toContain('panoptes_');
    expect(statusMatch?.[1]).not.toContain('SecretTail');
  });

  it('gives an accessible copy-failure fallback without revealing the secret', () => {
    const html = renderToStaticMarkup(
      createElement(OneTimeTokenReveal, {
        name: 'CI uploader',
        value: SAMPLE_SECRET,
        expiresAt: '2027-01-15T00:00:00.000Z',
        revealed: false,
        copy: 'failed',
        onToggleReveal: () => undefined,
        onCopy: () => undefined,
        onDone: () => undefined,
      })
    );
    expect(html).toContain('Copying failed');
    expect(html).toContain('Show the token');
    expect(html).not.toContain(SAMPLE_SECRET);
  });
});
