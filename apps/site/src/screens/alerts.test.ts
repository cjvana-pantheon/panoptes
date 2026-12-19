import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { AlertAbout } from './alerts.js';

describe('AlertAbout target subject rendering', () => {
  it('renders subject_key safely inside ph-no-capture when identity and network are absent', () => {
    const html = renderToStaticMarkup(
      createElement(AlertAbout, {
        alert: {
          actor_kind: null,
          actor_id: null,
          network: null,
          subject_key: { untrusted: true, text: 'webhook_provider:stripe' },
        },
      })
    );
    expect(html).toContain('webhook_provider:stripe');
    expect(html).toContain('ph-no-capture');
    expect(html).not.toContain('No subject');
  });

  it('escapes untrusted characters in subject_key via Text', () => {
    const html = renderToStaticMarkup(
      createElement(AlertAbout, {
        alert: {
          actor_kind: null,
          actor_id: null,
          network: null,
          subject_key: { untrusted: true, text: 'db_table:<script>alert(1)</script>' },
        },
      })
    );
    expect(html).not.toContain('<script>');
    expect(html).toContain('&lt;script&gt;');
  });

  it('renders network when subject_key and identity are absent, and No subject when all are absent', () => {
    const netHtml = renderToStaticMarkup(
      createElement(AlertAbout, {
        alert: {
          actor_kind: null,
          actor_id: null,
          network: '198.51.100.0/24',
          subject_key: null,
        },
      })
    );
    expect(netHtml).toContain('198.51.100.0/24');
    expect(netHtml).not.toContain('No subject');

    const emptyHtml = renderToStaticMarkup(
      createElement(AlertAbout, {
        alert: {
          actor_kind: null,
          actor_id: null,
          network: null,
          subject_key: null,
        },
      })
    );
    expect(emptyHtml).toContain('No subject');
  });
});
