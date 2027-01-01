// A failed read never reads as an empty result. Every read on the screen has failed here, so no table,
// heading or count may say that nothing was found.
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { Account, ApiClient } from '../api.js';
import type { SiteAnalytics } from '../analytics.js';
import { AppContext, PlaceContext } from '../ui.js';
import { AiPostureScreen } from './ai-posture.js';
import { AttackPathsScreen } from './attack-paths.js';
import { ModelsScreen } from './models.js';

vi.mock('../load.js', async (original) => ({
  ...(await original<typeof import('../load.js')>()),
  useLoad: () => ({ data: null, loading: false, error: 'internal', reload: () => {} }),
}));

const account: Account = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'security@example.com',
  display_name: 'Security Lead',
  role: 'admin',
};

function render(screen: () => ReactNode): string {
  const api = { call: vi.fn() } as unknown as ApiClient;
  const analytics = { track: vi.fn(), flush: vi.fn() } as unknown as SiteAnalytics;
  return renderToStaticMarkup(
    createElement(
      AppContext.Provider,
      { value: { api, analytics, account, cloudflareAccess: false } },
      createElement(PlaceContext.Provider, { value: 'Inventory' }, createElement(screen))
    )
  );
}

describe('a screen whose reads failed', () => {
  it('AI posture says its tables could not be loaded, not that nothing was found', () => {
    const html = render(AiPostureScreen);
    expect(html).toContain('role="alert"');
    expect(html).not.toMatch(/No AI posture findings|No MCP tools|No branches/);
    expect(html).not.toContain('(0)');
    expect(html.match(/AI posture could not be loaded/g)).toHaveLength(3);
  });

  it('Attack paths does not describe an unread graph as empty', () => {
    const html = render(AttackPathsScreen);
    expect(html).not.toContain('No attack path nodes available yet');
    expect(html).not.toMatch(/\b0 (nodes|edges|choke points)/);
    expect(html).toContain('The attack graph has not been loaded.');
  });

  it('Models & budget shows no spend, cap or provider that it did not read', () => {
    const html = render(ModelsScreen);
    const strip = /<dl class="parity-kpis"[^>]*>.*?<\/dl>/.exec(html)?.[0] ?? '';
    expect(
      [...strip.matchAll(/<dd data-tone="(\w+)">(.*?)<\/dd>/g)].map((m) => m.slice(1))
    ).toEqual(Array.from({ length: 6 }, () => ['neutral', '-']));
    expect(html).not.toContain('Active provider: OpenRouter');
  });
});
