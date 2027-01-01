// A summary strip never shows a zero or a green value for a read that has not answered. The server
// render runs no effects, so every screen here has no data, exactly as after a failed read.
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { Account, ApiClient } from '../api.js';
import type { SiteAnalytics } from '../analytics.js';
import { AppContext, PlaceContext } from '../ui.js';
import { AccessDataScreen } from './access-data.js';
import { AdvisoriesScreen } from './advisories.js';
import { AiPostureScreen } from './ai-posture.js';
import { AssetsScreen } from './assets.js';
import { AttackPathsScreen } from './attack-paths.js';
import { DeepAuditScreen } from './deep-audit.js';
import { DomainsScreen } from './domains.js';
import { HostedDriftScreen } from './hosted-drift.js';
import { ImagesScreen } from './images.js';
import { ModelsScreen } from './models.js';
import * as ui from './parity-ui.js';
import { PentestsScreen } from './pentests.js';
import { PullsScreen } from './pulls.js';
import { RepositoriesScreen } from './repositories.js';
import { ThreatModelScreen } from './threat-model.js';

const account: Account = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'security@example.com',
  display_name: 'Security Lead',
  role: 'admin',
};

function render(screen: () => ReactNode): string {
  const api = { call: vi.fn(() => new Promise<never>(() => {})) } as unknown as ApiClient;
  const analytics = { track: vi.fn(), flush: vi.fn() } as unknown as SiteAnalytics;
  return renderToStaticMarkup(
    createElement(
      AppContext.Provider,
      { value: { api, analytics, account, cloudflareAccess: false } },
      createElement(PlaceContext.Provider, { value: 'Inventory' }, createElement(screen))
    )
  );
}

function strip(html: string): { term: string; tone: string; value: string }[] {
  const items = html.matchAll(
    /<div class="parity-kpi"><dt>(.*?)<\/dt><dd(?: data-tone="(\w+)")?>(.*?)<\/dd><\/div>/g
  );
  return [...items].map(([, term = '', tone = '', value = '']) => ({ term, tone, value }));
}

describe('summary strip values', () => {
  it.each([
    ['Access & data', AccessDataScreen, 4],
    ['Advisories & supply', AdvisoriesScreen, 4],
    ['AI posture', AiPostureScreen, 6],
    ['Assets', AssetsScreen, 5],
    ['Attack paths', AttackPathsScreen, 6],
    ['Deep audit', DeepAuditScreen, 4],
    ['Domains & hosts', DomainsScreen, 4],
    ['Hosted drift & sources', HostedDriftScreen, 4],
    ['Images', ImagesScreen, 4],
    ['Models & budget', ModelsScreen, 6],
    ['Pentests & retests', PentestsScreen, 6],
    ['Pull requests', PullsScreen, 4],
    ['Repositories & scans', RepositoriesScreen, 5],
    ['MITRE & threat model', ThreatModelScreen, 6],
  ])('%s shows no zero and no green before its reads answer', (_name, screen, size) => {
    const items = strip(render(screen));
    expect(items).toHaveLength(size);
    expect(items.filter((item) => /\b0\b/.test(item.value) || item.tone === 'go')).toEqual([]);
  });

  it('shows a value and its tone only after that read has data', () => {
    expect(ui.kpi(false, 0, 'go')).toEqual({ value: '-', tone: 'neutral' });
    expect(ui.kpi(false, undefined)).toEqual({ value: '-', tone: 'neutral' });
    expect(ui.kpi(true, 0, 'go')).toEqual({ value: 0, tone: 'go' });
    expect(ui.kpi(true, 3)).toEqual({ value: 3, tone: 'neutral' });
  });
});
