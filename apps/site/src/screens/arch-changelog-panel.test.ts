import { readFileSync } from 'node:fs';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext, PlaceContext } from '../ui.js';
import {
  ArchChangelogPanel,
  ArchChangelogView,
  type ArchChangelogClient,
  archChangelogClientSchema,
  archSnapshotLatestClientSchema,
  collectArchWarnings,
  riskDeltaLabel,
  riskDeltaTone,
} from './arch-changelog-panel.js';

function renderInApp(node: ReactNode): string {
  const analytics: SiteAnalytics = {
    track: vi.fn(),
    flush: vi.fn(),
  } as unknown as SiteAnalytics;
  const neverPromise = (): Promise<never> => new Promise<never>(() => {});
  const api: ApiClient = {
    call: vi.fn(() => neverPromise()),
    chatgpt: vi.fn(() => neverPromise()),
    session: vi.fn(() => neverPromise()),
    openAccess: vi.fn(() => neverPromise()),
    exchange: vi.fn(() => neverPromise()),
    signOut: vi.fn(() => Promise.resolve()),
    capabilityNames: vi.fn(() => Promise.resolve([])),
    mcpOnboarding: vi.fn(() => neverPromise()),
  };
  const account: Account = {
    id: '11111111-1111-4111-8111-111111111111',
    email: 'security@example.com',
    display_name: 'Security Lead',
    role: 'admin',
  };
  return renderToStaticMarkup(
    createElement(
      AppContext.Provider,
      { value: { api, analytics, account, cloudflareAccess: false } },
      createElement(PlaceContext.Provider, { value: 'Detection' }, node)
    )
  );
}

const COMMIT_1 = '1'.repeat(40);
const COMMIT_2 = '2'.repeat(40);
const HASH_1 = 'a'.repeat(64);
const HASH_2 = 'b'.repeat(64);

const POPULATED_CHANGELOG: ArchChangelogClient = {
  repo: 'demo/api-service',
  branch: 'main',
  branches: ['main', 'staging'],
  snapshot_count: 2,
  latest_snapshot: {
    id: '11111111-1111-4111-8111-111111111111',
    repo: 'demo/api-service',
    branch: 'main',
    commit: COMMIT_2,
    snapshot_hash: HASH_2,
    routes: [
      {
        method: 'GET',
        path: { untrusted: true, text: '/api/orders' },
        file: { untrusted: true, text: 'src/routes/orders.ts' },
        line: 14,
        auth_guarded: true,
      },
      {
        method: 'POST',
        path: { untrusted: true, text: '/api/webhooks/raw' },
        file: { untrusted: true, text: 'src/routes/webhooks.ts' },
        line: 22,
        auth_guarded: false,
      },
    ],
    tables_rls: [
      {
        table_name: { untrusted: true, text: 'orders' },
        file: { untrusted: true, text: 'migrations/0001_orders.sql' },
        rls_enabled: true,
        policy_count: 2,
      },
      {
        table_name: { untrusted: true, text: 'billing_events' },
        file: { untrusted: true, text: 'migrations/0002_billing.sql' },
        rls_enabled: false,
        policy_count: 0,
      },
    ],
    outbound_domains: [
      {
        domain: { untrusted: true, text: 'api.stripe.com' },
        file: { untrusted: true, text: 'src/billing/client.ts' },
        line: 9,
      },
    ],
    mcp_tools: [
      {
        name: { untrusted: true, text: 'deploy_release' },
        file: { untrusted: true, text: 'src/mcp/tools.ts' },
        line: 31,
        write_capable: true,
      },
    ],
    env_secrets: [
      {
        name: { untrusted: true, text: 'STRIPE_WEBHOOK_SECRET' },
        file: { untrusted: true, text: 'src/billing/client.ts' },
        line: 5,
      },
    ],
    summary: {
      routes_total: 2,
      routes_auth_guarded: 1,
      routes_unauthenticated: 1,
      tables_total: 2,
      tables_rls_enabled: 1,
      tables_without_rls: 1,
      outbound_domains_total: 1,
      mcp_tools_total: 1,
      mcp_tools_write_capable: 1,
      env_secrets_total: 1,
      files_scanned: 18,
      truncated: false,
    },
    captured_at: '2026-12-20T12:00:00.000Z',
  },
  latest_diff: {
    added_routes: [
      {
        method: 'POST',
        path: { untrusted: true, text: '/api/webhooks/raw' },
        file: { untrusted: true, text: 'src/routes/webhooks.ts' },
        line: 22,
        auth_guarded: false,
      },
    ],
    removed_routes: [],
    unauthenticated_routes_added: [
      {
        method: 'POST',
        path: { untrusted: true, text: '/api/webhooks/raw' },
        file: { untrusted: true, text: 'src/routes/webhooks.ts' },
        line: 22,
        auth_guarded: false,
      },
    ],
    routes_auth_downgraded: [],
    routes_auth_added: [],
    tables_added: [
      {
        table_name: { untrusted: true, text: 'billing_events' },
        file: { untrusted: true, text: 'migrations/0002_billing.sql' },
        rls_enabled: false,
        policy_count: 0,
      },
    ],
    tables_removed: [],
    tables_added_without_rls: [
      {
        table_name: { untrusted: true, text: 'billing_events' },
        file: { untrusted: true, text: 'migrations/0002_billing.sql' },
        rls_enabled: false,
        policy_count: 0,
      },
    ],
    rls_disabled_on_existing_tables: [],
    rls_enabled_on_existing_tables: [],
    outbound_domains_added: [
      {
        domain: { untrusted: true, text: 'api.stripe.com' },
        file: { untrusted: true, text: 'src/billing/client.ts' },
        line: 9,
      },
    ],
    outbound_domains_removed: [],
    mcp_tools_added: [
      {
        name: { untrusted: true, text: 'deploy_release' },
        file: { untrusted: true, text: 'src/mcp/tools.ts' },
        line: 31,
        write_capable: true,
      },
    ],
    mcp_tools_removed: [],
    write_mcp_tools_added: [
      {
        name: { untrusted: true, text: 'deploy_release' },
        file: { untrusted: true, text: 'src/mcp/tools.ts' },
        line: 31,
        write_capable: true,
      },
    ],
    mcp_tools_escalated_to_write: [],
    env_secrets_added: [
      {
        name: { untrusted: true, text: 'STRIPE_WEBHOOK_SECRET' },
        file: { untrusted: true, text: 'src/billing/client.ts' },
        line: 5,
      },
    ],
    env_secrets_removed: [],
    risk_delta: 'elevated',
    headline:
      'Elevated surface: +1 unauthenticated route, +1 SQL table without RLS, +1 outbound domain, +1 write-capable MCP tool, +1 sensitive env var.',
    audit_prompt_summary: {
      untrusted: true,
      text: 'Architecture delta [elevated]: +1 unauthenticated route',
    },
  },
  baseline_diff: null,
  history: [
    {
      id: '11111111-1111-4111-8111-111111111111',
      commit: COMMIT_2,
      previous_commit: COMMIT_1,
      captured_at: '2026-12-20T12:00:00.000Z',
      snapshot_hash: HASH_2,
      summary: {
        routes_total: 2,
        routes_auth_guarded: 1,
        routes_unauthenticated: 1,
        tables_total: 2,
        tables_rls_enabled: 1,
        tables_without_rls: 1,
        outbound_domains_total: 1,
        mcp_tools_total: 1,
        mcp_tools_write_capable: 1,
        env_secrets_total: 1,
      },
      diff: null,
    },
    {
      id: '22222222-2222-4222-8222-222222222222',
      commit: COMMIT_1,
      previous_commit: null,
      captured_at: '2026-12-19T12:00:00.000Z',
      snapshot_hash: HASH_1,
      summary: {
        routes_total: 1,
        routes_auth_guarded: 1,
        routes_unauthenticated: 0,
        tables_total: 1,
        tables_rls_enabled: 1,
        tables_without_rls: 0,
        outbound_domains_total: 0,
        mcp_tools_total: 0,
        mcp_tools_write_capable: 0,
        env_secrets_total: 0,
      },
      diff: null,
    },
  ],
};

describe('Living Architecture Security Changelog UI panel', () => {
  it('validates untrusted wire schemas and rejects unwrapped repository text', () => {
    expect(archChangelogClientSchema.safeParse(POPULATED_CHANGELOG).success).toBe(true);
    expect(
      archSnapshotLatestClientSchema.safeParse({
        repo: 'demo/api-service',
        branch: 'main',
        snapshot: POPULATED_CHANGELOG.latest_snapshot,
      }).success
    ).toBe(true);

    // Rejects raw unwrapped route path string
    const rawBad = {
      ...POPULATED_CHANGELOG,
      latest_snapshot: {
        ...POPULATED_CHANGELOG.latest_snapshot!,
        routes: [
          {
            method: 'GET',
            path: '/api/orders',
            file: { untrusted: true, text: 'src/routes/orders.ts' },
            line: 14,
            auth_guarded: true,
          },
        ],
      },
    };
    expect(archChangelogClientSchema.safeParse(rawBad).success).toBe(false);

    expect(riskDeltaTone('elevated')).toBe('stop');
    expect(riskDeltaTone('reduced')).toBe('go');
    expect(riskDeltaTone('neutral')).toBe('neutral');
    expect(riskDeltaLabel('elevated')).toBe('Elevated');
    expect(riskDeltaLabel('reduced')).toBe('Reduced');
    expect(riskDeltaLabel('neutral')).toBe('Neutral');

    const warnings = collectArchWarnings(POPULATED_CHANGELOG.latest_diff);
    expect(warnings.map((w) => w.id)).toEqual([
      'unauth-routes',
      'tables-without-rls',
      'write-mcp-tools',
      'outbound-domains',
      'env-secrets',
    ]);
    expect(warnings.find((w) => w.id === 'unauth-routes')?.tone).toBe('stop');
    expect(warnings.find((w) => w.id === 'tables-without-rls')?.tone).toBe('stop');
  });

  it('renders changelog warnings, current inventory tables, and honest empty Not run states', () => {
    const changelogWithDiff: ArchChangelogClient = {
      ...POPULATED_CHANGELOG,
      history: [
        { ...POPULATED_CHANGELOG.history[0]!, diff: POPULATED_CHANGELOG.latest_diff },
        POPULATED_CHANGELOG.history[1]!,
      ],
    };
    const changelogHtml = renderInApp(
      createElement(ArchChangelogView, {
        changelog: changelogWithDiff,
        subTab: 'changelog',
        onSubTabChange: vi.fn(),
      })
    );
    expect(changelogHtml).toContain('1 unauthenticated route added');
    expect(changelogHtml).toContain('1 SQL table added without RLS');
    expect(changelogHtml).toContain('/api/webhooks/raw');
    expect(changelogHtml).toContain('billing_events');
    expect(changelogHtml).toContain('api.stripe.com');
    expect(changelogHtml).toContain('deploy_release');
    expect(changelogHtml).toContain('STRIPE_WEBHOOK_SECRET');
    expect(changelogHtml).toContain('ph-no-capture');

    const inventoryHtml = renderInApp(
      createElement(ArchChangelogView, {
        changelog: changelogWithDiff,
        subTab: 'inventory',
        onSubTabChange: vi.fn(),
      })
    );
    expect(inventoryHtml).toContain('HTTP Routes (2)');
    expect(inventoryHtml).toContain('Auth guarded');
    expect(inventoryHtml).toContain('Unauthenticated');
    expect(inventoryHtml).toContain('SQL Tables &amp; RLS Coverage (2)');
    expect(inventoryHtml).toContain('RLS enabled');
    expect(inventoryHtml).toContain('Missing RLS');
    expect(inventoryHtml).toContain('Write capable');
    expect(inventoryHtml).toContain('Secret Env Surfaces (1)');

    const emptyHtml = renderInApp(
      createElement(ArchChangelogView, {
        changelog: {
          repo: 'demo/api-service',
          branch: 'main',
          branches: [],
          snapshot_count: 0,
          latest_snapshot: null,
          latest_diff: null,
          baseline_diff: null,
          history: [],
        },
        subTab: 'changelog',
        onSubTabChange: vi.fn(),
      })
    );
    expect(emptyHtml).toContain('Not run');
    expect(emptyHtml).toContain('No architecture snapshots captured yet');

    const panelHtml = renderInApp(
      createElement(ArchChangelogPanel, {
        repos: [{ name: 'demo/api-service', branches: ['main', 'staging'] }],
      })
    );
    expect(panelHtml).toContain('Living Architecture Security Changelog');
    expect(panelHtml).toContain('demo/api-service');
  });

  it('keeps arch-changelog-panel.tsx strictly ASCII-only and free of raw hex colors', () => {
    const content = readFileSync(new URL('./arch-changelog-panel.tsx', import.meta.url), 'utf8');
    for (let i = 0; i < content.length; i += 1) {
      expect(content.charCodeAt(i), `non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
    }
    expect(content).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
  });
});
