import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient, McpOnboardingInfo } from '../api.js';
import { AppContext, PlaceContext } from '../ui.js';
import {
  SECRET_STORE_RECIPES,
  TOKEN_EXPIRY_WARNING_DAYS,
  buildMcpSmokeTestCommand,
  buildMcpTopologyExamples,
  classifyTokenExpiry,
  summarizeTokenExpiry,
} from './mcp-onboarding.js';
import { TokensScreen } from './tokens.js';

const NOW_MS = Date.parse('2026-12-15T12:00:00.000Z');
const DAY_MS = 86_400_000;

const DUAL_LISTENER_INFO: McpOnboardingInfo = {
  server_name: 'panoptes',
  server_version: '1.0.0',
  mcp_path: '/mcp',
  protocol_version: '2025-11-25',
  public_url: 'https://desk.example.test',
  private_client_port: 8090,
  separate_client_listener: true,
  public_mcp_enabled: false,
  mcp_available: true,
  origin_check_required:
    'If an Origin header is sent to /mcp on the private client listener (port 8090), it must match http://127.0.0.1:8090.',
  has_allowed_origins: false,
};

describe('token expiry classification and reminders', () => {
  it('classifies revoked, expired, expiring-soon (<= 14 days), and healthy active tokens', () => {
    expect(
      classifyTokenExpiry(
        { revoked_at: '2026-12-01T00:00:00.000Z', expires_at: '2027-01-01T00:00:00.000Z' },
        NOW_MS
      )
    ).toEqual({ state: 'Revoked', status: 'revoked', daysRemaining: null });

    expect(
      classifyTokenExpiry(
        { revoked_at: null, expires_at: new Date(NOW_MS - 1_000).toISOString() },
        NOW_MS
      )
    ).toEqual({ state: 'Expired', status: 'expired', daysRemaining: 0 });

    expect(
      classifyTokenExpiry(
        {
          revoked_at: null,
          expires_at: new Date(NOW_MS + TOKEN_EXPIRY_WARNING_DAYS * DAY_MS).toISOString(),
        },
        NOW_MS
      )
    ).toEqual({ state: 'Active', status: 'expiring_soon', daysRemaining: 14 });

    expect(
      classifyTokenExpiry(
        {
          revoked_at: null,
          expires_at: new Date(NOW_MS + (TOKEN_EXPIRY_WARNING_DAYS + 1) * DAY_MS).toISOString(),
        },
        NOW_MS
      )
    ).toEqual({ state: 'Active', status: 'active', daysRemaining: 15 });
  });

  it('summarizes expired and expiring-soon counts with earliest remaining days', () => {
    const summary = summarizeTokenExpiry(
      [
        { revoked_at: null, expires_at: new Date(NOW_MS - DAY_MS).toISOString() },
        { revoked_at: null, expires_at: new Date(NOW_MS + 3 * DAY_MS).toISOString() },
        { revoked_at: null, expires_at: new Date(NOW_MS + 10 * DAY_MS).toISOString() },
        { revoked_at: null, expires_at: new Date(NOW_MS + 45 * DAY_MS).toISOString() },
        {
          revoked_at: new Date(NOW_MS - DAY_MS).toISOString(),
          expires_at: new Date(NOW_MS + 2 * DAY_MS).toISOString(),
        },
      ],
      NOW_MS
    );

    expect(summary).toEqual({
      expiredCount: 1,
      expiringSoonCount: 2,
      earliestDays: 3,
    });
  });
});

describe('MCP onboarding topology and read-only smoke test builders', () => {
  it('uses the actual private port across all four topologies including non-SSH paths', () => {
    const examples = buildMcpTopologyExamples(DUAL_LISTENER_INFO);
    expect(examples.map((item) => item.id)).toEqual(['local', 'vpn', 'kubernetes', 'ssh']);

    for (const example of examples) {
      expect(example.endpoint).toContain(':8090/mcp');
      expect(example.endpoint).not.toContain('58080');
      expect(example.endpoint).not.toContain('58081');
    }

    const vpn = examples.find((item) => item.id === 'vpn');
    const k8s = examples.find((item) => item.id === 'kubernetes');
    const ssh = examples.find((item) => item.id === 'ssh');
    expect(vpn?.badge).toBe('No SSH');
    expect(vpn?.endpoint).toBe('http://<tailscale-ip>:8090/mcp');
    expect(k8s?.badge).toBe('No SSH');
    expect(k8s?.endpoint).toBe('http://panoptes-api.<namespace>.svc.cluster.local:8090/mcp');
    expect(ssh?.badge).toBe('Optional fallback');
    expect(ssh?.command).toContain('-L 127.0.0.1:8090:127.0.0.1:8090');
  });

  it('returns empty topologies and smoke test when MCP private listener is unavailable', () => {
    const unavailable: McpOnboardingInfo = {
      ...DUAL_LISTENER_INFO,
      private_client_port: null,
      separate_client_listener: false,
      mcp_available: false,
    };
    expect(buildMcpTopologyExamples(unavailable)).toEqual([]);
    expect(buildMcpSmokeTestCommand(unavailable)).toBe('');
  });

  it('surfaces the opt-in public HTTPS MCP route both standalone and alongside a private client port', () => {
    const publicOnly: McpOnboardingInfo = {
      ...DUAL_LISTENER_INFO,
      private_client_port: null,
      separate_client_listener: false,
      public_mcp_enabled: true,
      mcp_available: true,
    };
    const publicOnlyExamples = buildMcpTopologyExamples(publicOnly);
    expect(publicOnlyExamples.map((item) => item.id)).toEqual(['public']);
    expect(publicOnlyExamples[0]?.endpoint).toBe('https://desk.example.test/mcp');
    expect(buildMcpSmokeTestCommand(publicOnly)).toContain(
      'MCP_URL="https://desk.example.test/mcp"'
    );

    const both: McpOnboardingInfo = {
      ...DUAL_LISTENER_INFO,
      public_mcp_enabled: true,
    };
    const bothExamples = buildMcpTopologyExamples(both);
    expect(bothExamples.map((item) => item.id)).toEqual([
      'public',
      'local',
      'vpn',
      'kubernetes',
      'ssh',
    ]);
    expect(bothExamples[0]?.endpoint).toBe('https://desk.example.test/mcp');
  });

  it('builds a strictly read-only initialize + tools/list curl smoke test with no embedded secrets', () => {
    const cmd = buildMcpSmokeTestCommand(DUAL_LISTENER_INFO);
    expect(cmd).toContain('MCP_URL="http://127.0.0.1:8090/mcp"');
    expect(cmd).toContain('Accept: application/json, text/event-stream');
    expect(cmd).toContain('MCP-Protocol-Version: 2025-11-25');
    expect(cmd).toContain('"method":"initialize"');
    expect(cmd).toContain('"method":"tools/list"');
    expect(cmd).toContain('Authorization: Bearer $PANOPTES_MCP_TOKEN');
    expect(cmd).not.toContain('tools/call');
    expect(cmd).not.toMatch(/panoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}/);
  });

  it('includes macOS Keychain, Linux secret-tool, 1Password CLI, and chmod 600 env file recipes', () => {
    const labels = SECRET_STORE_RECIPES.map((r) => r.label).join(' | ');
    expect(labels).toContain('macOS Keychain');
    expect(labels).toContain('secret-tool');
    expect(labels).toContain('1Password CLI');
    expect(labels).toContain('chmod 600');
  });

  it('renders TokensScreen with the MCP onboarding section cleanly via SSR', () => {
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
    const analytics = { track: vi.fn(), flush: vi.fn() } as unknown as SiteAnalytics;
    const account: Account = {
      id: '11111111-1111-4111-8111-111111111111',
      email: 'admin@example.test',
      display_name: 'Admin',
      role: 'admin',
    };
    const html = renderToStaticMarkup(
      createElement(
        AppContext.Provider,
        { value: { api, analytics, account, cloudflareAccess: false } },
        createElement(PlaceContext.Provider, { value: 'Settings' }, createElement(TokensScreen))
      )
    );
    expect(html).toContain('API tokens');
    expect(html).toContain('Connect an MCP client');
  });
});
