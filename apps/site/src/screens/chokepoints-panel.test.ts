import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext, PlaceContext } from '../ui.js';
import {
  ChokepointsPanel,
  buildFindingsFilterState,
  effortTierLabel,
  effortTierTone,
  fixActionKindLabel,
  formatReductionPct,
  postureFixImpactClientSchema,
  summarizeTopFixesMeter,
} from './chokepoints-panel.js';

const SAMPLE_ACTION = {
  rank: 1,
  action_id: 'dep:npm:tar',
  kind: 'dependency_upgrade' as const,
  title: { untrusted: true as const, text: 'Upgrade npm/tar to 7.5.7 across 3 repos' },
  effort_tier: 'moderate' as const,
  findings_resolved: 3,
  attack_paths_broken: 2,
  kev_findings: 1,
  max_severity: 'high' as const,
  repos_affected: [
    { untrusted: true as const, text: 'northwind/api' },
    { untrusted: true as const, text: 'northwind/web' },
    { untrusted: true as const, text: 'northwind/worker' },
  ],
  finding_ids: [
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    '33333333-3333-4333-8333-333333333333',
  ],
  attack_path_ids: ['44444444-4444-4444-8444-444444444444', '55555555-5555-4555-8555-555555555555'],
  rule_ids: ['GHSA-tar-1001'],
  filter_query: { untrusted: true as const, text: 'GHSA-tar-1001' },
  marginal_weighted_risk: 420,
  marginal_risk_reduction_pct: 68.4,
  cumulative_risk_reduction_pct: 68.4,
  recipe_id: 'dep-upgrade-npm',
  fix_hint: {
    untrusted: true as const,
    text: 'Run `pnpm up tar@7.5.7` across all 3 affected repositories.',
  },
};

describe('ChokepointsPanel schemas, formatting helpers, and hygiene', () => {
  it('validates untrusted wrappers and rejects unwrapped repo/title/hint strings', () => {
    const valid = {
      total_active_findings: 5,
      total_attack_paths: 3,
      total_weighted_risk: 614,
      headline: 'Top 1 fix eliminates 68% of weighted risk and breaks 2 of 3 active attack paths.',
      top_actions: [SAMPLE_ACTION],
      coverage_note: 'Deterministic weighted set-cover over 5 active findings. Zero LLM calls.',
    };
    expect(postureFixImpactClientSchema.safeParse(valid).success).toBe(true);

    // Reject raw unwrapped title
    expect(
      postureFixImpactClientSchema.safeParse({
        ...valid,
        top_actions: [{ ...SAMPLE_ACTION, title: 'Raw title' }],
      }).success
    ).toBe(false);

    // Reject raw unwrapped fix_hint
    expect(
      postureFixImpactClientSchema.safeParse({
        ...valid,
        top_actions: [{ ...SAMPLE_ACTION, fix_hint: 'Raw hint' }],
      }).success
    ).toBe(false);

    // Reject raw unwrapped repo entry
    expect(
      postureFixImpactClientSchema.safeParse({
        ...valid,
        top_actions: [{ ...SAMPLE_ACTION, repos_affected: ['northwind/api'] }],
      }).success
    ).toBe(false);
  });

  it('formats labels, effort tones, percentages, top-3 meter summaries, and /findings filter states', () => {
    expect(fixActionKindLabel('dependency_upgrade')).toBe('Dependency upgrade');
    expect(fixActionKindLabel('route_auth_guard')).toBe('Route auth guard');
    expect(fixActionKindLabel('secret_rotation')).toBe('Secret rotation');
    expect(fixActionKindLabel('cloud_posture_hardening')).toBe('Cloud posture');
    expect(fixActionKindLabel('code_rule_remediation')).toBe('Code remediation');

    expect(effortTierLabel('quick')).toBe('Quick');
    expect(effortTierLabel('moderate')).toBe('Moderate');
    expect(effortTierLabel('involved')).toBe('Involved');
    expect(effortTierTone('quick')).toBe('go');
    expect(effortTierTone('moderate')).toBe('warn');
    expect(effortTierTone('involved')).toBe('stop');

    expect(formatReductionPct(68.4)).toBe('68.4%');
    expect(formatReductionPct(68.0)).toBe('68%');
    expect(formatReductionPct(105)).toBe('100%');
    expect(formatReductionPct(-5)).toBe('0%');

    const meter = summarizeTopFixesMeter(
      {
        total_attack_paths: 5,
        top_actions: [
          SAMPLE_ACTION,
          {
            ...SAMPLE_ACTION,
            rank: 2,
            action_id: 'auth:route',
            attack_paths_broken: 2,
            cumulative_risk_reduction_pct: 85,
          },
        ],
      },
      3
    );
    expect(meter.fixCount).toBe(2);
    expect(meter.cumulativePct).toBe(85);
    expect(meter.attackPathsBroken).toBe(4);
    expect(meter.label).toBe('Top 2 fixes cut 85% of weighted risk');
    expect(meter.tone).toBe('go');

    const emptyMeter = summarizeTopFixesMeter({ total_attack_paths: 0, top_actions: [] }, 3);
    expect(emptyMeter.fixCount).toBe(0);
    expect(emptyMeter.tone).toBe('neutral');

    // Multi-repo action omits single repo unless explicitly overridden.
    expect(buildFindingsFilterState(SAMPLE_ACTION)).toEqual({
      mode: 'all',
      q: 'GHSA-tar-1001',
    });
    expect(buildFindingsFilterState(SAMPLE_ACTION, 'northwind/web')).toEqual({
      mode: 'all',
      repo: 'northwind/web',
      q: 'GHSA-tar-1001',
    });
    // Single-repo action sets repo automatically.
    expect(
      buildFindingsFilterState({
        repos_affected: [{ untrusted: true, text: 'northwind/api' }],
        filter_query: { untrusted: true, text: 'panoptes:supabase-verify-jwt-off' },
        rule_ids: ['panoptes:supabase-verify-jwt-off'],
      })
    ).toEqual({
      mode: 'all',
      repo: 'northwind/api',
      q: 'panoptes:supabase-verify-jwt-off',
    });
  });

  it('renders accessible loading heading markup and stays strictly ASCII-only with zero raw hex colors', () => {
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
      email: 'security@example.com',
      display_name: 'Security Lead',
      role: 'admin',
    };
    const html = renderToStaticMarkup(
      createElement(
        AppContext.Provider,
        { value: { api, analytics, account, cloudflareAccess: false } },
        createElement(
          PlaceContext.Provider,
          { value: 'Attack paths' },
          createElement(ChokepointsPanel)
        )
      )
    );
    expect(html).toContain('Highest-Impact Fixes (Chokepoints)');
    expect(html).toContain('ph-no-capture');

    const content = readFileSync(new URL('./chokepoints-panel.tsx', import.meta.url), 'utf8');
    for (let i = 0; i < content.length; i += 1) {
      expect(content.charCodeAt(i), `non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
    }
    expect(content).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
  });
});
