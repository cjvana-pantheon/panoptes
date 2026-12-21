import type { KeyboardEvent } from 'react';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext, PlaceContext } from '../ui.js';
import { aiPostureSchema } from './ai-posture.js';
import { AssetsScreen, buildParentAssetOptions, formatAssetOptionLabel } from './assets.js';
import { parseChainSteps } from './attack-paths.js';
import { imageReadState } from './images.js';
import { buildProfileOverrides, keyCheckTone, validateModelCaps } from './models.js';
import { loadAllRepos, onSelectableRowKeyDown } from './parity-ui.js';
import { pullDetailSchema } from './pulls.js';
import { LAUNCH_KINDS, isDeskWideScanKind, repoSchema } from './repositories.js';
import { computeSpendMeter } from './spend-meter.js';

describe('SpendMeter calculation (no double-counting in-flight holds)', () => {
  it('uses spent_micros directly without adding open_micros on top', () => {
    const view = computeSpendMeter(
      { enabled: true, key_present: true, provider_over_cap: false, held: [] },
      {
        enabled: true,
        month: {
          spent_micros: 20_000_000,
          open_micros: 20_000_000,
          cap_micros: 100_000_000,
          remaining_micros: 80_000_000,
        },
        held: [],
      }
    );
    expect(view.usedMicros).toBe(20_000_000);
    expect(view.text).toBe('$20.00 / $100');
    expect(view.tone).toBe('go');
    expect(view.title).toContain('$20.00 reserved in flight');
  });

  it('does not hit 100% red at $50 reserved on a $100 cap', () => {
    const view = computeSpendMeter(
      { enabled: true, key_present: true, provider_over_cap: false, held: [] },
      {
        enabled: true,
        month: {
          spent_micros: 50_000_000,
          open_micros: 50_000_000,
          cap_micros: 100_000_000,
          remaining_micros: 50_000_000,
        },
        held: [],
      }
    );
    expect(view.text).toBe('$50.00 / $100');
    expect(view.tone).toBe('go');
  });

  it('shows stop tone when provider_over_cap or held, warn when key missing, neutral when off', () => {
    const baseUsage = {
      enabled: true,
      month: {
        spent_micros: 5_000_000,
        open_micros: 0,
        cap_micros: 100_000_000,
        remaining_micros: 95_000_000,
      },
      held: [],
    };
    expect(
      computeSpendMeter(
        { enabled: true, key_present: true, provider_over_cap: true, held: [] },
        baseUsage
      ).tone
    ).toBe('stop');
    expect(
      computeSpendMeter(
        { enabled: true, key_present: false, provider_over_cap: false, held: [] },
        baseUsage
      ).tone
    ).toBe('warn');
    const off = computeSpendMeter(
      { enabled: false, key_present: false, provider_over_cap: false, held: [] },
      { ...baseUsage, enabled: false }
    );
    expect(off.text).toBe('AI Off');
    expect(off.tone).toBe('neutral');
  });
});

describe('ModelsScreen helpers', () => {
  it('tones failed key checks as stop or warn instead of go', () => {
    expect(keyCheckTone({ key_present: true, key_check: 'ok' })).toBe('go');
    expect(keyCheckTone({ key_present: true, key_check: null })).toBe('neutral');
    expect(keyCheckTone({ key_present: true, key_check: 'unauthorized' })).toBe('stop');
    expect(keyCheckTone({ key_present: true, key_check: 'forbidden' })).toBe('stop');
    expect(keyCheckTone({ key_present: true, key_check: 'malformed' })).toBe('stop');
    expect(keyCheckTone({ key_present: true, key_check: 'rate_limited' })).toBe('warn');
    expect(keyCheckTone({ key_present: true, key_check: 'timeout' })).toBe('warn');
    expect(keyCheckTone({ key_present: false, key_check: null })).toBe('warn');
  });

  it('allows $0 caps when disabled while requiring > $0 when enabled', () => {
    expect(validateModelCaps(false, '0', '0')).toEqual({
      ok: true,
      monthlyMicros: 0,
      dailyMicros: 0,
    });
    expect(validateModelCaps(true, '0', '0').ok).toBe(false);
    expect(validateModelCaps(true, '50', '10')).toEqual({
      ok: true,
      monthlyMicros: 50_000_000,
      dailyMicros: 10_000_000,
    });
    expect(validateModelCaps(true, '10', '20').ok).toBe(false);
    expect(validateModelCaps(false, '10', '20').ok).toBe(false);
  });

  it('omits profiles when unchanged and preserves only modified plus existing overrides', () => {
    const base = {
      router: 'pinned' as const,
      models: ['anthropic/claude-sonnet-4'],
      cost_tier: 'medium' as const,
      input_price_micros: 3_000_000,
      output_price_micros: 15_000_000,
      call_cap_micros: 500_000,
    };
    const saved = {
      triage: { ...base, router: 'auto' as const },
      search: { ...base, router: 'auto' as const },
      unit_rank: { ...base },
      investigation: { ...base },
      audit_review: { ...base },
    };

    expect(buildProfileOverrides(saved, { ...saved }, [])).toBeUndefined();
    expect(buildProfileOverrides(saved, { ...saved }, ['triage'])).toBeUndefined();

    const edited = {
      ...saved,
      investigation: { ...saved.investigation, router: 'auto' as const },
    };
    expect(Object.keys(buildProfileOverrides(saved, edited, ['triage']) ?? {})).toEqual([
      'triage',
      'investigation',
    ]);
  });
});

describe('ImagesScreen read status', () => {
  it('requires both outcome and digest_outcome to be ok before showing green Read', () => {
    expect(
      imageReadState({
        outcome: 'ok',
        not_run_class: null,
        digest_outcome: 'ok',
        digest_not_run_class: null,
      })
    ).toEqual({ read: true, tone: 'go', badgeText: 'Read', reason: null });

    expect(
      imageReadState({
        outcome: 'ok',
        not_run_class: null,
        digest_outcome: 'not_run',
        digest_not_run_class: 'registry_auth',
      })
    ).toEqual({ read: false, tone: 'warn', badgeText: 'Not run', reason: 'registry_auth' });

    expect(
      imageReadState({
        outcome: 'ok',
        not_run_class: null,
        digest_outcome: null,
        digest_not_run_class: null,
      })
    ).toEqual({ read: false, tone: 'neutral', badgeText: 'Not run', reason: null });

    expect(
      imageReadState({
        outcome: 'not_run',
        not_run_class: 'unreachable',
        digest_outcome: null,
        digest_not_run_class: null,
      })
    ).toEqual({ read: false, tone: 'warn', badgeText: 'Not run', reason: 'unreachable' });
  });
});

describe('Keyboard navigation for master-detail table rows', () => {
  it('selects on Enter and Space only when event targets the row itself', () => {
    const onSelect = vi.fn();
    const row = {} as HTMLTableRowElement;
    const preventEnter = vi.fn();
    onSelectableRowKeyDown(
      {
        key: 'Enter',
        target: row,
        currentTarget: row,
        preventDefault: preventEnter,
      } as unknown as KeyboardEvent<HTMLTableRowElement>,
      onSelect
    );
    expect(preventEnter).toHaveBeenCalledOnce();
    expect(onSelect).toHaveBeenCalledTimes(1);

    const preventSpace = vi.fn();
    onSelectableRowKeyDown(
      {
        key: ' ',
        target: row,
        currentTarget: row,
        preventDefault: preventSpace,
      } as unknown as KeyboardEvent<HTMLTableRowElement>,
      onSelect
    );
    expect(preventSpace).toHaveBeenCalledOnce();
    expect(onSelect).toHaveBeenCalledTimes(2);

    // Child element keystrokes must not hijack row selection.
    const child = {} as HTMLElement;
    onSelectableRowKeyDown(
      {
        key: 'Enter',
        target: child,
        currentTarget: row,
        preventDefault: vi.fn(),
      } as unknown as KeyboardEvent<HTMLTableRowElement>,
      onSelect
    );
    expect(onSelect).toHaveBeenCalledTimes(2);
  });
});

describe('Attack paths combination step parsing', () => {
  it('does not duplicate secret hops in tree-secret-is-workflow-secret chains', () => {
    const steps = parseChainSteps({
      kind: 'combination',
      entry: { id: 'e1', label: { untrusted: true, text: 'A repository reader' } },
      target: { id: 's1', label: { untrusted: true, text: 'STRIPE_SECRET_KEY' } },
      steps: {
        untrusted: true,
        text: JSON.stringify([
          {
            kind: 'can_read_value',
            from: 'entry:repository_reader',
            to: 'secret:STRIPE_SECRET_KEY',
            text: 'Checked-in value matches STRIPE_SECRET_KEY.',
          },
          {
            kind: 'holds',
            from: 'workflow:deploy.yml',
            to: 'secret:STRIPE_SECRET_KEY',
            text: 'deploy.yml holds STRIPE_SECRET_KEY.',
          },
          { kind: 'target', from: null, to: 'secret:STRIPE_SECRET_KEY' },
        ]),
      },
    });
    expect(steps).toHaveLength(3);
    expect(steps[0]).toMatchObject({ kind: 'entry', role: 'entry' });
    expect(steps[1]).toMatchObject({
      kind: 'secret',
      label: { untrusted: true, text: 'STRIPE_SECRET_KEY' },
      via: 'can_read_value',
      role: 'target',
    });
    expect(steps[2]).toMatchObject({
      kind: 'workflow',
      label: { untrusted: true, text: 'deploy.yml' },
      via: 'held_by',
      role: 'hop',
    });
  });
});

describe('Scan launcher kinds and repo pagination', () => {
  it('includes addresses and liveness and distinguishes desk-wide vs repo-scoped kinds', () => {
    expect(LAUNCH_KINDS).toContain('addresses');
    expect(LAUNCH_KINDS).toContain('liveness');
    for (const kind of [
      'surface',
      'hosts',
      'hosted_drift',
      'crawl',
      'discovery',
      'activity',
      'catalog',
      'addresses',
      'liveness',
    ]) {
      expect(isDeskWideScanKind(kind)).toBe(true);
    }
    for (const kind of ['all', 'inventory', 'code', 'intel', 'probe', 'ciem', 'dspm']) {
      expect(isDeskWideScanKind(kind)).toBe(false);
    }
  });

  it('follows next_cursor in loadAllRepos without truncating at 100', async () => {
    const calls: unknown[] = [];
    const api = {
      call: vi.fn((_name: string, input: Record<string, unknown>) => {
        calls.push(input);
        if (!input.cursor) {
          return Promise.resolve({ items: [{ name: 'org/repo-1' }], next_cursor: 'c2' });
        }
        return Promise.resolve({ items: [{ name: 'org/repo-2' }], next_cursor: null });
      }),
    } as unknown as ApiClient;
    const repos = await loadAllRepos(api, z.object({ name: z.string() }));
    expect(repos).toEqual([{ name: 'org/repo-1' }, { name: 'org/repo-2' }]);
    expect(calls).toEqual([{ limit: 100 }, { limit: 100, cursor: 'c2' }]);
  });
});

describe('Round 2 backend/UI contract schemas', () => {
  it('parses repos.* untrusted JSON state wrappers and rejects raw unwrapped objects', () => {
    const valid = {
      id: '11111111-1111-4111-8111-111111111111',
      name: 'acme/app',
      url: 'https://github.com/acme/app',
      branches: ['main'],
      enabled: true,
      sync_state: { untrusted: true, text: '{}' },
      scan_state: { untrusted: true, text: '{}' },
      created_at: '2026-12-19T00:00:00.000Z',
      updated_at: '2026-12-19T00:00:00.000Z',
    };
    expect(repoSchema.safeParse(valid).success).toBe(true);
    expect(repoSchema.safeParse({ ...valid, sync_state: {} }).success).toBe(false);
    expect(repoSchema.safeParse({ ...valid, scan_state: {} }).success).toBe(false);
  });

  it('parses posture.ai untrusted project entries and rejects raw objects', () => {
    const valid = {
      branches: [
        {
          repo: 'acme/app',
          branch: 'main',
          commit: 'a'.repeat(40),
          scanned_at: '2026-12-19T00:00:00.000Z',
          complete: true,
          projects: [{ untrusted: true, text: '{"name":"hub"}' }],
        },
      ],
      counts: { functions: 1, keys: 0, tools_read: 1, tools_write: 0, switches: 1 },
      findings: [],
    };
    expect(aiPostureSchema.safeParse(valid).success).toBe(true);
    expect(
      aiPostureSchema.safeParse({
        ...valid,
        branches: [{ ...valid.branches[0], projects: [{ name: 'hub' }] }],
      }).success
    ).toBe(false);
  });

  it('requires findings_truncated on pulls.get responses', () => {
    const base = {
      pull: {
        id: '22222222-2222-4222-8222-222222222222',
        repo: 'acme/app',
        number: 42,
        title: { untrusted: true, text: 'Hardening PR' },
        author: { untrusted: true, text: 'alice' },
        url: { untrusted: true, text: 'https://github.com/acme/app/pull/42' },
        base_ref: { untrusted: true, text: 'main' },
        head_ref: { untrusted: true, text: 'fix/hardening' },
        head_sha: 'b'.repeat(40),
        from_fork: false,
        draft: false,
        state: 'open',
        opened_at: '2026-12-19T00:00:00.000Z',
        updated_at: '2026-12-19T00:00:00.000Z',
        closed_at: null,
        scanned_sha: 'b'.repeat(40),
        scanned_at: '2026-12-19T00:00:00.000Z',
        scan: {},
        findings_open: 0,
        findings_by_severity: {},
        review_state: 'not_configured',
      },
      findings: [],
      findings_truncated: true,
      review: {
        state: 'not_configured',
        read_at: null,
        comments: { untrusted: true, text: '[]' },
      },
    };
    expect(pullDetailSchema.safeParse(base).success).toBe(true);
    const missing = { pull: base.pull, findings: base.findings, review: base.review };
    expect(pullDetailSchema.safeParse(missing).success).toBe(false);
  });
});

describe('AssetsScreen parent selector helpers', () => {
  it('formats distinct names with keys and avoids duplicating identical keys', () => {
    expect(
      formatAssetOptionLabel({
        key: 'repo:acme/app',
        name: { untrusted: true, text: 'acme/app' },
      })
    ).toBe('acme/app (repo:acme/app)');
    expect(
      formatAssetOptionLabel({
        key: 'repo:acme/app',
        name: { untrusted: true, text: 'repo:acme/app' },
      })
    ).toBe('repo:acme/app');
    expect(
      formatAssetOptionLabel({
        key: 'domain:api.example.com',
        name: { untrusted: true, text: '   ' },
      })
    ).toBe('domain:api.example.com');
  });

  it('builds sorted deduplicated parent options from catalog and page items', () => {
    const repoB = {
      id: '11111111-1111-4111-8111-111111111111',
      parent_id: null,
      key: 'repo:zeta/api',
      kind: 'repo',
      name: { untrusted: true as const, text: 'zeta/api' },
      first_seen_at: '2026-12-19T00:00:00Z',
      last_seen_at: '2026-12-19T00:00:00Z',
    };
    const repoA = {
      id: '22222222-2222-4222-8222-222222222222',
      parent_id: null,
      key: 'repo:alpha/web',
      kind: 'repo',
      name: { untrusted: true as const, text: 'alpha/web' },
      first_seen_at: '2026-12-19T00:00:00Z',
      last_seen_at: '2026-12-19T00:00:00Z',
    };
    const childPkg = {
      id: '33333333-3333-4333-8333-333333333333',
      parent_id: repoA.id,
      key: 'pkg:alpha/web/express',
      kind: 'package',
      name: { untrusted: true as const, text: 'express' },
      first_seen_at: '2026-12-19T00:00:00Z',
      last_seen_at: '2026-12-19T00:00:00Z',
    };
    expect(buildParentAssetOptions([repoB, childPkg], [repoA, repoB])).toEqual([
      { key: 'repo:alpha/web', label: 'alpha/web (repo:alpha/web)' },
      { key: 'repo:zeta/api', label: 'zeta/api (repo:zeta/api)' },
    ]);
  });

  it('renders Parent asset as an accessible select with All parents default option', () => {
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
        createElement(PlaceContext.Provider, { value: 'Inventory' }, createElement(AssetsScreen))
      )
    );
    expect(html).toContain('Parent asset');
    expect(html).toContain('<option value="" selected="">All parents</option>');
    expect(html).not.toContain('Parent asset key');
    expect(html).not.toContain('placeholder="e.g. repo:acme/app"');
  });
});
