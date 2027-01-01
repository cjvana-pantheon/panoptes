import { createElement } from 'react';
import type * as React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext } from '../ui.js';
import { parseOffensiveSteps, RedteamPanel } from './redteam.js';
import type { RedteamWorkflowItem } from './redteam-api.js';
import {
  redteamAgentRunItemSchema,
  redteamWorkflowDetailSchema,
  redteamWorkflowItemSchema,
} from './redteam-api.js';

const ACCOUNT_ID = '11111111-1111-4111-8111-111111111111';
const reactMock = vi.hoisted(() => ({
  workflowId: '',
  agentCursors: [] as string[],
}));
const loadMock = vi.hoisted(() => ({
  sameKeyCalls: 0,
  workflow: null as RedteamWorkflowItem | null,
  detailLoading: false,
}));

vi.mock('react', async (importOriginal) => {
  const actual = await importOriginal<typeof React>();
  return {
    ...actual,
    useState: <T>(initial: T | (() => T)) => {
      const result = actual.useState(initial);
      if (
        reactMock.workflowId !== '' &&
        typeof initial === 'object' &&
        initial !== null &&
        'workflowId' in initial &&
        'cursors' in initial
      ) {
        return [{ workflowId: reactMock.workflowId, cursors: reactMock.agentCursors }, result[1]];
      }
      return result;
    },
  };
});

vi.mock('../load.js', () => ({
  useLoad: (_load: unknown, key: string) => {
    if (key === ACCOUNT_ID) {
      const call = loadMock.sameKeyCalls++;
      return {
        data:
          call === 0
            ? { items: [loadMock.workflow], next_cursor: null }
            : { items: [], next_cursor: null },
        loading: false,
        error: null,
        reload: vi.fn(),
      };
    }
    return {
      data: null,
      loading: loadMock.detailLoading,
      error: loadMock.detailLoading ? null : 'internal',
      reload: vi.fn(),
    };
  },
}));

const maximum = '9223372036854775807';
const workflow = {
  id: '00000000-0000-4000-8000-000000000001',
  engagement_id: '00000000-0000-4000-8000-000000000002',
  name: { untrusted: true, text: 'Synthetic workflow' },
  mode: 'internal',
  environment: 'local',
  source_repo: null,
  source_branch: null,
  source_commit: null,
  base_url: null,
  rate_limit: 5,
  write_acknowledged: true,
  execution_mode: 'scans',
  auto_advance: true,
  budget_micros: 1000000,
  spent_micros: maximum,
  stage: 'intake',
  summary: null,
  report_digest_sha256: null,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
} as const;

function renderFailedPagePanel(): string {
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
    id: ACCOUNT_ID,
    email: 'security@example.com',
    display_name: 'Security Lead',
    role: 'admin',
  };
  const analytics = { track: vi.fn(), flush: vi.fn() } as unknown as SiteAnalytics;
  return renderToStaticMarkup(
    createElement(
      AppContext.Provider,
      { value: { api, analytics, account, cloudflareAccess: false } },
      createElement(RedteamPanel, { onClose: () => {} })
    )
  );
}

describe('red-team browser contracts', () => {
  it('keeps widened spend and charge values as exact decimal strings', () => {
    expect(redteamWorkflowItemSchema.shape.spent_micros.parse(maximum)).toBe(maximum);
    expect(redteamAgentRunItemSchema.shape.budget_bound_micros.parse(maximum)).toBe(maximum);
    expect(redteamAgentRunItemSchema.shape.billed_micros.parse(maximum)).toBe(maximum);
    expect(redteamWorkflowItemSchema.shape.budget_micros.parse(1000000)).toBe(1000000);
    expect(redteamWorkflowItemSchema.shape.spent_micros.safeParse(100).success).toBe(false);
  });

  it('keeps previous-page recovery visible when a cursor page fails', () => {
    loadMock.sameKeyCalls = 0;
    loadMock.workflow = workflow;
    loadMock.detailLoading = false;
    reactMock.workflowId = workflow.id;
    reactMock.agentCursors = ['cursor-1'];
    const html = renderFailedPagePanel();
    expect(html).toContain('Workflow details are unavailable.');
    expect(html).not.toContain('Create a workflow to begin');
    const previous = /<button[^>]*>Previous page<\/button>/.exec(html)?.[0] ?? '';
    expect(previous).toBeTruthy();
    expect(previous).not.toMatch(/\sdisabled(?:=|\s|>)/);
  });

  it('retains the agent pagination cursor in workflow detail responses', () => {
    const parsed = redteamWorkflowDetailSchema.parse({
      workflow,
      scopes: [],
      principals: [],
      surfaces: [],
      surfaces_next_cursor: 'surfaces-page',
      checks: [],
      checks_next_cursor: 'checks-page',
      evidence: [],
      evidence_next_cursor: 'evidence-page',
      agent_runs: [],
      agent_runs_next_cursor: 'next-page',
      findings: [],
      findings_next_cursor: 'findings-page',
      artifacts: [],
      artifacts_next_cursor: 'artifacts-page',
      metrics: { todo: 0, pass: 0, finding: 0, blocked: 0, na: 0, pending_agents: 0 },
      truncated: false,
    });
    expect(parsed.agent_runs_next_cursor).toBe('next-page');
    expect(parsed.surfaces_next_cursor).toBe('surfaces-page');
    expect(parsed.checks_next_cursor).toBe('checks-page');
    expect(parsed.evidence_next_cursor).toBe('evidence-page');
    expect(parsed.findings_next_cursor).toBe('findings-page');
    expect(parsed.artifacts_next_cursor).toBe('artifacts-page');
    expect(parsed.workflow.spent_micros).toBe(maximum);
  });

  it('accepts the documented exploit-chain method/path input without output wrappers', () => {
    expect(
      parseOffensiveSteps('[{"method":"POST","path":"/api/login","body_template":"{}"}]')
    ).toEqual([{ method: 'POST', path: '/api/login', body_template: '{}' }]);
    expect(() => parseOffensiveSteps('[]')).toThrow();
    expect(() => parseOffensiveSteps('[{"method":"TRACE","path":"/api/login"}]')).toThrow();
    expect(() =>
      parseOffensiveSteps(
        JSON.stringify(Array.from({ length: 9 }, () => ({ method: 'GET', path: '/' })))
      )
    ).toThrow();
  });
});
