import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import type { ServiceMappingPreviewItem } from '@panoptes/core/services';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import {
  InstallationIdentityBadge,
  buildInstallationIdentity,
  resolveInstallationHost,
} from '../brand-mark.js';
import { AppContext, PlaceContext, PrintBriefingHeader } from '../ui.js';
import {
  buildFindingsSavedDefinition,
  describeFindingsSavedView,
  formatFindingsResultSummary,
} from './findings-saved-views.js';
import { buildGovernanceSetupChecklist, scopeSchema } from './governance-model.js';
import { GovernanceScreen } from './governance.js';
import { buildViewerMappingRequestText, previewToServiceWorkspace } from './services.js';

const noopAnalytics = {
  page: () => {},
  event: () => {},
  error: () => {},
} as unknown as SiteAnalytics;

function stubApi(): ApiClient {
  return {
    call: () => Promise.reject(new Error('unexpected api call during static render')),
  } as unknown as ApiClient;
}

function renderWithApp(account: Account, element: ReturnType<typeof createElement>): string {
  return renderToStaticMarkup(
    createElement(
      PlaceContext.Provider,
      { value: '/governance' },
      createElement(
        AppContext.Provider,
        {
          value: {
            account,
            api: stubApi(),
            analytics: noopAnalytics,
            cloudflareAccess: false,
          },
        },
        element
      )
    )
  );
}

describe('installation identity UI & print briefing header', () => {
  it('normalizes host and builds non-secret installation identity summaries', () => {
    expect(resolveInstallationHost('https://desk.northwind.example.com/rundown?secret=1')).toEqual({
      publicOrigin: 'https://desk.northwind.example.com',
      host: 'desk.northwind.example.com',
    });
    expect(resolveInstallationHost('https://user:pass@desk.example.com')).toEqual({
      publicOrigin: null,
      host: null,
    });

    const identity = buildInstallationIdentity({
      metaName: 'Northwind Staging',
      metaOrigin: 'https://staging.northwind.example.com',
    });
    expect(identity.summary).toBe('Northwind Staging (staging.northwind.example.com)');
    expect(identity.badgeText).toBe('Northwind Staging @ staging.northwind.example.com');

    const badgeHtml = renderToStaticMarkup(createElement(InstallationIdentityBadge, { identity }));
    expect(badgeHtml).toContain('Northwind Staging');
    expect(badgeHtml).toContain('staging.northwind.example.com');

    const printHtml = renderToStaticMarkup(
      createElement(PrintBriefingHeader, {
        title: 'Security Rundown',
        subtitle: 'Generated from live records',
      })
    );
    expect(printHtml).toContain('data-print-installation="true"');
    expect(printHtml).toContain('Installation');
    expect(printHtml).toContain('Security Rundown');
  });
});

describe('findings group totals and saved scoped filters helpers', () => {
  it('formats accurate total_groups and total_findings across paginated views', () => {
    expect(
      formatFindingsResultSummary({
        pageCount: 20,
        pageIndex: 0,
        pageSize: 20,
        totalGroups: 84,
        totalFindings: 1120,
        grouped: true,
      })
    ).toBe('Showing 1-20 of 84 groups (1,120 findings)');

    expect(
      formatFindingsResultSummary({
        pageCount: 12,
        pageIndex: 2,
        pageSize: 20,
        totalGroups: 52,
        totalFindings: 640,
        grouped: true,
      })
    ).toBe('Showing 41-52 of 52 groups (640 findings)');

    expect(
      formatFindingsResultSummary({
        pageCount: 1,
        pageIndex: 0,
        pageSize: 20,
        totalGroups: 1,
        totalFindings: 1,
        grouped: true,
      })
    ).toBe('Showing 1-1 of 1 group (1 finding)');
  });

  it('builds and describes saved findings filter definitions cleanly', () => {
    const def = buildFindingsSavedDefinition({
      repo: ' northwind/api-gateway ',
      branch: ' main ',
      workspace: ' apps/api ',
      severity: 'high',
      status: 'open',
      source: 'scanner',
      family: 'agent-guard',
      q: ' workflow ',
      overdue: true,
      group_by: 'groups',
    });
    expect(def).toEqual({
      kind: 'findings',
      repo: 'northwind/api-gateway',
      branch: 'main',
      workspace: 'apps/api',
      severity: 'high',
      status: 'open',
      source: 'scanner',
      family: 'agent-guard',
      q: 'workflow',
      overdue: true,
      group_by: 'groups',
    });

    const summary = describeFindingsSavedView(def);
    expect(summary).toContainEqual(['Repository', 'northwind/api-gateway']);
    expect(summary).toContainEqual(['Branch', 'main']);
    expect(summary).toContainEqual(['Workspace', 'apps/api']);
    expect(summary).toContainEqual(['Due', 'Overdue only']);
  });
});

describe('services guided mapping preview & viewer request path', () => {
  const intakeItem: ServiceMappingPreviewItem = {
    repository: { untrusted: true, text: 'northwind/checkout' },
    workspace: { untrusted: true, text: 'apps/api' },
    suggested_service_name: { untrusted: true, text: 'checkout / api' },
    source: 'intake_report',
    can_register_with_workspace: true,
    active: 14,
    urgent: 3,
    overdue: 1,
    unassigned: 14,
    latest_report_id: '00000000-0000-4000-8000-0000000000aa',
    branch: { untrusted: true, text: 'main' },
    commit_sha: { untrusted: true, text: 'abcdef1234567890' },
    format: 'sarif',
    evidence: 'recent',
    issues_at: '2026-12-20T12:00:00Z',
    reported_at: '2026-12-20T12:00:00Z',
  };

  const assetOnlyItem: ServiceMappingPreviewItem = {
    repository: { untrusted: true, text: 'acme/infra-ops' },
    workspace: { untrusted: true, text: '.' },
    suggested_service_name: { untrusted: true, text: 'infra-ops' },
    source: 'findings_asset',
    can_register_with_workspace: false,
    active: 5,
    urgent: 1,
    overdue: 0,
    unassigned: 5,
    latest_report_id: null,
    branch: null,
    commit_sha: null,
    format: null,
    evidence: null,
    issues_at: null,
    reported_at: null,
  };

  it('converts intake-backed preview items into ServiceWorkspace and returns null for findings-only items', () => {
    const ws = previewToServiceWorkspace(intakeItem);
    expect(ws?.repository.text).toBe('northwind/checkout');
    expect(ws?.workspace.text).toBe('apps/api');
    expect(previewToServiceWorkspace(assetOnlyItem)).toBeNull();
  });

  it('builds structured copyable viewer mapping request text with exact admin steps', () => {
    const requestText = buildViewerMappingRequestText(
      [intakeItem, assetOnlyItem],
      'Northwind Staging (staging.northwind.example.com)'
    );
    expect(requestText).toContain(
      'Installation: Northwind Staging (staging.northwind.example.com)'
    );
    expect(requestText).toContain('northwind/checkout / apps/api');
    expect(requestText).toContain('suggested service "checkout / api"');
    expect(requestText).toContain('acme/infra-ops / Repository root (.)');
    expect(requestText).toContain('Administrator steps:');
    expect(requestText).toContain('Open /services');
  });
});

describe('governance unconfigured state & explainer', () => {
  it('parses configured/unconfigured scope metadata and generates copyable setup checklist', () => {
    const parsed = scopeSchema.parse({
      version: 0,
      review_days: 90,
      identity_ids: [],
      selected: 0,
      configured: false,
      unconfigured_reason: 'No user or API key identities are selected.',
    });
    expect(parsed.configured).toBe(false);
    expect(parsed.unconfigured_reason).toContain('No user or API key');

    const checklist = buildGovernanceSetupChecklist(90, 'Northwind Staging (staging.example.com)');
    expect(checklist).toContain('0 identities selected / Every 90 days (Export disabled)');
    expect(checklist).toContain('Configure review scope & export');
    expect(checklist).toContain('Installation: Northwind Staging (staging.example.com)');
  });

  it('renders the governance vs framework controls vs export scope explainer on /governance', () => {
    const viewer: Account = {
      id: '00000000-0000-4000-8000-000000000002',
      email: 'viewer@northwind.example.com',
      display_name: 'Northwind Viewer',
      role: 'member',
    };
    const html = renderWithApp(viewer, createElement(GovernanceScreen));
    expect(html).toContain('How governance reviews, framework scores, and exports relate');
    expect(html).toContain('Periodic control &amp; access reviews');
    expect(html).toContain('Automated framework coverage scores');
    expect(html).toContain('Export scope (included vs excluded)');
    expect(html).toContain('Open framework controls');
    expect(html).not.toContain('Edit scope');
  });
});
