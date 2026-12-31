import { readFileSync } from 'node:fs';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext, PlaceContext } from '../ui.js';
import {
  FindingRemediationFollowupCard,
  FindingRemediationFollowupContent,
  FollowupsWorkspaceTab,
  WafConsolidationPreviewPanel,
  WorkFollowupsContent,
  WorkFollowupsView,
  buildFollowupCreateDraft,
  canManageFollowups,
  findConsolidatedGroupForSprintItem,
  followupCreateResponseSchema,
  followupPriorityLabel,
  followupPriorityTone,
  followupStatusLabel,
  followupStatusTone,
  followupUpdateResponseSchema,
  followupsListClientSchema,
  formatFollowupTicketMarkdown,
  formatSprintWorkstreamTicketMarkdown,
  formatUtcTimestamp,
  mitigationsConsolidatePreviewClientSchema,
  nextFollowupProgressions,
  providerDisplayLabel,
  recommendedFollowupClientSchema,
  remediationKindLabel,
  validateFollowupCreateInput,
  validateVerifyFixedInput,
  type FollowupViewClient,
  type FollowupsListClient,
  type MitigationsConsolidatePreviewClient,
  type RecommendedFollowupClient,
} from './remediation-followup-card.js';

function renderInApp(node: ReactNode, role: Account['role'] = 'admin'): string {
  const analytics = { track: vi.fn(), flush: vi.fn() } as unknown as SiteAnalytics;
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
    role,
  };
  return renderToStaticMarkup(
    createElement(
      AppContext.Provider,
      { value: { api, analytics, account, cloudflareAccess: false } },
      createElement(PlaceContext.Provider, { value: 'My work' }, node)
    )
  );
}

const FINDING_ID = '11111111-1111-4111-8111-111111111111';
const MITIGATION_ID = '22222222-2222-4222-8222-222222222222';
const FOLLOWUP_ID = '33333333-3333-4333-8333-333333333333';
const OWNER_ID = '44444444-4444-4444-8444-444444444444';

const SAMPLE_BLUEPRINT: RecommendedFollowupClient = {
  title: { untrusted: true, text: 'Parameterize SQL query in GET /api/orders' },
  remediation_kind: 'code_fix',
  root_cause_summary: {
    untrusted: true,
    text: 'Query parameter q is concatenated directly into SQL statement.',
  },
  fix_plan: {
    untrusted: true,
    text: 'Use parameterized query bindings in demo/api-service and add unit tests.',
  },
  verification_criteria: {
    untrusted: true,
    text: 'Regression tests pass and Panoptes scanner recheck confirms SQLi finding absent.',
  },
  priority: 'p0_immediate',
  recommended_due_days: 7,
  waf_cleanup_required: true,
};

const SAMPLE_FOLLOWUP: FollowupViewClient = {
  id: FOLLOWUP_ID,
  finding_id: FINDING_ID,
  finding_title: { untrusted: true, text: 'SQL injection in GET /api/orders search parameter' },
  finding_status: 'open',
  finding_severity: 'critical',
  mitigation_id: MITIGATION_ID,
  mitigation_provider: 'cloudflare',
  mitigation_kind: 'waf_rule',
  mitigation_rule_mode: 'audit_only',
  mitigation_expires_at: '2027-01-03T12:00:00.000Z',
  title: { untrusted: true, text: 'Parameterize SQL query in GET /api/orders' },
  root_cause_summary: {
    untrusted: true,
    text: 'Query parameter q is concatenated directly into SQL statement.',
  },
  fix_plan: {
    untrusted: true,
    text: 'Use parameterized query bindings in demo/api-service and add unit tests.',
  },
  verification_criteria: {
    untrusted: true,
    text: 'Regression tests pass and Panoptes scanner recheck confirms SQLi finding absent.',
  },
  remediation_kind: 'code_fix',
  status: 'open',
  priority: 'p0_immediate',
  owner_account_id: OWNER_ID,
  owner_name: { untrusted: true, text: 'Alex Rivera' },
  due_at: '2026-12-26T18:00:00.000Z',
  overdue: true,
  tracking_ref: { untrusted: true, text: 'ENG-412' },
  verification_evidence: null,
  waf_cleanup_required: true,
  waf_cleanup_needed: true,
  waf_retired_at: null,
  completed_at: null,
  verified_at: null,
  created_at: '2026-12-20T12:00:00.000Z',
  updated_at: '2026-12-21T12:00:00.000Z',
};

const SAMPLE_LIST: FollowupsListClient = {
  items: [SAMPLE_FOLLOWUP],
  open_count: 1,
  overdue_count: 1,
  waf_cleanup_needed_count: 1,
};

const SAMPLE_CONSOLIDATION: MitigationsConsolidatePreviewClient = {
  total_findings_analyzed: 5,
  waf_applicable_count: 4,
  non_applicable_count: 1,
  rules_saved_count: 3,
  estimated_wcu_saved: 60,
  consolidated_groups: [
    {
      group_key: 'sql_injection|/api/v1|api.example.com',
      attack_class: 'sql_injection',
      route_prefix: { untrusted: true, text: '/api/v1<script>r()</script>' },
      hostname: { untrusted: true, text: 'api.example.com' },
      finding_count: 4,
      finding_ids: [FINDING_ID, '55555555-5555-4555-8555-555555555555'],
      severity: 'critical',
      recommended_ttl_days: 7,
      rule_name: { untrusted: true, text: 'panoptes-consolidated-sqli-api-v1' },
      target_scope: { untrusted: true, text: 'api.example.com/api/v1*' },
      audit_expression: {
        untrusted: true,
        text: '(http.request.uri.path starts_with "/api/v1") # log',
      },
      enforce_expression: {
        untrusted: true,
        text: '(http.request.uri.path starts_with "/api/v1") # block',
      },
    },
  ],
  remediation_sprint_plan: [
    {
      priority: 'p0_immediate',
      finding_count: 4,
      attack_class: 'sql_injection',
      route_prefix: { untrusted: true, text: '/api/v1' },
      shared_root_cause_action: {
        untrusted: true,
        text: 'Adopt parameterized SQL builder across all /api/v1 handlers.',
      },
    },
  ],
  classification: 'temporary_mitigation',
  is_remediation: false,
  mitigation_disclaimer:
    'Temporary mitigation only -- not a remediation. Consolidated WAF rules never close findings.',
};

describe('Remediation Follow-Up Tracker schemas, helpers, and rendering', () => {
  it('validates untrusted wire schemas and rejects unwrapped strings', () => {
    expect(recommendedFollowupClientSchema.safeParse(SAMPLE_BLUEPRINT).success).toBe(true);
    expect(followupsListClientSchema.safeParse(SAMPLE_LIST).success).toBe(true);
    expect(
      followupCreateResponseSchema.safeParse({
        followup: SAMPLE_FOLLOWUP,
      }).success
    ).toBe(true);
    expect(
      followupUpdateResponseSchema.safeParse({
        followup: {
          ...SAMPLE_FOLLOWUP,
          status: 'verified_fixed',
          verified_at: '2026-12-28T10:00:00.000Z',
        },
        waf_cleanup_reminder: 'Retire active Cloudflare temporary rule now that fix is verified.',
      }).success
    ).toBe(true);

    // Rejects raw unwrapped title
    expect(
      followupsListClientSchema.safeParse({
        ...SAMPLE_LIST,
        items: [{ ...SAMPLE_FOLLOWUP, title: 'raw title' }],
      }).success
    ).toBe(false);

    // Rejects raw unwrapped tracking_ref
    expect(
      followupsListClientSchema.safeParse({
        ...SAMPLE_LIST,
        items: [{ ...SAMPLE_FOLLOWUP, tracking_ref: 'ENG-412' }],
      }).success
    ).toBe(false);

    // Rejects raw unwrapped owner_name
    expect(
      followupsListClientSchema.safeParse({
        ...SAMPLE_LIST,
        items: [{ ...SAMPLE_FOLLOWUP, owner_name: 'Alex Rivera' }],
      }).success
    ).toBe(false);

    // Validates mitigations.consolidate_preview and enforces temporary framing + untrusted fields
    expect(mitigationsConsolidatePreviewClientSchema.safeParse(SAMPLE_CONSOLIDATION).success).toBe(
      true
    );
    expect(
      mitigationsConsolidatePreviewClientSchema.safeParse({
        ...SAMPLE_CONSOLIDATION,
        remediation_sprint_plan: [
          {
            priority: 'p0_immediate',
            finding_count: 4,
            attack_class: 'sql_injection',
            route_prefix: '/api/v1',
            shared_root_cause_action: 'Plain string action from server.',
            consolidated_group_key: 'sql_injection|/api/v1|api.example.com',
          },
          {
            priority: 'p1_urgent',
            finding_count: 1,
            attack_class: 'secret_rotation',
            route_prefix: 'non-http',
            shared_root_cause_action: 'Rotate leaked credentials directly.',
            consolidated_group_key: null,
          },
        ],
      }).success
    ).toBe(true);
    expect(
      mitigationsConsolidatePreviewClientSchema.safeParse({
        ...SAMPLE_CONSOLIDATION,
        remediation_sprint_plan: [
          {
            priority: 'p0_immediate',
            finding_count: 4,
            attack_class: 'sql_injection',
            route_prefix: '/api/v1',
            shared_root_cause_action: 'Empty group key rejected.',
            consolidated_group_key: '',
          },
        ],
      }).success
    ).toBe(false);
    expect(
      mitigationsConsolidatePreviewClientSchema.safeParse({
        ...SAMPLE_CONSOLIDATION,
        is_remediation: true,
      }).success
    ).toBe(false);
    expect(
      mitigationsConsolidatePreviewClientSchema.safeParse({
        ...SAMPLE_CONSOLIDATION,
        consolidated_groups: [
          {
            ...SAMPLE_CONSOLIDATION.consolidated_groups[0]!,
            route_prefix: '/api/v1',
          },
        ],
      }).success
    ).toBe(false);
  });

  it('formats UTC dates, status/priority tones, progression steps, and form validation cleanly', () => {
    expect(formatUtcTimestamp('2026-12-28T19:56:00.000Z')).toBe('28 Dec 2026, 19:56 UTC');
    expect(formatUtcTimestamp(null)).toBe('Not set');

    expect(canManageFollowups('admin')).toBe(true);
    expect(canManageFollowups('member')).toBe(true);
    expect(canManageFollowups('read')).toBe(false);
    expect(canManageFollowups('viewer')).toBe(false);

    expect(followupStatusLabel('open')).toBe('Open');
    expect(followupStatusLabel('in_progress')).toBe('In progress');
    expect(followupStatusLabel('pr_opened')).toBe('PR opened');
    expect(followupStatusLabel('awaiting_verification')).toBe('Awaiting verification');
    expect(followupStatusLabel('verified_fixed')).toBe('Verified fixed');
    expect(followupStatusTone('verified_fixed')).toBe('go');
    expect(followupStatusTone('blocked')).toBe('stop');
    expect(followupStatusTone('awaiting_verification')).toBe('warn');

    expect(followupPriorityLabel('p0_immediate')).toBe('P0 Immediate');
    expect(followupPriorityTone('p0_immediate')).toBe('stop');
    expect(followupPriorityTone('p1_urgent')).toBe('warn');
    expect(remediationKindLabel('code_fix')).toBe('Code fix');
    expect(remediationKindLabel('secret_rotation')).toBe('Secret rotation');
    expect(providerDisplayLabel('cloudflare')).toBe('Cloudflare');
    expect(providerDisplayLabel('aws_waf')).toBe('AWS WAFv2');
    expect(providerDisplayLabel('modsecurity')).toBe('ModSecurity');
    expect(providerDisplayLabel('nginx')).toBe('NGINX');
    expect(providerDisplayLabel('cloud_armor')).toBe('Cloud Armor');
    expect(providerDisplayLabel('fastly')).toBe('Fastly VCL');
    expect(providerDisplayLabel('envoy')).toBe('Envoy / Istio');
    expect(providerDisplayLabel('other')).toBe('Other WAF');

    const followupTicket = formatFollowupTicketMarkdown(SAMPLE_FOLLOWUP);
    expect(followupTicket).toContain('# [Security Remediation]');
    expect(followupTicket).toContain('is_remediation: false');
    expect(followupTicket).toContain('Post-Fix WAF Retirement Checklist');
    expect(followupTicket).toContain('ENG-412');

    const sprintTicket = formatSprintWorkstreamTicketMarkdown(
      SAMPLE_CONSOLIDATION.remediation_sprint_plan[0]!,
      'fastly',
      SAMPLE_CONSOLIDATION.consolidated_groups[0]
    );
    expect(sprintTicket).toContain('# [Security Remediation]');
    expect(sprintTicket).toContain('Fastly VCL');
    expect(sprintTicket).toContain('is_remediation: false');

    // Matches sprint workstream to exact group by consolidated_group_key even when two hosts share class + route_prefix
    const secondHostGroup = {
      ...SAMPLE_CONSOLIDATION.consolidated_groups[0]!,
      group_key: 'sql_injection|/api/v1|admin.example.com',
      hostname: { untrusted: true as const, text: 'admin.example.com' },
      finding_ids: ['66666666-6666-4666-8666-666666666666'],
      rule_name: { untrusted: true as const, text: 'panoptes-consolidated-sqli-admin-v1' },
      target_scope: { untrusted: true as const, text: 'admin.example.com/api/v1*' },
    };
    const multiHostGroups = [SAMPLE_CONSOLIDATION.consolidated_groups[0]!, secondHostGroup];
    const keyedSprintItem = {
      ...SAMPLE_CONSOLIDATION.remediation_sprint_plan[0]!,
      consolidated_group_key: secondHostGroup.group_key,
    };
    const matchedByKey = findConsolidatedGroupForSprintItem(keyedSprintItem, multiHostGroups);
    expect(matchedByKey?.group_key).toBe(secondHostGroup.group_key);
    const keyedTicket = formatSprintWorkstreamTicketMarkdown(
      keyedSprintItem,
      'cloudflare',
      matchedByKey
    );
    expect(keyedTicket).toContain('panoptes-consolidated-sqli-admin-v1');
    expect(keyedTicket).toContain('66666666-6666-4666-8666-666666666666');

    // Explicit null consolidated_group_key (non-applicable direct workstream) never binds to a WAF group
    expect(
      findConsolidatedGroupForSprintItem(
        { ...SAMPLE_CONSOLIDATION.remediation_sprint_plan[0]!, consolidated_group_key: null },
        multiHostGroups
      )
    ).toBeUndefined();

    // Legacy mock without consolidated_group_key falls back to attack_class + route_prefix
    const legacyGroup = {
      ...SAMPLE_CONSOLIDATION.consolidated_groups[0]!,
      route_prefix: { untrusted: true as const, text: '/api/v1' },
    };
    expect(
      findConsolidatedGroupForSprintItem(SAMPLE_CONSOLIDATION.remediation_sprint_plan[0]!, [
        legacyGroup,
      ])?.group_key
    ).toBe(legacyGroup.group_key);

    const openSteps = nextFollowupProgressions('open');
    expect(openSteps.map((s) => s.label)).toEqual([
      'Start work',
      'PR opened',
      'Awaiting verification',
      'Verify fixed',
    ]);
    expect(openSteps.at(-1)?.requiresVerificationDialog).toBe(true);
    expect(nextFollowupProgressions('awaiting_verification').map((s) => s.target)).toEqual([
      'verified_fixed',
    ]);

    const draft = buildFollowupCreateDraft(SAMPLE_BLUEPRINT);
    expect(draft.title).toBe('Parameterize SQL query in GET /api/orders');
    expect(draft.due_days).toBe('7');
    expect(draft.priority).toBe('p0_immediate');

    expect(validateFollowupCreateInput(draft).ok).toBe(true);
    const badDue = validateFollowupCreateInput({ ...draft, due_days: '91' });
    expect(badDue.ok).toBe(false);
    if (!badDue.ok) expect(badDue.field).toBe('due_days');

    expect(validateVerifyFixedInput('', '').ok).toBe(false);
    const verified = validateVerifyFixedInput(
      'Merged PR #42 with parameterized SQL bindings.',
      'commit 8ba036c'
    );
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.evidence['verified_via']).toBe('root_cause_fix');
      expect(verified.evidence['waf_only']).toBeUndefined();
      expect(verified.evidence['reference']).toBe('commit 8ba036c');
    }
  });

  it('renders finding follow-up card, pre-populated create form, cleanup reminder, read-only gating, and /work view', () => {
    const findingHtml = renderInApp(
      createElement(FindingRemediationFollowupContent, {
        data: SAMPLE_LIST,
        loading: false,
        error: null,
        canWrite: true,
        showCreateForm: true,
        draft: buildFollowupCreateDraft(SAMPLE_BLUEPRINT),
        createFieldError: null,
        createBusy: false,
        createFeedback: null,
        updateBusy: false,
        activeTransitionId: null,
        updateFeedback: null,
        cleanupReminder:
          'Root-cause fix verified while temporary Cloudflare WAF rule is still active. Retire the rule.',
        hasBlueprint: true,
        onRetry: vi.fn(),
        onToggleCreate: vi.fn(),
        onApplyBlueprint: vi.fn(),
        onDraftChange: vi.fn(),
        onSubmitCreate: vi.fn(),
        onTransition: vi.fn(),
        onRequestVerify: vi.fn(),
      })
    );
    expect(findingHtml).toContain('col-start-1');
    expect(findingHtml).toContain('ph-no-capture');
    expect(findingHtml).toContain('Root-cause remediation follow-ups (1)');
    expect(findingHtml).toContain('Overdue');
    expect(findingHtml).toContain('WAF cleanup due');
    expect(findingHtml).toContain('WAF cleanup reminder');
    expect(findingHtml).toContain('Alex Rivera');
    expect(findingHtml).toContain('26 Dec 2026, 18:00 UTC');
    expect(findingHtml).toContain('ENG-412');
    expect(findingHtml).toContain('Start work');
    expect(findingHtml).toContain('PR opened');
    expect(findingHtml).toContain('Awaiting verification');
    expect(findingHtml).toContain('Verify fixed');
    expect(findingHtml).toContain('Save remediation follow-up');
    expect(findingHtml).toContain('Copy remediation ticket (Jira / GitHub / Linear)');

    // Read-only view hides creation form and progression buttons, but keeps read-only ticket copy
    const readOnlyFindingHtml = renderInApp(
      createElement(FindingRemediationFollowupContent, {
        data: SAMPLE_LIST,
        loading: false,
        error: null,
        canWrite: false,
        showCreateForm: true,
        draft: buildFollowupCreateDraft(SAMPLE_BLUEPRINT),
        createFieldError: null,
        createBusy: false,
        createFeedback: null,
        updateBusy: false,
        activeTransitionId: null,
        updateFeedback: null,
        cleanupReminder: null,
        hasBlueprint: true,
        onRetry: vi.fn(),
        onToggleCreate: vi.fn(),
        onApplyBlueprint: vi.fn(),
        onDraftChange: vi.fn(),
        onSubmitCreate: vi.fn(),
        onTransition: vi.fn(),
        onRequestVerify: vi.fn(),
      })
    );
    expect(readOnlyFindingHtml).not.toContain('Save remediation follow-up');
    expect(readOnlyFindingHtml).not.toContain('Start work');
    expect(readOnlyFindingHtml).not.toContain('Verify fixed');
    expect(readOnlyFindingHtml).toContain('Copy remediation ticket (Jira / GitHub / Linear)');
    expect(readOnlyFindingHtml).toContain('Read-only access.');

    // Full-desk /work?view=followups view renders KPI strip, filters, consolidation panel, and finding links
    const workHtml = renderInApp(
      createElement(WorkFollowupsContent, {
        data: SAMPLE_LIST,
        loading: false,
        error: null,
        filter: { status: '', mineOnly: false, overdueOnly: false, cleanupNeededOnly: false },
        canWrite: true,
        updateBusy: false,
        activeTransitionId: null,
        updateFeedback: null,
        cleanupReminder: null,
        showConsolidation: true,
        consolidationProvider: 'fastly',
        consolidationSeverity: '',
        consolidationData: SAMPLE_CONSOLIDATION,
        consolidationLoading: false,
        consolidationError: null,
        onToggleConsolidation: vi.fn(),
        onConsolidationProviderChange: vi.fn(),
        onConsolidationSeverityChange: vi.fn(),
        onRunConsolidation: vi.fn(),
        onFilterChange: vi.fn(),
        onClearFilters: vi.fn(),
        onRefresh: vi.fn(),
        onTransition: vi.fn(),
        onRequestVerify: vi.fn(),
      })
    );
    expect(workHtml).toContain('ph-no-capture');
    expect(workHtml).toContain('Open follow-ups');
    expect(workHtml).toContain('Overdue only');
    expect(workHtml).toContain('WAF cleanup due only');
    expect(workHtml).toContain(`/findings/${FINDING_ID}`);
    expect(workHtml).toContain('SQL injection in GET /api/orders search parameter');
    expect(workHtml).toContain('Multi-finding WAF rule consolidation preview');
    expect(workHtml).toContain('Temporary mitigation only -- not a remediation.');
    expect(workHtml).toContain('Fastly VCL');
    expect(workHtml).toContain('Envoy / Istio');
    expect(workHtml).toContain('Rules saved');
    expect(workHtml).toContain('Est. WCU saved');
    expect(workHtml).toContain('Unified root-cause remediation sprint plan (1)');
    expect(workHtml).toContain('&lt;script&gt;r()&lt;/script&gt;');
    expect(workHtml).not.toContain('<script>r()</script>');

    // Consolidation panel degrades gracefully with neutral Not run when server lacks capability
    const notWiredConsolidationHtml = renderInApp(
      createElement(WafConsolidationPreviewPanel, {
        provider: 'envoy',
        severity: '',
        data: null,
        loading: false,
        error: 'not_found',
        onProviderChange: vi.fn(),
        onSeverityChange: vi.fn(),
        onRunPreview: vi.fn(),
      })
    );
    expect(notWiredConsolidationHtml).toContain('Not run');
    expect(notWiredConsolidationHtml).toContain('data-tone="neutral"');
    expect(notWiredConsolidationHtml).not.toContain('role="alert"');

    // Stale consolidationData bound to a prior provider or severity is never mislabeled under a newly selected filter
    const mismatchedProviderHtml = renderInApp(
      createElement(WafConsolidationPreviewPanel, {
        provider: 'aws_waf',
        severity: '',
        data: SAMPLE_CONSOLIDATION,
        dataProvider: 'cloudflare',
        dataSeverity: '',
        loading: false,
        error: null,
        onProviderChange: vi.fn(),
        onSeverityChange: vi.fn(),
        onRunPreview: vi.fn(),
      })
    );
    expect(mismatchedProviderHtml).not.toContain('panoptes-consolidated-sqli-api-v1');
    expect(mismatchedProviderHtml).not.toContain('Audit and enforce expressions (AWS WAFv2)');
    expect(mismatchedProviderHtml).not.toContain('Audit and enforce expressions (Cloudflare)');

    const mismatchedSeverityHtml = renderInApp(
      createElement(WafConsolidationPreviewPanel, {
        provider: 'cloudflare',
        severity: 'critical',
        data: SAMPLE_CONSOLIDATION,
        dataProvider: 'cloudflare',
        dataSeverity: '',
        loading: false,
        error: null,
        onProviderChange: vi.fn(),
        onSeverityChange: vi.fn(),
        onRunPreview: vi.fn(),
      })
    );
    expect(mismatchedSeverityHtml).not.toContain('panoptes-consolidated-sqli-api-v1');

    // Smoke render connected wrappers
    const cardRootHtml = renderInApp(
      createElement(FindingRemediationFollowupCard, { findingId: FINDING_ID })
    );
    expect(cardRootHtml).toContain('col-start-1');
    const workRootHtml = renderInApp(createElement(WorkFollowupsView));
    expect(workRootHtml).toContain('Root-cause remediation follow-ups');
    expect(FollowupsWorkspaceTab).toBe(WorkFollowupsView);
  });

  it('keeps remediation-followup-card.tsx strictly ASCII/hex/rgb-free, keyboard-focusable pre blocks, and preserves /work keyboard tab order', () => {
    const cardSource = readFileSync(
      new URL('./remediation-followup-card.tsx', import.meta.url),
      'utf8'
    );
    for (let i = 0; i < cardSource.length; i += 1) {
      expect(cardSource.charCodeAt(i), `non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
    }
    expect(cardSource).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    expect(cardSource).not.toMatch(/\brgba?\s*\(/i);
    expect(cardSource).not.toContain('navigator.clipboard.writeText');
    expect(cardSource).toContain('copyTextSafely');
    expect(cardSource).not.toMatch(/<pre\s+className="parity-pre/);

    // Verify E2E keyboard tab order invariant in workflow.tsx:
    // queue FIRST, exceptions SECOND, followups STRICTLY between exceptions and rules, deadlines LAST!
    const workflowSource = readFileSync(new URL('./workflow.tsx', import.meta.url), 'utf8');
    const routesMatch = workflowSource.match(/const routes = \{([\s\S]*?)\};/);
    expect(routesMatch).not.toBeNull();
    const routeKeys = Array.from(routesMatch?.[1]?.matchAll(/^\s*([a-z]+):/gm) ?? []).map(
      (m) => m[1]
    );
    expect(routeKeys).toEqual(['queue', 'exceptions', 'followups', 'rules', 'deadlines']);
    expect(workflowSource).toContain('overflow-x-auto');
  });
});
