import { readFileSync } from 'node:fs';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext, PlaceContext } from '../ui.js';
import {
  FindingWafMitigationCard,
  RecordedMitigationsList,
  WAF_MITIGATION_BANNER_COPY,
  WafMitigationSimulationPanel,
  WafMitigationSuggestionPanel,
  WafMitigationTelemetryPanel,
  buildClientSideWafSimulation,
  buildMitigationCreateDraft,
  canManageMitigations,
  falsePositiveRiskLabel,
  falsePositiveRiskTone,
  formatFalsePositiveRatePct,
  formatSuggestionTicketMarkdown,
  isMitigationCleanupRequired,
  mitigationCreateResponseSchema,
  mitigationKindLabel,
  mitigationModeLabel,
  mitigationModeTone,
  mitigationTelemetryClientSchema,
  mitigationUpdateModeResponseSchema,
  mitigationsListClientSchema,
  omitRecordKey,
  promotionReadinessLabel,
  promotionReadinessTone,
  simulationBudgetTone,
  simulationCoverageTone,
  validateMitigationCreateInput,
  validateRetireReason,
  wafSimulateClientSchema,
  wafSuggestClientSchema,
  withMitigationKind,
  type MitigationTelemetryClient,
  type MitigationViewClient,
  type WafSimulateClient,
  type WafSuggestClient,
} from './waf-mitigation-card.js';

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
      createElement(PlaceContext.Provider, { value: 'Findings' }, node)
    )
  );
}

const FINDING_ID = '11111111-1111-4111-8111-111111111111';
const MITIGATION_ID = '22222222-2222-4222-8222-222222222222';
const FOLLOWUP_ID = '33333333-3333-4333-8333-333333333333';

const SAMPLE_APPLICABLE_SUGGESTION: WafSuggestClient = {
  finding_id: FINDING_ID,
  finding_title: { untrusted: true, text: 'SQL injection in GET /api/orders search parameter' },
  severity: 'critical',
  status: 'open',
  classification: 'temporary_mitigation',
  is_remediation: false,
  remediation_required: true,
  mitigation_disclaimer: WAF_MITIGATION_BANNER_COPY,
  waf_applicable: true,
  attack_class: 'sql_injection',
  applicability_reason:
    'HTTP query parameter on a public API route can be temporarily inspected at the edge while the parameterized query fix is deployed.',
  extracted_context: {
    route_path: { untrusted: true, text: '/api/orders' },
    http_method: 'GET',
    parameter_name: { untrusted: true, text: 'q' },
    header_name: null,
    hostname: { untrusted: true, text: 'api.example.com' },
    cve_id: null,
  },
  recommended_ttl_days: 7,
  max_ttl_days: 30,
  rules: [
    {
      provider: 'cloudflare',
      rule_name: { untrusted: true, text: 'panoptes-tmp-sqli-api-orders' },
      target_scope: { untrusted: true, text: 'GET api.example.com/api/orders (param q)' },
      audit_expression: {
        untrusted: true,
        text: '(http.request.uri.path eq "/api/orders" and http.request.uri.query contains "union select") # action: log',
      },
      enforce_expression: {
        untrusted: true,
        text: '(http.request.uri.path eq "/api/orders" and http.request.uri.query contains "union select") # action: block',
      },
      iac_snippet: {
        untrusted: true,
        text: 'resource "cloudflare_ruleset" "tmp_mitigation" { action = "log" }',
      },
      false_positive_risk: 'medium',
      false_positive_notes: ['Free-text search queries containing SQL keywords may match.'],
      coverage_gaps: [
        'Does not protect internal east-west callers bypassing the edge.',
        'Encoded or multi-step payloads can evade static signature matching.',
      ],
      rollout_steps: [
        'Deploy rule in audit/log mode for 24 to 72 hours.',
        'Inspect matched requests for benign traffic collisions.',
      ],
      rollback_guidance: 'Disable the ruleset entry in Cloudflare and verify 2xx search traffic.',
    },
    {
      provider: 'aws_waf',
      rule_name: { untrusted: true, text: 'panoptes-tmp-sqli-aws' },
      target_scope: { untrusted: true, text: 'GET /api/orders' },
      audit_expression: {
        untrusted: true,
        text: '{"Name":"panoptes-tmp-sqli","Action":{"Count":{}}}',
      },
      enforce_expression: {
        untrusted: true,
        text: '{"Name":"panoptes-tmp-sqli","Action":{"Block":{}}}',
      },
      iac_snippet: { untrusted: true, text: 'resource "aws_wafv2_web_acl" "tmp" {}' },
      false_positive_risk: 'low',
      false_positive_notes: ['Scoped to /api/orders query string.'],
      coverage_gaps: ['Internal VPC traffic bypasses CloudFront/ALB WAF.'],
      rollout_steps: ['Start in Count mode for 24-72 hours.'],
      rollback_guidance: 'Remove the temporary rule statement from the WebACL.',
    },
    {
      provider: 'modsecurity',
      rule_name: { untrusted: true, text: 'panoptes-tmp-sqli-modsec' },
      target_scope: { untrusted: true, text: 'GET /api/orders' },
      audit_expression: {
        untrusted: true,
        text: 'SecRule ARGS:q "@detectSQLi" "id:990101,phase:2,log,auditlog,pass"',
      },
      enforce_expression: {
        untrusted: true,
        text: 'SecRule ARGS:q "@detectSQLi" "id:990101,phase:2,log,deny,status:403"',
      },
      iac_snippet: null,
      false_positive_risk: 'medium',
      false_positive_notes: ['Verify ModSecurity SecRequestBodyAccess limits.'],
      coverage_gaps: ['Only inspects traffic traversing the reverse proxy.'],
      rollout_steps: ['Deploy with pass action and review audit log.'],
      rollback_guidance: 'Remove rule id 990101 and reload proxy configuration.',
    },
    {
      provider: 'nginx',
      rule_name: { untrusted: true, text: 'panoptes-tmp-sqli-nginx' },
      target_scope: { untrusted: true, text: 'GET /api/orders' },
      audit_expression: {
        untrusted: true,
        text: 'location = /api/orders { add_header X-Panoptes-Audit 1; }',
      },
      enforce_expression: { untrusted: true, text: 'location = /api/orders { return 403; }' },
      iac_snippet: null,
      false_positive_risk: 'high',
      false_positive_notes: ['Broad NGINX regex checks carry elevated false-positive risk.'],
      coverage_gaps: ['NGINX location blocks do not decode nested JSON payloads.'],
      rollout_steps: ['Test configuration with nginx -t before reload.'],
      rollback_guidance: 'Revert include file and run nginx -s reload.',
    },
    {
      provider: 'cloud_armor',
      rule_name: { untrusted: true, text: 'panoptes-tmp-sqli-armor' },
      target_scope: { untrusted: true, text: 'GET /api/orders' },
      audit_expression: {
        untrusted: true,
        text: "evaluatePreconfiguredExpr('sqli-v33-stable') && request.path == '/api/orders' # preview: true",
      },
      enforce_expression: {
        untrusted: true,
        text: "evaluatePreconfiguredExpr('sqli-v33-stable') && request.path == '/api/orders' # deny(403)",
      },
      iac_snippet: {
        untrusted: true,
        text: 'resource "google_compute_security_policy" "tmp" { preview = true }',
      },
      false_positive_risk: 'low',
      false_positive_notes: ['Uses Cloud Armor preview mode initially.'],
      coverage_gaps: ['Does not inspect internal GCP VPC traffic.'],
      rollout_steps: ['Enable preview=true for 24 to 72 hours.'],
      rollback_guidance: 'Delete the temporary priority rule from the Cloud Armor security policy.',
    },
    {
      provider: 'fastly',
      rule_name: { untrusted: true, text: 'panoptes-tmp-sqli-fastly' },
      target_scope: { untrusted: true, text: 'GET /api/orders' },
      audit_expression: {
        untrusted: true,
        text: 'if (req.url.path == "/api/orders" && req.url.qs ~ "(?i)union\\s+select") { log "panoptes_audit"; }',
      },
      enforce_expression: {
        untrusted: true,
        text: 'if (req.url.path == "/api/orders" && req.url.qs ~ "(?i)union\\s+select") { error 403 "Blocked"; }',
      },
      iac_snippet: {
        untrusted: true,
        text: 'resource "fastly_service_vcl" "tmp" {}',
      },
      false_positive_risk: 'medium',
      false_positive_notes: ['Inspect Fastly real-time logs before returning 403.'],
      coverage_gaps: ['Only inspects edge requests routed through Fastly.'],
      rollout_steps: ['Deploy VCL snippet in log-only mode for 24 to 72 hours.'],
      rollback_guidance: 'Remove the VCL snippet and activate the prior service version.',
    },
    {
      provider: 'envoy',
      rule_name: { untrusted: true, text: 'panoptes-tmp-sqli-envoy' },
      target_scope: { untrusted: true, text: 'GET /api/orders' },
      audit_expression: {
        untrusted: true,
        text: 'apiVersion: networking.istio.io/v1alpha3\nkind: EnvoyFilter # shadow_audit',
      },
      enforce_expression: {
        untrusted: true,
        text: 'apiVersion: networking.istio.io/v1alpha3\nkind: EnvoyFilter # deny_403',
      },
      iac_snippet: {
        untrusted: true,
        text: 'resource "kubernetes_manifest" "tmp_envoy_filter" {}',
      },
      false_positive_risk: 'low',
      false_positive_notes: ['Verify Envoy RBAC shadow logs in staging first.'],
      coverage_gaps: ['Does not replace parameterized queries inside the service.'],
      rollout_steps: ['Apply EnvoyFilter in shadow audit mode for 24 to 72 hours.'],
      rollback_guidance: 'Delete the EnvoyFilter manifest from the ingress namespace.',
    },
  ],
  recommended_followup: {
    title: { untrusted: true, text: 'Parameterize SQL query in GET /api/orders' },
    remediation_kind: 'code_fix',
    root_cause_summary: {
      untrusted: true,
      text: 'User query parameter q is interpolated directly into SQL WHERE clause.',
    },
    fix_plan: {
      untrusted: true,
      text: 'Replace string interpolation with bound SQL parameters in demo/api-service.',
    },
    verification_criteria: {
      untrusted: true,
      text: 'Unit tests cover SQL metacharacters and scanner recheck returns zero SQLi findings.',
    },
    priority: 'p0_immediate',
    recommended_due_days: 7,
    waf_cleanup_required: true,
  },
};

const SAMPLE_NON_APPLICABLE_SUGGESTION: WafSuggestClient = {
  ...SAMPLE_APPLICABLE_SUGGESTION,
  finding_title: { untrusted: true, text: 'Hardcoded API key committed in repository config' },
  waf_applicable: false,
  attack_class: null,
  applicability_reason:
    'Leaked credentials in git history cannot be mitigated by an HTTP WAF rule. Revoke and rotate the credential immediately and scrub repository config.',
  extracted_context: {
    route_path: null,
    http_method: null,
    parameter_name: null,
    header_name: null,
    hostname: null,
    cve_id: null,
  },
  rules: [],
  recommended_followup: {
    ...SAMPLE_APPLICABLE_SUGGESTION.recommended_followup,
    title: { untrusted: true, text: 'Revoke and rotate leaked API key in demo/api-service' },
    remediation_kind: 'secret_rotation',
    waf_cleanup_required: false,
  },
};

const SAMPLE_RECORDED_MITIGATION: MitigationViewClient = {
  id: MITIGATION_ID,
  finding_id: FINDING_ID,
  finding_title: { untrusted: true, text: 'SQL injection in GET /api/orders search parameter' },
  finding_status: 'open',
  finding_severity: 'critical',
  case_id: null,
  mitigation_kind: 'waf_rule',
  provider: 'cloudflare',
  rule_name: { untrusted: true, text: 'panoptes-tmp-sqli-api-orders' },
  rule_expression: {
    untrusted: true,
    text: '(http.request.uri.path eq "/api/orders" and http.request.uri.query contains "union select")',
  },
  rule_mode: 'audit_only',
  target_scope: { untrusted: true, text: 'GET api.example.com/api/orders (param q)' },
  false_positive_risk: 'medium',
  coverage_gaps: [
    { untrusted: true, text: 'Does not protect internal east-west callers bypassing the edge.' },
  ],
  rollout_notes: { untrusted: true, text: 'Monitoring in Cloudflare log mode for 48 hours.' },
  deployed_reference: { untrusted: true, text: 'cf-ruleset-01' },
  deployed_at: '2026-12-27T12:00:00.000Z',
  expires_at: '2027-01-03T12:00:00.000Z',
  retired_at: null,
  retirement_reason: null,
  checked_at: null,
  checked_by_account_id: null,
  check_evidence: null,
  expiring_soon: true,
  expired: false,
  waf_cleanup_needed: false,
  paired_followup_id: FOLLOWUP_ID,
  paired_followup_status: 'in_progress',
  created_at: '2026-12-27T12:00:00.000Z',
  updated_at: '2026-12-27T12:00:00.000Z',
};

const SAMPLE_TELEMETRY: MitigationTelemetryClient = {
  mitigation_id: MITIGATION_ID,
  finding_id: FINDING_ID,
  window_hours: 24,
  classification: 'temporary_mitigation',
  is_remediation: false,
  remediation_required: true,
  rule_name: { untrusted: true, text: 'panoptes-tmp-sqli-api-orders' },
  rule_mode: 'audit_only',
  observation_hours: 30.5,
  total_scope_requests: 1240,
  rule_matched_hits: 18,
  attack_hits: 17,
  blocked_hits: 0,
  audit_hits: 18,
  estimated_false_positives: 1,
  estimated_false_positive_rate: 0.0008,
  distinct_attack_ips: 3,
  top_attack_ips: [{ ip: { untrusted: true, text: '198.51.100.42' }, hits: 12 }],
  promotion_readiness: 'ready_for_enforcing',
  reasons: ['Observed 30.5 hours in audit mode with estimated false positive rate below 2%.'],
  next_steps: ['Switch rule to enforcing while continuing root-cause SQL parameterization.'],
  disclaimer: WAF_MITIGATION_BANNER_COPY,
};

const SAMPLE_SIMULATION: WafSimulateClient = {
  finding_id: FINDING_ID,
  waf_applicable: true,
  provider: 'cloudflare',
  attack_class: 'sql_injection',
  attack_coverage_pct: 80,
  benign_false_positives: 1,
  benign_test_results: [
    {
      label: "Apostrophe surname O'Brien",
      method: 'GET',
      path: { untrusted: true, text: "/api/orders?q=O'Brien<script>x()</script>" },
      triggered_false_positive: true,
      reason: 'Single quote matched loose SQL keyword pattern.',
    },
    {
      label: 'Health check probe',
      method: 'GET',
      path: { untrusted: true, text: '/healthz' },
      triggered_false_positive: false,
      reason: 'Outside scoped route prefix.',
    },
  ],
  bypass_risks: [
    {
      vector: 'double_url_encoding',
      severity: 'high',
      description: 'Double-encoded SQL keywords can evade single-pass edge inspection.',
      hardening_tip: 'Enable request normalization and fix the parameterized query in code.',
    },
  ],
  hardening_recommendations: [
    'Keep rule in audit mode for 24 to 72 hours before blocking.',
    'Parameterize SQL queries in demo/api-service.',
  ],
  provider_budget: {
    provider: 'cloudflare',
    metric_label: 'Cloudflare Expression Bytes',
    estimated_usage: 320,
    provider_limit: 4096,
    usage_pct: 7.8,
    within_limit: true,
    near_limit_warning: false,
  },
  classification: 'temporary_mitigation',
  is_remediation: false,
  remediation_required: true,
  mitigation_disclaimer: WAF_MITIGATION_BANNER_COPY,
};

describe('Smart WAF Mitigation Card schemas, helpers, and rendering', () => {
  it('validates untrusted wire schemas and rejects unwrapped strings or is_remediation=true', () => {
    expect(wafSuggestClientSchema.safeParse(SAMPLE_APPLICABLE_SUGGESTION).success).toBe(true);
    expect(wafSuggestClientSchema.safeParse(SAMPLE_NON_APPLICABLE_SUGGESTION).success).toBe(true);

    // Rejects is_remediation: true
    expect(
      wafSuggestClientSchema.safeParse({
        ...SAMPLE_APPLICABLE_SUGGESTION,
        is_remediation: true,
      }).success
    ).toBe(false);

    // Rejects unwrapped rule expression
    expect(
      wafSuggestClientSchema.safeParse({
        ...SAMPLE_APPLICABLE_SUGGESTION,
        rules: [
          {
            ...SAMPLE_APPLICABLE_SUGGESTION.rules[0]!,
            audit_expression: 'raw unwrapped expression',
          },
        ],
      }).success
    ).toBe(false);

    // Rejects unwrapped extracted_context route_path
    expect(
      wafSuggestClientSchema.safeParse({
        ...SAMPLE_APPLICABLE_SUGGESTION,
        extracted_context: {
          ...SAMPLE_APPLICABLE_SUGGESTION.extracted_context,
          route_path: '/api/orders',
        },
      }).success
    ).toBe(false);

    expect(
      mitigationsListClientSchema.safeParse({
        items: [SAMPLE_RECORDED_MITIGATION],
        active_count: 1,
        expiring_soon_count: 1,
        cleanup_needed_count: 0,
      }).success
    ).toBe(true);

    // Rejects raw unwrapped coverage_gaps in mitigations.list
    expect(
      mitigationsListClientSchema.safeParse({
        items: [{ ...SAMPLE_RECORDED_MITIGATION, coverage_gaps: ['raw gap'] }],
        active_count: 1,
        expiring_soon_count: 1,
        cleanup_needed_count: 0,
      }).success
    ).toBe(false);

    expect(
      mitigationCreateResponseSchema.safeParse({
        mitigation: SAMPLE_RECORDED_MITIGATION,
        followup_id: FOLLOWUP_ID,
        followup_created: true,
        classification: 'temporary_mitigation',
        is_remediation: false,
      }).success
    ).toBe(true);

    expect(
      mitigationUpdateModeResponseSchema.safeParse({
        mitigation: SAMPLE_RECORDED_MITIGATION,
        warning: null,
      }).success
    ).toBe(true);

    expect(mitigationTelemetryClientSchema.safeParse(SAMPLE_TELEMETRY).success).toBe(true);
    // Rejects unwrapped IP inside top_attack_ips
    expect(
      mitigationTelemetryClientSchema.safeParse({
        ...SAMPLE_TELEMETRY,
        top_attack_ips: [{ ip: '198.51.100.42', hits: 12 }],
      }).success
    ).toBe(false);

    // Dry-run simulation schema enforces temporary-only classification and untrusted path
    expect(wafSimulateClientSchema.safeParse(SAMPLE_SIMULATION).success).toBe(true);
    expect(
      wafSimulateClientSchema.safeParse({
        ...SAMPLE_SIMULATION,
        is_remediation: true,
      }).success
    ).toBe(false);
    expect(
      wafSimulateClientSchema.safeParse({
        ...SAMPLE_SIMULATION,
        benign_test_results: [
          {
            ...SAMPLE_SIMULATION.benign_test_results[0]!,
            path: '/api/orders?q=raw',
          },
        ],
      }).success
    ).toBe(false);
    expect(
      wafSimulateClientSchema.safeParse({
        ...SAMPLE_SIMULATION,
        provider_budget: {
          ...SAMPLE_SIMULATION.provider_budget!,
          near_limit_warning: 'Near Cloudflare 4 KB limit.',
        },
      }).success
    ).toBe(true);
  });

  it('enforces role gates, TTL bounds, cleanup detection, and retire reason validation', () => {
    expect(canManageMitigations('admin')).toBe(true);
    expect(canManageMitigations('member')).toBe(true);
    expect(canManageMitigations('read')).toBe(false);
    expect(canManageMitigations('viewer')).toBe(false);

    expect(mitigationModeLabel('suggested')).toBe('Suggested');
    expect(mitigationModeLabel('audit_only')).toBe('Audit only');
    expect(mitigationModeLabel('enforcing')).toBe('Enforcing');
    expect(mitigationModeLabel('retired')).toBe('Retired');
    expect(mitigationModeLabel('rejected')).toBe('Rejected');
    expect(mitigationModeTone('audit_only')).toBe('warn');
    expect(mitigationModeTone('enforcing')).toBe('signal');
    expect(mitigationModeTone('retired')).toBe('neutral');

    expect(mitigationKindLabel('waf_rule')).toBe('WAF rule');
    expect(mitigationKindLabel('rate_limit')).toBe('Rate limit');

    expect(falsePositiveRiskLabel('low')).toBe('False positive risk: Low');
    expect(falsePositiveRiskLabel('medium')).toBe('False positive risk: Medium');
    expect(falsePositiveRiskLabel('high')).toBe('False positive risk: High');
    expect(falsePositiveRiskTone('low')).toBe('go');
    expect(falsePositiveRiskTone('medium')).toBe('warn');
    expect(falsePositiveRiskTone('high')).toBe('stop');

    expect(promotionReadinessLabel('ready_for_enforcing')).toBe('Ready for enforcing');
    expect(promotionReadinessTone('ready_for_enforcing')).toBe('go');
    expect(promotionReadinessTone('needs_tuning')).toBe('warn');
    expect(promotionReadinessTone('insufficient_traffic')).toBe('neutral');
    expect(promotionReadinessTone('ready_for_retirement_after_fix')).toBe('warn');
    expect(formatFalsePositiveRatePct(0.015)).toBe('1.5%');
    expect(formatFalsePositiveRatePct(0)).toBe('0%');

    // Cleanup required when active rule sits on fixed finding or verified_fixed follow-up
    expect(isMitigationCleanupRequired(SAMPLE_RECORDED_MITIGATION, 'open')).toBe(false);
    expect(isMitigationCleanupRequired(SAMPLE_RECORDED_MITIGATION, 'fixed')).toBe(true);
    expect(
      isMitigationCleanupRequired(
        { ...SAMPLE_RECORDED_MITIGATION, paired_followup_status: 'verified_fixed' },
        'open'
      )
    ).toBe(true);
    expect(
      isMitigationCleanupRequired({ ...SAMPLE_RECORDED_MITIGATION, rule_mode: 'retired' }, 'fixed')
    ).toBe(false);

    // Default draft always uses audit_only mode and severity-bounded TTL
    const draft = buildMitigationCreateDraft(
      SAMPLE_APPLICABLE_SUGGESTION,
      SAMPLE_APPLICABLE_SUGGESTION.rules[0]!,
      'audit'
    );
    expect(draft.rule_mode).toBe('audit_only');
    expect(draft.ttl_days).toBe('7');
    expect(draft.followup_title).toBe('Parameterize SQL query in GET /api/orders');

    const validResult = validateMitigationCreateInput(draft, 30);
    expect(validResult.ok).toBe(true);
    if (validResult.ok) {
      expect(validResult.payload.rule_mode).toBe('audit_only');
      expect(validResult.payload.ttl_days).toBe(7);
      expect(validResult.payload.followup?.due_days).toBe(7);
    }

    // Exceeding critical 30-day ceiling is rejected
    const tooLong = validateMitigationCreateInput({ ...draft, ttl_days: '31' }, 30);
    expect(tooLong.ok).toBe(false);
    if (!tooLong.ok) expect(tooLong.field).toBe('ttl_days');

    // Linking an existing open follow-up sends existing_followup_id instead of followup
    const linkedResult = validateMitigationCreateInput(
      { ...draft, existing_followup_id: FOLLOWUP_ID },
      30
    );
    expect(linkedResult.ok).toBe(true);
    if (linkedResult.ok) {
      expect(linkedResult.payload.existing_followup_id).toBe(FOLLOWUP_ID);
      expect(linkedResult.payload.followup).toBeUndefined();
    }

    expect(validateRetireReason('')).not.toBeNull();
    expect(validateRetireReason('   ')).not.toBeNull();
    expect(
      validateRetireReason('Root-cause SQL parameterization merged; Cloudflare rule removed.')
    ).toBeNull();

    // Telemetry invalidation helper removes only the affected mitigation while preserving others
    const otherId = '44444444-4444-4444-8444-444444444444';
    const mapBefore: Record<string, MitigationTelemetryClient> = {
      [MITIGATION_ID]: SAMPLE_TELEMETRY,
      [otherId]: { ...SAMPLE_TELEMETRY, mitigation_id: otherId },
    };
    const mapAfter = omitRecordKey(mapBefore, MITIGATION_ID);
    expect(mapAfter[MITIGATION_ID]).toBeUndefined();
    expect(mapAfter[otherId]?.mitigation_id).toBe(otherId);
    expect(omitRecordKey(mapAfter, MITIGATION_ID)).toBe(mapAfter);
  });

  it('renders applicable 7-provider viewer, dry-run simulation, ticket copy, non-applicable honest card, telemetry, cleanup alerts, and read-only gating', () => {
    // 1. Applicable 7-provider viewer (audit mode + admin write controls + simulation + ticket copy)
    const applicableHtml = renderInApp(
      createElement(WafMitigationSuggestionPanel, {
        suggestion: SAMPLE_APPLICABLE_SUGGESTION,
        selectedProvider: 'cloudflare',
        previewMode: 'audit',
        canWrite: true,
        copyNotice: null,
        simulation: SAMPLE_SIMULATION,
        simulationClientFallback: false,
        simulationLoading: false,
        simulationError: null,
        onSelectProvider: vi.fn(),
        onSelectPreviewMode: vi.fn(),
        onCopyText: vi.fn(),
        onRunSimulation: vi.fn(),
        onOpenRecordForm: vi.fn(),
        onJumpToFollowup: vi.fn(),
      })
    );
    expect(applicableHtml).toContain('Cloudflare');
    expect(applicableHtml).toContain('AWS WAFv2');
    expect(applicableHtml).toContain('ModSecurity');
    expect(applicableHtml).toContain('NGINX');
    expect(applicableHtml).toContain('Cloud Armor');
    expect(applicableHtml).toContain('Fastly VCL');
    expect(applicableHtml).toContain('Envoy / Istio');
    expect(applicableHtml).toContain('Run dry-run simulation');
    expect(applicableHtml).toContain('Copy remediation ticket (Jira / GitHub / Linear)');
    expect(applicableHtml).toContain('Audit / Log first (recommended 24-72h)');
    expect(applicableHtml).toContain('Enforce / Block');
    expect(applicableHtml).toContain('Terraform IaC snippet (Cloudflare)');
    expect(applicableHtml).toContain('Copy rule');
    expect(applicableHtml).toContain('Copy Terraform');
    expect(applicableHtml).toContain('False positive risk: Medium');
    expect(applicableHtml).toContain('Known coverage gaps');
    expect(applicableHtml).toContain('Safe rollout steps');
    expect(applicableHtml).toContain('Rollback guidance');
    expect(applicableHtml).toContain('Recommended TTL 7d (max 30d for critical)');
    expect(applicableHtml).toContain('Record temporary mitigation');

    // Dry-run simulation results: coverage bar, benign corpus table, bypass risk cards, provider budget
    expect(applicableHtml).toContain('Dry-run simulation (Cloudflare)');
    expect(applicableHtml).toContain('Inert attack vector coverage');
    expect(applicableHtml).toContain('80%');
    expect(applicableHtml).toContain('Cloudflare Expression Bytes');
    expect(applicableHtml).toContain('320 / 4096');
    expect(applicableHtml).toContain('Within limit');
    expect(applicableHtml).toContain('O&#x27;Brien');
    expect(applicableHtml).toContain('&lt;script&gt;x()&lt;/script&gt;');
    expect(applicableHtml).not.toContain('<script>x()</script>');
    expect(applicableHtml).toContain('Warn (FP)');
    expect(applicableHtml).toContain('Pass');
    expect(applicableHtml).toContain('Encoding bypass risks and hardening tips (1)');
    expect(applicableHtml).toContain('Double url encoding');
    expect(applicableHtml).toContain('Hardening tip:');

    // Client-side fallback simulator + ticket markdown helper produce valid, ASCII, temporary-only outputs
    const fastlyFallback = buildClientSideWafSimulation(SAMPLE_APPLICABLE_SUGGESTION, 'fastly');
    expect(wafSimulateClientSchema.safeParse(fastlyFallback).success).toBe(true);
    expect(fastlyFallback.provider).toBe('fastly');
    expect(fastlyFallback.is_remediation).toBe(false);
    expect(fastlyFallback.provider_budget).not.toBeNull();
    const fallbackHtml = renderInApp(
      createElement(WafMitigationSimulationPanel, {
        simulation: fastlyFallback,
        clientFallback: true,
      })
    );
    expect(fallbackHtml).toContain('Dry-run simulation (Fastly VCL)');
    expect(fallbackHtml).toContain('Client-side preview');
    expect(fallbackHtml).toContain('Temporary mitigation only -- not a remediation.');

    expect(simulationCoverageTone(80)).toBe('signal');
    expect(simulationCoverageTone(55)).toBe('warn');
    expect(simulationCoverageTone(20)).toBe('stop');
    expect(simulationBudgetTone(SAMPLE_SIMULATION.provider_budget!)).toBe('go');
    expect(
      simulationBudgetTone({ ...SAMPLE_SIMULATION.provider_budget!, near_limit_warning: true })
    ).toBe('warn');
    expect(
      simulationBudgetTone({ ...SAMPLE_SIMULATION.provider_budget!, within_limit: false })
    ).toBe('stop');

    const ticketMd = formatSuggestionTicketMarkdown(
      SAMPLE_APPLICABLE_SUGGESTION,
      SAMPLE_APPLICABLE_SUGGESTION.rules[5]!,
      'audit'
    );
    expect(ticketMd).toContain('# [Security Remediation]');
    expect(ticketMd).toContain('is_remediation: false');
    expect(ticketMd).toContain('Fastly VCL');
    expect(ticketMd).toContain('Post-Fix WAF Retirement Checklist');

    // 2. Enforce preview mode warning
    const enforceHtml = renderInApp(
      createElement(WafMitigationSuggestionPanel, {
        suggestion: SAMPLE_APPLICABLE_SUGGESTION,
        selectedProvider: 'cloudflare',
        previewMode: 'enforce',
        canWrite: false,
        copyNotice: { text: 'Copied Cloudflare enforce rule to clipboard.', failed: false },
        onSelectProvider: vi.fn(),
        onSelectPreviewMode: vi.fn(),
        onCopyText: vi.fn(),
        onOpenRecordForm: vi.fn(),
      })
    );
    expect(enforceHtml).toContain('action: block');
    expect(enforceHtml).toContain('Deploy in Audit / Log mode for 24 to 72 hours first');
    expect(enforceHtml).toContain('Copied Cloudflare enforce rule to clipboard.');
    // Read-only strictly hides record button
    expect(enforceHtml).not.toContain('Record temporary mitigation');

    // Opener button is disabled while create submission is in flight
    const busyRecordHtml = renderInApp(
      createElement(WafMitigationSuggestionPanel, {
        suggestion: SAMPLE_APPLICABLE_SUGGESTION,
        selectedProvider: 'cloudflare',
        previewMode: 'audit',
        canWrite: true,
        recordBusy: true,
        copyNotice: null,
        onSelectProvider: vi.fn(),
        onSelectPreviewMode: vi.fn(),
        onCopyText: vi.fn(),
        onOpenRecordForm: vi.fn(),
      })
    );
    expect(busyRecordHtml).toMatch(/disabled=""[^>]*>.*Record temporary mitigation/);

    // 3. Non-applicable WAF renders honest calm card without fake rules
    const nonApplicableHtml = renderInApp(
      createElement(WafMitigationSuggestionPanel, {
        suggestion: SAMPLE_NON_APPLICABLE_SUGGESTION,
        selectedProvider: 'cloudflare',
        previewMode: 'audit',
        canWrite: true,
        copyNotice: null,
        onSelectProvider: vi.fn(),
        onSelectPreviewMode: vi.fn(),
        onCopyText: vi.fn(),
        onOpenRecordForm: vi.fn(),
        onJumpToFollowup: vi.fn(),
      })
    );
    expect(nonApplicableHtml).toContain('WAF mitigation not applicable');
    expect(nonApplicableHtml).toContain('Leaked credentials in git history cannot be mitigated');
    expect(nonApplicableHtml).toContain('Create root-cause remediation follow-up');
    expect(nonApplicableHtml).toContain('Copy remediation ticket (Jira / GitHub / Linear)');
    expect(nonApplicableHtml).toContain('Record a temporary control');
    expect(nonApplicableHtml).not.toContain('Copy rule');
    expect(nonApplicableHtml).not.toContain('Audit / Log first');

    // 4. Recorded mitigations with cleanup alert + telemetry + read-only vs write controls
    const cleanupMitigation: MitigationViewClient = {
      ...SAMPLE_RECORDED_MITIGATION,
      waf_cleanup_needed: true,
      paired_followup_status: 'verified_fixed',
      expired: true,
      expiring_soon: false,
    };
    const recordedWriteHtml = renderInApp(
      createElement(RecordedMitigationsList, {
        items: [cleanupMitigation],
        findingStatus: 'fixed',
        canWrite: true,
        modeActionBusy: false,
        activeMitigationId: null,
        telemetryById: { [MITIGATION_ID]: SAMPLE_TELEMETRY },
        telemetryLoadingId: null,
        telemetryErrorById: {},
        onCopyRule: vi.fn(),
        onCheckTelemetry: vi.fn(),
        onUpdateMode: vi.fn(),
        onRequestCheck: vi.fn(),
        onRequestRetire: vi.fn(),
      })
    );
    expect(recordedWriteHtml).toContain('WAF cleanup required');
    expect(recordedWriteHtml).toContain('Expired');
    expect(recordedWriteHtml).toContain('Audit only');
    expect(recordedWriteHtml).toContain('03 Jan 2027, 12:00 UTC');
    expect(recordedWriteHtml).toContain('Move to enforcing');
    expect(recordedWriteHtml).toContain('Retire rule');
    expect(recordedWriteHtml).toContain('WAF telemetry (24h window)');
    expect(recordedWriteHtml).toContain('Ready for enforcing');
    expect(recordedWriteHtml).toContain('198.51.100.42');

    // Read-only user sees telemetry button but zero lifecycle mutation buttons
    const recordedReadOnlyHtml = renderInApp(
      createElement(RecordedMitigationsList, {
        items: [cleanupMitigation],
        findingStatus: 'fixed',
        canWrite: false,
        modeActionBusy: false,
        activeMitigationId: null,
        telemetryById: {},
        telemetryLoadingId: null,
        telemetryErrorById: {},
        onCopyRule: vi.fn(),
        onCheckTelemetry: vi.fn(),
        onUpdateMode: vi.fn(),
        onRequestCheck: vi.fn(),
        onRequestRetire: vi.fn(),
      })
    );
    expect(recordedReadOnlyHtml).toContain('WAF telemetry');
    expect(recordedReadOnlyHtml).not.toContain('Move to enforcing');
    expect(recordedReadOnlyHtml).not.toContain('Retire rule');

    // 5. Telemetry zero-traffic panel stays honest (never pretends pass)
    const zeroTrafficHtml = renderInApp(
      createElement(WafMitigationTelemetryPanel, {
        telemetry: {
          ...SAMPLE_TELEMETRY,
          total_scope_requests: 0,
          rule_matched_hits: 0,
          attack_hits: 0,
          audit_hits: 0,
          estimated_false_positives: 0,
          estimated_false_positive_rate: 0,
          distinct_attack_ips: 0,
          top_attack_ips: [],
          promotion_readiness: 'insufficient_traffic',
        },
      })
    );
    expect(zeroTrafficHtml).toContain('Insufficient traffic');
    expect(zeroTrafficHtml).toContain('No matching');

    // 6. Card root carries col-start-1, ph-no-capture, and disclaimer banner
    const cardHtml = renderInApp(
      createElement(FindingWafMitigationCard, {
        findingId: FINDING_ID,
        findingStatus: 'open',
        findingSeverity: 'critical',
      })
    );
    expect(cardHtml).toContain('col-start-1');
    expect(cardHtml).toContain('ph-no-capture');
    expect(cardHtml).toContain('Temporary mitigation only -- not a remediation.');
  });

  it('records and lists a host control without WAF vendors, telemetry or wording', () => {
    const webDraft = buildMitigationCreateDraft(
      SAMPLE_APPLICABLE_SUGGESTION,
      SAMPLE_APPLICABLE_SUGGESTION.rules[0]!,
      'audit'
    );
    // A provider template does not describe a host control. Text that someone typed stays.
    expect(
      withMitigationKind(webDraft, 'seccomp_profile', SAMPLE_APPLICABLE_SUGGESTION)
    ).toMatchObject({
      mitigation_kind: 'seccomp_profile',
      provider: 'other',
      rule_name: '',
      rule_expression: '',
      coverage_gaps: [],
    });
    const typed = { ...webDraft, rule_name: 'deny-ptrace', rule_expression: 'SCMP_ACT_ERRNO' };
    expect(
      withMitigationKind(typed, 'seccomp_profile', SAMPLE_APPLICABLE_SUGGESTION)
    ).toMatchObject({ provider: 'other', rule_name: 'deny-ptrace' });
    expect(withMitigationKind(webDraft, 'rate_limit', SAMPLE_APPLICABLE_SUGGESTION)).toEqual({
      ...webDraft,
      mitigation_kind: 'rate_limit',
    });
    expect(
      buildMitigationCreateDraft(SAMPLE_NON_APPLICABLE_SUGGESTION, null, 'audit')
    ).toMatchObject({ mitigation_kind: 'host_firewall', provider: 'other' });

    const control: MitigationViewClient = {
      ...SAMPLE_RECORDED_MITIGATION,
      mitigation_kind: 'host_firewall',
      provider: 'other',
      rule_name: { untrusted: true, text: 'block-metadata' },
      coverage_gaps: [],
      rollout_notes: null,
    };
    const list = (item: MitigationViewClient, canWrite = true): string =>
      renderInApp(
        createElement(RecordedMitigationsList, {
          items: [item],
          findingStatus: 'fixed',
          canWrite,
          modeActionBusy: false,
          activeMitigationId: null,
          telemetryById: {},
          telemetryLoadingId: null,
          telemetryErrorById: {},
          onCopyRule: vi.fn(),
          onCheckTelemetry: vi.fn(),
          onUpdateMode: vi.fn(),
          onRequestCheck: vi.fn(),
          onRequestRetire: vi.fn(),
        })
      );
    const unchecked = list(control);
    expect(unchecked).toContain('Host firewall');
    expect(unchecked).toContain('Not checked in this mode yet');
    expect(unchecked).toContain('Record a check');
    expect(unchecked).toContain('Retire control');
    expect(unchecked).not.toContain('WAF');

    const checked: MitigationViewClient = {
      ...control,
      checked_at: '2026-12-28T09:30:00.000Z',
      checked_by_account_id: FOLLOWUP_ID,
      check_evidence: { untrusted: true, text: 'The probe timed out.' },
    };
    expect(list(checked)).toContain('28 Dec 2026, 09:30 UTC');
    expect(list(checked)).toContain('The probe timed out.');
    expect(list(checked, false)).not.toContain('Record a check');
    expect(list({ ...checked, expired: true })).not.toContain('Record a check');
    expect(list({ ...control, rule_mode: 'retired' })).not.toContain('Last check');
  });

  it('stays strictly ASCII-only, free of raw hex/rgb colors, keyboard-focusable pre blocks, uses copyTextSafely, and wires findings-detail grid safely', () => {
    const cardSource = readFileSync(new URL('./waf-mitigation-card.tsx', import.meta.url), 'utf8');
    for (let i = 0; i < cardSource.length; i += 1) {
      expect(cardSource.charCodeAt(i), `non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
    }
    expect(cardSource).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    expect(cardSource).not.toMatch(/\brgba?\s*\(/i);
    expect(cardSource).not.toContain('navigator.clipboard.writeText');
    expect(cardSource).toContain('copyTextSafely');
    expect(cardSource).not.toMatch(/<pre\s+className="parity-pre/);
    expect(WAF_MITIGATION_BANNER_COPY).not.toContain('!');

    const detailSource = readFileSync(new URL('./findings-detail.tsx', import.meta.url), 'utf8');
    const briefIdx = detailSource.indexOf('<RemediationBriefCard');
    const wafIdx = detailSource.indexOf('<FindingWafMitigationCard');
    const followupIdx = detailSource.indexOf('<FindingRemediationFollowupCard');
    const precedentsIdx = detailSource.indexOf('<FindingPrecedentsCard');
    expect(briefIdx).toBeGreaterThan(-1);
    expect(wafIdx).toBeGreaterThan(briefIdx);
    expect(followupIdx).toBeGreaterThan(wafIdx);
    expect(precedentsIdx).toBeGreaterThan(followupIdx);
  });
});
