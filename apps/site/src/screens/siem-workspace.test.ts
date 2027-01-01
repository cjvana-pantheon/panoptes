import { readFileSync } from 'node:fs';
import {
  BUILTIN_SIEM_RULES,
  parseSiemQuery,
  siemAccountExclusion,
  siemRuleDefinitionSchema,
} from '@panoptes/core/siem';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { searchMenu } from '../routes.js';
import { AppContext, PlaceContext } from '../ui.js';
import { EventsScreen } from './events.js';
import {
  AttackStoryKillChainStepper,
  KILL_CHAIN_LAYERS,
  SIEM_QUICK_QUERY_PRESETS,
  SIEM_SOURCE_TYPES,
  SiemHourlyVolumeChart,
  SiemStructuredQueryBar,
  SiemWorkspace,
  SiemWorkspaceView,
  buildCorrelationRuleDefinition,
  buildHourlyChartBars,
  buildSiemSummaryMarkdown,
  canTriageSiemRole,
  detectDnsAnomalySignals,
  formatDecimalCount,
  formatEps,
  formatSiemQueryClauseChip,
  isAdminSiemRole,
  normalizeRuleMatchValue,
  removeSiemQueryClause,
  resolveKillChainStages,
  ruleExclusionLines,
  siemAttackStoriesSchema,
  siemIocTypeLabel,
  siemIocsListSchema,
  siemLayerLabel,
  siemOutcomeTone,
  siemRulesListSchema,
  siemSearchSchema,
  siemSourceTypeLabel,
  siemStatsSchema,
  siemStoryPromoteResultSchema,
  storyPivotKey,
  validateCorrelationRuleForm,
  validateIocInput,
  withExclusionLines,
  type SiemAttackStories,
  type SiemIocsList,
  type SiemRulesList,
  type SiemSearch,
  type SiemStats,
  type SiemStoryPromoteResult,
} from './siem-workspace.js';

function renderInApp(node: ReactNode, role: Account['role'] = 'admin'): string {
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
    role,
  };
  return renderToStaticMarkup(
    createElement(
      AppContext.Provider,
      { value: { api, analytics, account, cloudflareAccess: false } },
      createElement(PlaceContext.Provider, { value: 'Detection' }, node)
    )
  );
}

const SAMPLE_STATS: SiemStats = {
  hours: 24,
  total_events: '482190',
  error_events: '1240',
  blocked_events: '3890',
  high_crit_events: '42',
  avg_eps: 5.58,
  by_source: [
    {
      source_type: 'waf_http',
      source_name: { untrusted: true, text: 'cloudflare-edge-waf' },
      event_count: '310000',
      blocked_count: '3800',
      high_crit_count: '24',
    },
    {
      source_type: 'cloud_audit',
      source_name: { untrusted: true, text: 'aws-cloudtrail-prod' },
      event_count: '172190',
      blocked_count: '90',
      high_crit_count: '18',
    },
    {
      source_type: 'dns_query',
      source_name: { untrusted: true, text: 'route53-resolver-prod' },
      event_count: '14200',
      blocked_count: '42',
      high_crit_count: '7',
    },
    {
      source_type: 'scm_audit',
      source_name: { untrusted: true, text: 'github-org-audit' },
      event_count: '380',
      blocked_count: '0',
      high_crit_count: '3',
    },
  ],
  hourly: [
    {
      bucket_start: '2026-12-28T11:00:00.000Z',
      event_count: '18200',
      error_count: '40',
      blocked_count: '120',
      high_crit_count: '2',
    },
    {
      bucket_start: '2026-12-28T12:00:00.000Z',
      event_count: '21400',
      error_count: '65',
      blocked_count: '190',
      high_crit_count: '4',
    },
  ],
  siem_partition_count: 15,
  edr_partition_count: 15,
};

const SAMPLE_SEARCH: SiemSearch = {
  total_in_window: 3,
  query_clauses_applied: 2,
  query_errors: [],
  items: [
    {
      id: '7701',
      observed_at: '2026-12-28T12:42:00.000Z',
      source_type: 'waf_http',
      source_name: { untrusted: true, text: 'cloudflare-edge-waf' },
      category: 'http',
      action: 'waf_block',
      outcome: 'blocked',
      severity: 'high',
      host: { untrusted: true, text: 'api.example.com' },
      actor: { untrusted: true, text: 'anonymous' },
      target: { untrusted: true, text: '/api/v1/orders' },
      src_ip: '198.51.100.42',
      dest_ip: '203.0.113.10',
      src_country: 'US',
      http_method: 'GET',
      http_path: { untrusted: true, text: '/api/v1/orders?id=1%20UNION%20SELECT%20<img%20src=x>' },
      http_status: 403,
      waf_action: 'block',
      waf_rule_id: { untrusted: true, text: 'cf-sqli-001' },
      user_agent: { untrusted: true, text: 'sqlmap/1.8' },
      message: { untrusted: true, text: 'Blocked SQL injection attempt against orders endpoint.' },
      tags: ['sqli', 'waf_http'],
      indicators: { untrusted: true, text: '["198.51.100.42"]' },
      mitre_techniques: ['T1190'],
      attrs: { untrusted: true, text: '{"ray_id":"demo-ray-1"}' },
    },
    {
      id: '7702',
      observed_at: '2026-12-28T12:43:00.000Z',
      source_type: 'dns_query',
      source_name: { untrusted: true, text: 'route53-resolver-prod' },
      category: 'dns',
      action: 'dns_query',
      outcome: 'logged',
      severity: 'high',
      host: { untrusted: true, text: 'prod-api-01.example.test' },
      actor: null,
      target: { untrusted: true, text: 'a8f93c1e7b429d0a1f8c3e2b7a9401d2.exfil.example.test' },
      src_ip: '198.51.100.42',
      dest_ip: '192.0.2.53',
      src_country: null,
      http_method: null,
      http_path: null,
      http_status: null,
      waf_action: null,
      waf_rule_id: null,
      user_agent: null,
      message: { untrusted: true, text: 'High-entropy TXT query matched DNS tunneling heuristic.' },
      tags: ['dns_query', 'dns_tunneling_suspect', 'dga_suspect'],
      indicators: { untrusted: true, text: '["exfil.example.test"]' },
      mitre_techniques: ['T1071.004', 'T1568.002'],
      attrs: {
        untrusted: true,
        text: '{"shannon_entropy":4.42,"tunneling_score":0.91,"dga_score":0.84}',
      },
    },
    {
      id: '7703',
      observed_at: '2026-12-28T12:44:00.000Z',
      source_type: 'scm_audit',
      source_name: { untrusted: true, text: 'github-org-audit' },
      category: 'scm',
      action: 'protected_branch.destroy',
      outcome: 'success',
      severity: 'high',
      host: { untrusted: true, text: 'github.example.test' },
      actor: { untrusted: true, text: 'deploy-bot' },
      target: { untrusted: true, text: 'demo/api-service' },
      src_ip: '203.0.113.77',
      dest_ip: null,
      src_country: 'US',
      http_method: null,
      http_path: null,
      http_status: null,
      waf_action: null,
      waf_rule_id: null,
      user_agent: null,
      message: { untrusted: true, text: 'Branch protection disabled on main.' },
      tags: ['scm_audit', 'branch_protection'],
      indicators: { untrusted: true, text: '["demo/api-service"]' },
      mitre_techniques: ['T1195.002'],
      attrs: { untrusted: true, text: '{"repo":"demo/api-service"}' },
    },
  ],
};

const SAMPLE_PROMOTED_CASE: SiemStoryPromoteResult = {
  case_id: '99999999-8888-4777-8666-555555555555',
  pivot_key: '198.51.100.42',
  title: { untrusted: true, text: 'Attack story: Edge SQLi to container shell on 198.51.100.42' },
  severity: 'critical',
  linked_edr_count: 2,
  linked_insight_count: 1,
};

const SAMPLE_STORIES: SiemAttackStories = {
  stories: [
    {
      story_id: 'story-northwind-001',
      title: { untrusted: true, text: 'Edge SQLi probe linked to container shell execution' },
      severity: 'critical',
      confidence: 0.92,
      shared_entities: [
        { untrusted: true, text: '198.51.100.42' },
        { untrusted: true, text: 'prod-api-01.example.test' },
      ],
      layers: ['siem', 'ebpf_edr', 'behavioral_ml', 'findings'],
      mitre_techniques: ['T1190', 'T1059.004'],
      summary: {
        untrusted: true,
        text: 'Correlated 4 signals across SIEM WAF blocks, eBPF process exec, Behavioral ML, and an open SQLi finding.',
      },
      timeline: [
        {
          at: '2026-12-28T12:40:00.000Z',
          layer: 'siem',
          title: { untrusted: true, text: 'WAF blocked SQLi probe on /api/v1/orders' },
          severity: 'high',
        },
        {
          at: '2026-12-28T12:42:00.000Z',
          layer: 'ebpf_edr',
          title: { untrusted: true, text: 'Container spawned /bin/sh from node worker' },
          severity: 'critical',
        },
      ],
      temporary_mitigation_guidance:
        'Keep temporary WAF rule cf-sqli-001 in enforcing mode and rate-limit 198.51.100.42 while deploying the fix.',
      root_cause_remediation_guidance:
        'Replace string-concatenated SQL in demo/api-service with parameterized queries and re-scan.',
    },
  ],
};

const SAMPLE_IOCS: SiemIocsList = {
  active_count: 2,
  items: [
    {
      id: '11111111-2222-4333-8444-555555555555',
      ioc_type: 'cidr',
      ioc_value: { untrusted: true, text: '198.51.100.0/24' },
      severity: 'high',
      confidence: 90,
      source: { untrusted: true, text: 'soc-analyst' },
      description: { untrusted: true, text: 'Observed automated credential stuffing range.' },
      tags: ['scanner', 'credential_stuffing'],
      active: true,
      expires_at: '2027-01-15T00:00:00.000Z',
    },
    {
      id: '22222222-3333-4444-8555-666666666666',
      ioc_type: 'sha256',
      ioc_value: { untrusted: true, text: 'c'.repeat(64) },
      severity: 'critical',
      confidence: 95,
      source: { untrusted: true, text: 'malware-feed' },
      description: null,
      tags: [],
      active: false,
      expires_at: null,
    },
  ],
};

const SAMPLE_RULES: SiemRulesList = {
  builtin_count: 1,
  custom_count: 1,
  enabled_count: 2,
  items: [
    {
      id: null,
      rule_key: 'siem:waf_sqli_burst',
      title: { untrusted: true, text: 'Repeated WAF SQLi probes from single IP' },
      description: { untrusted: true, text: 'Detects 10 or more WAF SQLi hits within 5 minutes.' },
      severity: 'high',
      enabled: true,
      builtin: true,
      definition: {
        untrusted: true,
        text: '{"mode":"threshold","where":[{"field":"tags","contains":"sqli"}],"group_by":["src_ip"],"window_seconds":300,"threshold":10}',
      },
      mitre_techniques: ['T1190'],
      last_run_at: '2026-12-28T12:45:00.000Z',
      hits_24h: 7,
    },
    {
      id: '33333333-4444-4555-8666-777777777777',
      rule_key: 'custom:k8s_secret_read',
      title: { untrusted: true, text: 'Kubernetes secret list outside CI' },
      description: {
        untrusted: true,
        text: 'Alerts on k8s_audit secret reads from unknown actors.',
      },
      severity: 'medium',
      enabled: false,
      builtin: false,
      definition: {
        untrusted: true,
        text: '{"mode":"single","where":[{"field":"source_type","equals":"k8s_audit"}]}',
      },
      mitre_techniques: ['T1552.007'],
      last_run_at: null,
      hits_24h: 0,
    },
  ],
};

function makeViewProps(overrides: Partial<Parameters<typeof SiemWorkspaceView>[0]> = {}) {
  return {
    subTab: 'explorer' as const,
    onSubTabChange: vi.fn(),
    canTriage: true,
    isAdmin: true,
    notWired: false,
    windowHours: 24,
    onWindowHoursChange: vi.fn(),
    stats: SAMPLE_STATS,
    statsLoading: false,
    statsError: null,
    onReloadStats: vi.fn(),
    searchData: SAMPLE_SEARCH,
    searchLoading: false,
    searchError: null,
    onReloadSearch: vi.fn(),
    storiesData: SAMPLE_STORIES,
    storiesLoading: false,
    storiesError: null,
    onReloadStories: vi.fn(),
    iocsData: SAMPLE_IOCS,
    iocsLoading: false,
    iocsError: null,
    onReloadIocs: vi.fn(),
    rulesData: SAMPLE_RULES,
    rulesLoading: false,
    rulesError: null,
    onReloadRules: vi.fn(),
    sourceType: '',
    onSourceTypeChange: vi.fn(),
    severity: '',
    onSeverityChange: vi.fn(),
    outcome: '',
    onOutcomeChange: vi.fn(),
    searchQuery: '',
    onSearchQueryChange: vi.fn(),
    wafRuleId: '',
    onWafRuleIdChange: vi.fn(),
    onClearExplorerFilters: vi.fn(),
    selectedEventKey: null,
    onSelectEventKey: vi.fn(),
    iocTypeFilter: '',
    onIocTypeFilterChange: vi.fn(),
    iocActiveOnly: true,
    onIocActiveOnlyChange: vi.fn(),
    onOpenAddIoc: vi.fn(),
    onCheckIoc: vi.fn(),
    onRequestRevokeIoc: vi.fn(),
    onOpenAddRule: vi.fn(),
    onToggleRuleEnabled: vi.fn(),
    onEditExclusions: vi.fn(),
    onRefreshAll: vi.fn(),
    onCopySummary: vi.fn(),
    actionBusy: false,
    actionFeedback: null,
    ...overrides,
  };
}

describe('High-Volume Partitioned SIEM Workspace schemas, validators, and views', () => {
  it('validates all SIEM wire schemas and rejects unwrapped untrusted fields', () => {
    expect(siemStatsSchema.safeParse(SAMPLE_STATS).success).toBe(true);
    expect(siemSearchSchema.safeParse(SAMPLE_SEARCH).success).toBe(true);
    expect(siemAttackStoriesSchema.safeParse(SAMPLE_STORIES).success).toBe(true);
    expect(siemStoryPromoteResultSchema.safeParse(SAMPLE_PROMOTED_CASE).success).toBe(true);
    expect(siemIocsListSchema.safeParse(SAMPLE_IOCS).success).toBe(true);
    expect(siemRulesListSchema.safeParse(SAMPLE_RULES).success).toBe(true);

    // Reject unwrapped story_promote title (strict UntrustedText contract)
    expect(
      siemStoryPromoteResultSchema.safeParse({
        ...SAMPLE_PROMOTED_CASE,
        title: 'raw unframed case title',
      }).success
    ).toBe(false);

    // Reject unwrapped source_name, http_path, ioc_value, and shared_entities
    expect(
      siemSearchSchema.safeParse({
        ...SAMPLE_SEARCH,
        items: [{ ...SAMPLE_SEARCH.items[0], source_name: 'raw-source' }],
      }).success
    ).toBe(false);
    expect(
      siemSearchSchema.safeParse({
        ...SAMPLE_SEARCH,
        items: [{ ...SAMPLE_SEARCH.items[0], http_path: '/raw/path' }],
      }).success
    ).toBe(false);
    expect(
      siemIocsListSchema.safeParse({
        ...SAMPLE_IOCS,
        items: [{ ...SAMPLE_IOCS.items[0], ioc_value: '198.51.100.0/24' }],
      }).success
    ).toBe(false);
    expect(
      siemAttackStoriesSchema.safeParse({
        stories: [{ ...SAMPLE_STORIES.stories[0], shared_entities: ['198.51.100.42'] }],
      }).success
    ).toBe(false);
  });

  it('validates IOC and zero-regex correlation rule builders and formats helpers cleanly', () => {
    expect(canTriageSiemRole('admin')).toBe(true);
    expect(canTriageSiemRole('member')).toBe(true);
    expect(canTriageSiemRole('viewer')).toBe(false);
    expect(isAdminSiemRole('admin')).toBe(true);
    expect(isAdminSiemRole('member')).toBe(false);

    expect(siemSourceTypeLabel('ocsf')).toBe('OCSF');
    expect(siemSourceTypeLabel('waf_http')).toBe('WAF / HTTP');
    expect(siemSourceTypeLabel('k8s_audit')).toBe('K8s Audit');
    expect(siemOutcomeTone('blocked')).toBe('stop');
    expect(siemOutcomeTone('success')).toBe('go');
    expect(siemIocTypeLabel('sha256')).toBe('SHA-256');
    expect(siemLayerLabel('behavioral_ml')).toBe('Behavioral ML');
    expect(formatDecimalCount('482190')).toBe('482,190');
    expect(formatEps(5.58)).toBe('5.58');
    expect(formatEps(125.4)).toBe('125');

    expect(
      validateIocInput({
        iocType: 'sha256',
        iocValue: 'not-a-sha',
        confidence: 80,
        source: 'soc',
      })
    ).toContain('64 hexadecimal');
    expect(
      validateIocInput({
        iocType: 'ja3',
        iocValue: 'short',
        confidence: 80,
        source: 'soc',
      })
    ).toContain('32 hexadecimal');
    expect(
      validateIocInput({
        iocType: 'cidr',
        iocValue: '198.51.100.1',
        confidence: 80,
        source: 'soc',
      })
    ).toContain('prefix length');
    expect(
      validateIocInput({
        iocType: 'ip',
        iocValue: '198.51.100.42',
        confidence: 90,
        source: 'soc-analyst',
      })
    ).toBeNull();

    expect(
      validateCorrelationRuleForm({
        ruleKey: 'INVALID KEY',
        title: 'Test',
        description: 'Desc',
      })
    ).toContain('lowercase letter');
    expect(
      validateCorrelationRuleForm({
        ruleKey: 'custom:waf_burst',
        title: 'WAF burst',
        description: 'Detects bursts',
      })
    ).toBeNull();

    const threshRule = buildCorrelationRuleDefinition({
      mode: 'threshold',
      field: 'outcome',
      operator: 'equals',
      value: 'blocked',
      groupBy: 'src_ip',
      windowSeconds: 300,
      threshold: 10,
    });
    expect(threshRule.ok).toBe(true);
    if (threshRule.ok) {
      expect(threshRule.definition).toMatchObject({
        mode: 'threshold',
        group_by: ['src_ip'],
        window_seconds: 300,
        threshold: 10,
      });
    }

    // http_status converts valid codes to numbers for numeric operators, but stays string for text operators
    const statusEquals = buildCorrelationRuleDefinition({
      mode: 'single',
      field: 'http_status',
      operator: 'equals',
      value: '403',
      groupBy: 'src_ip',
      windowSeconds: 300,
      threshold: 5,
    });
    expect(statusEquals.ok).toBe(true);
    if (statusEquals.ok) {
      expect(statusEquals.definition).toEqual({
        mode: 'single',
        where: [{ field: 'http_status', equals: 403 }],
      });
      expect(siemRuleDefinitionSchema.safeParse(statusEquals.definition).success).toBe(true);
    }

    for (const textOp of ['contains', 'prefix', 'suffix'] as const) {
      const statusText = buildCorrelationRuleDefinition({
        mode: 'single',
        field: 'http_status',
        operator: textOp,
        value: '403',
        groupBy: 'src_ip',
        windowSeconds: 300,
        threshold: 5,
      });
      expect(statusText.ok).toBe(true);
      if (statusText.ok) {
        expect(statusText.definition).toEqual({
          mode: 'single',
          where: [{ field: 'http_status', [textOp]: '403', case_insensitive: true }],
        });
        expect(siemRuleDefinitionSchema.safeParse(statusText.definition).success).toBe(true);
      }
    }

    // source_type match value normalizes consistently when switching to equals
    expect(normalizeRuleMatchValue('source_type', 'equals', 'waf')).toBe('dns_query');
    expect(normalizeRuleMatchValue('source_type', 'equals', 'waf_http')).toBe('waf_http');
    expect(normalizeRuleMatchValue('source_type', 'contains', 'waf')).toBe('waf');
    expect(normalizeRuleMatchValue('http_path', 'equals', '/api/v1')).toBe('/api/v1');

    const md = buildSiemSummaryMarkdown(SAMPLE_STATS, SAMPLE_STORIES, '2026-12-28T13:00:00Z');
    expect(md).toContain('482,190');
    expect(md).toContain('- Blocked: 3,890 | High/Critical: 42');
    expect(md).not.toContain('Blocked/Denied');
    expect(md).toContain('15 SIEM, 15 EDR');
    expect(md).toContain('Edge SQLi probe linked to container shell execution');
  });

  it('supports all 13 SIEM_SOURCE_TYPES, 5 valid quick presets, DNS entropy/DGA badges, chart math, and kill-chain stages', () => {
    expect(SIEM_SOURCE_TYPES).toHaveLength(13);
    expect(SIEM_SOURCE_TYPES).toContain('dns_query');
    expect(SIEM_SOURCE_TYPES).toContain('scm_audit');
    expect(siemSourceTypeLabel('dns_query')).toBe('DNS Query');
    expect(siemSourceTypeLabel('scm_audit')).toBe('SCM Audit');
    expect(siemSourceTypeLabel('network_flow')).toBe('Network Flow');
    expect(siemSourceTypeLabel('vault_audit')).toBe('Vault Audit');
    expect(siemLayerLabel('waf_siem')).toBe('Edge/WAF');
    expect(siemLayerLabel('cloud_k8s_siem')).toBe('Cloud/SCM');

    // All 5 one-click quick query presets must parse cleanly with zero errors
    expect(SIEM_QUICK_QUERY_PRESETS).toHaveLength(5);
    for (const preset of SIEM_QUICK_QUERY_PRESETS) {
      const ast = parseSiemQuery(preset.query);
      expect(ast.errors, `preset ${preset.id} had parse errors`).toEqual([]);
      expect(ast.clauses.length).toBeGreaterThanOrEqual(1);
    }

    const parsedComplex = parseSiemQuery('severity:critical -waf_action:allow path:/api/v1/*');
    expect(parsedComplex.errors).toEqual([]);
    expect(parsedComplex.clauses.map(formatSiemQueryClauseChip)).toEqual([
      'severity:critical',
      '-waf_action:allow',
      'path:/api/v1/*',
    ]);
    expect(removeSiemQueryClause(parsedComplex.clauses, 1)).toBe(
      'severity:critical path:/api/v1/*'
    );

    // Backslashes must be escaped before quotes so quoted clauses survive chip removal and reparsing
    const parsedEscaped = parseSiemQuery(
      'severity:high path:"C:\\\\temp\\\\my \\"dir\\"\\\\file\\\\" host:api.example.com'
    );
    expect(parsedEscaped.errors).toEqual([]);
    expect(parsedEscaped.clauses[1]?.value).toBe('C:\\temp\\my "dir"\\file\\');
    const rebuiltAfterRemoval = removeSiemQueryClause(parsedEscaped.clauses, 0);
    expect(rebuiltAfterRemoval).toBe(
      'path:"C:\\\\temp\\\\my \\"dir\\"\\\\file\\\\" host:api.example.com'
    );
    const reparsed = parseSiemQuery(rebuiltAfterRemoval);
    expect(reparsed.errors).toEqual([]);
    expect(reparsed.clauses).toHaveLength(2);
    expect(reparsed.clauses[0]?.value).toBe('C:\\temp\\my "dir"\\file\\');
    expect(reparsed.clauses[1]?.value).toBe('api.example.com');

    const dnsSignals = detectDnsAnomalySignals(SAMPLE_SEARCH.items[1]!);
    expect(dnsSignals).toEqual({
      tunnelingSuspect: true,
      dgaSuspect: true,
      shannonEntropy: 4.42,
      tunnelingScore: 0.91,
      dgaScore: 0.84,
    });

    const chartBars = buildHourlyChartBars(SAMPLE_STATS.hourly);
    expect(chartBars).toHaveLength(2);
    expect(chartBars[0]!.utcLabel).toBe('11:00');
    expect(chartBars[1]!.utcLabel).toBe('12:00');
    expect(chartBars[1]!.total).toBe(21400);
    expect(chartBars[1]!.blockedSegment).toBe(190);
    expect(chartBars[1]!.highCritSegment).toBe(4);
    expect(chartBars[1]!.baselineSegment).toBe(21400 - 190 - 4);

    expect(KILL_CHAIN_LAYERS).toHaveLength(5);
    const stages = resolveKillChainStages(SAMPLE_STORIES.stories[0]!);
    expect(stages.map((s) => ({ id: s.id, fired: s.fired }))).toEqual([
      { id: 'edge_waf', fired: true },
      { id: 'cloud_scm', fired: false },
      { id: 'behavioral_ml', fired: true },
      { id: 'kernel_ebpf', fired: true },
      { id: 'open_findings', fired: true },
    ]);
    expect(storyPivotKey(SAMPLE_STORIES.stories[0]!)).toBe('198.51.100.42');
  });

  it('renders structured SIEM query bar (live chips + syntax errors), SVG hourly chart, DNS/SCM badges, and story promotion', () => {
    // 1. Explorer with live structured query chips, presets, DNS tunneling/DGA badges, and SCM Audit
    const explorerHtml = renderInApp(
      createElement(
        SiemWorkspaceView,
        makeViewProps({
          subTab: 'explorer',
          structuredQuery: 'severity:critical -waf_action:allow path:/api/v1/*',
          appliedStructuredQuery: 'severity:critical -waf_action:allow path:/api/v1/*',
        })
      )
    );
    expect(explorerHtml).toContain('ph-no-capture');
    expect(explorerHtml).toContain('Structured SIEM query');
    expect(explorerHtml).toContain('Critical events');
    expect(explorerHtml).toContain('WAF blocks');
    expect(explorerHtml).toContain('DNS tunneling suspects');
    expect(explorerHtml).toContain('SCM audit changes');
    expect(explorerHtml).toContain('Denied auth &amp; K8s');
    expect(explorerHtml).toContain('severity:critical');
    expect(explorerHtml).toContain('-waf_action:allow');
    expect(explorerHtml).toContain('path:/api/v1/*');
    expect(explorerHtml).toContain('2 server clauses applied');
    expect(explorerHtml).toContain('DNS Query');
    expect(explorerHtml).toContain('SCM Audit');
    expect(explorerHtml).toContain('Entropy/DNS tunneling (4.42)');
    expect(explorerHtml).toContain('DGA suspect');
    expect(explorerHtml).toContain('tabindex="0"');
    expect(explorerHtml).toContain('Events in window');
    expect(explorerHtml).toContain('482,190');
    expect(explorerHtml).toContain('Blocked');
    expect(explorerHtml).not.toContain('Blocked/Denied');
    expect(explorerHtml).toContain('Avg EPS');
    expect(explorerHtml).toContain('5.58');
    expect(explorerHtml).toContain('Active DB partitions');
    expect(explorerHtml).toContain('30 (15 SIEM / 15 EDR)');
    expect(explorerHtml).toContain('WAF / HTTP');
    expect(explorerHtml).toContain('cf-sqli-001');
    expect(explorerHtml).toContain('sqlmap/1.8');
    expect(explorerHtml).not.toContain('<img%20src=x>');
    expect(explorerHtml).toContain('&lt;img%20src=x&gt;');

    // Invalid structured query renders inline syntax warning and disables Run query
    const invalidBarHtml = renderInApp(
      createElement(SiemStructuredQueryBar, {
        queryText: 'bogus_field:abc severity:extreme',
        appliedQuery: '',
        onQueryTextChange: vi.fn(),
        onApplyQuery: vi.fn(),
      })
    );
    expect(invalidBarHtml).toContain('Structured query syntax issue');
    expect(invalidBarHtml).toContain('Unsupported SIEM query field');
    expect(invalidBarHtml).toContain('Invalid severity');
    expect(invalidBarHtml).toContain('aria-invalid="true"');

    // 2. Rollups tab with accessible SVG stacked bar chart + DNS/SCM source rows
    const rollupsHtml = renderInApp(
      createElement(SiemWorkspaceView, makeViewProps({ subTab: 'rollups' }))
    );
    expect(rollupsHtml).toContain('Volume by source (24h)');
    expect(rollupsHtml).toContain('cloudflare-edge-waf');
    expect(rollupsHtml).toContain('aws-cloudtrail-prod');
    expect(rollupsHtml).toContain('route53-resolver-prod');
    expect(rollupsHtml).toContain('github-org-audit');
    expect(rollupsHtml).toContain('DNS Query');
    expect(rollupsHtml).toContain('SCM Audit');
    expect(rollupsHtml).toContain('Hourly ingestion rollups (UTC)');
    expect(rollupsHtml).toContain('siem-hourly-volume-chart');
    expect(rollupsHtml).toContain('role="img"');
    expect(rollupsHtml).toContain('viewBox="0 0 640 210"');
    expect(rollupsHtml).toContain('fill="var(--desk-closed)"');
    expect(rollupsHtml).toContain('fill="var(--status-warn)"');
    expect(rollupsHtml).toContain('fill="var(--status-stop)"');
    expect(rollupsHtml).toContain('21,400');
    expect(rollupsHtml).not.toContain('Blocked/Denied');
    expect(rollupsHtml).not.toContain('Blocked / Denied');
    expect(rollupsHtml).not.toContain('blocked or denied');
    expect(rollupsHtml).not.toContain('blocked/denied');

    const emptyChartHtml = renderInApp(
      createElement(SiemHourlyVolumeChart, { hourly: [], windowHours: 24 })
    );
    expect(emptyChartHtml).toContain('No hourly rollup buckets available to chart');

    // 3. Attack stories tab with Cross-Layer Kill-Chain Stepper and role-gated promotion
    const storiesHtml = renderInApp(
      createElement(SiemWorkspaceView, makeViewProps({ subTab: 'stories', canTriage: true }))
    );
    expect(storiesHtml).toContain('Edge SQLi probe linked to container shell execution');
    expect(storiesHtml).toContain('92% confidence');
    expect(storiesHtml).toContain('Cross-layer kill-chain progression (4 of 5 layers fired)');
    expect(storiesHtml).toContain('Edge/WAF');
    expect(storiesHtml).toContain('Cloud/SCM');
    expect(storiesHtml).toContain('Behavioral ML');
    expect(storiesHtml).toContain('Kernel eBPF');
    expect(storiesHtml).toContain('Open Findings');
    expect(storiesHtml).toContain('Not observed');
    expect(storiesHtml).toContain('eBPF EDR');
    expect(storiesHtml).toContain('198.51.100.42');
    expect(storiesHtml).toContain('Promote story to case');
    expect(storiesHtml).toContain('Temporary mitigation (not a fix)');
    expect(storiesHtml).toContain('Root-cause remediation guidance');

    // Promoted story confirmation banner with /cases/:id link
    const promotedStoriesHtml = renderInApp(
      createElement(
        SiemWorkspaceView,
        makeViewProps({
          subTab: 'stories',
          canTriage: true,
          promotedStories: {
            [SAMPLE_STORIES.stories[0]!.story_id]: SAMPLE_PROMOTED_CASE,
          },
        })
      )
    );
    expect(promotedStoriesHtml).toContain('Promoted to case');
    expect(promotedStoriesHtml).toContain('/cases/99999999-8888-4777-8666-555555555555');
    expect(promotedStoriesHtml).toContain('Linked 2 EDR detections and 1 behavioral insight.');
    expect(promotedStoriesHtml).not.toContain('Promote story to case');

    // Standalone Kill-Chain Stepper renders cleanly
    const stepperHtml = renderInApp(
      createElement(AttackStoryKillChainStepper, { story: SAMPLE_STORIES.stories[0]! })
    );
    expect(stepperHtml).toContain('Cross-layer kill-chain stages');

    // 4. IOCs and Correlation Rules tabs
    const iocsHtml = renderInApp(
      createElement(SiemWorkspaceView, makeViewProps({ subTab: 'iocs', canTriage: true }))
    );
    expect(iocsHtml).toContain('198.51.100.0/24');
    expect(iocsHtml).toContain('Add IOC');
    expect(iocsHtml).toContain('Revoke IOC');
    const readOnlyIocs = renderInApp(
      createElement(SiemWorkspaceView, makeViewProps({ subTab: 'iocs', canTriage: false }))
    );
    expect(readOnlyIocs).toContain('Check activity');
    expect(readOnlyIocs).not.toContain('Revoke IOC');

    const rulesHtml = renderInApp(
      createElement(SiemWorkspaceView, makeViewProps({ subTab: 'rules', isAdmin: true }))
    );
    expect(rulesHtml).toContain('siem:waf_sqli_burst');
    expect(rulesHtml).toContain('Built-in');
    expect(rulesHtml).toContain('Custom');
    expect(rulesHtml).toContain('Save correlation rule');
    expect(rulesHtml).toContain('Pause');
    expect(rulesHtml).toContain('Enable');
  });

  it('edits the accounts a rule ignores without changing its other conditions', () => {
    const saved = (definition: unknown, lines: string) => {
      const built = withExclusionLines(JSON.stringify(definition), lines);
      if (!built.ok) throw new Error(built.error);
      siemRuleDefinitionSchema.parse(built.definition);
      return built.definition;
    };
    const linesOf = (definition: unknown) => ruleExclusionLines(JSON.stringify(definition));
    const plain = {
      mode: 'threshold',
      where: [{ field: 'tags', equals: 'k8s_secret_read' }],
      any_of: [[{ field: 'outcome', equals: 'success' }]],
      group_by: ['actor'],
      window_seconds: 300,
      threshold: 5,
    };

    const text =
      '  ci@example.com   helm/ \n\nci@example.com helm/\nsystem:node:* kubelet/\nreports\n';
    const added = saved(plain, text);
    expect(added).toEqual({
      ...plain,
      except: [
        siemAccountExclusion('ci@example.com', 'helm/'),
        siemAccountExclusion('system:node:*', 'kubelet/'),
        siemAccountExclusion('reports'),
      ],
    });
    expect(linesOf(added)).toEqual(['ci@example.com helm/', 'system:node:* kubelet/', 'reports']);
    expect(saved(saved(saved(added, 'one a/'), 'two b/ (x; y)'), 'three c/')).toEqual({
      ...plain,
      except: [siemAccountExclusion('three', 'c/')],
    });
    expect(linesOf(saved(plain, 'two b/ (x; y)'))).toEqual(['two b/ (x; y)']);
    expect(saved(added, ' \n')).toEqual(plain);
    expect(linesOf(plain)).toEqual([]);

    const clients = saved(plain, '10.0.8.0/24\n10.0.0.4\nfd00::4\nci helm/\n');
    expect(clients).toEqual({
      ...plain,
      except: [
        [{ field: 'src_ip', cidr: '10.0.8.0/24' }],
        [{ field: 'src_ip', cidr: '10.0.0.4/32' }],
        [{ field: 'src_ip', cidr: 'fd00::4/128' }],
        siemAccountExclusion('ci', 'helm/'),
      ],
    });
    expect(linesOf(clients)).toEqual(['10.0.8.0/24', '10.0.0.4/32', 'fd00::4/128', 'ci helm/']);
    expect(saved(clients, (linesOf(clients) ?? []).join('\n'))).toEqual(clients);

    for (const lines of [
      '*',
      '* curl/',
      '0.0.0.0/0',
      '::/0',
      '10.0.0.4 curl/',
      '10.0.8.0/33',
      '10.0.8.256',
      '10.0.8.*',
      '10.0.8',
      'fd00::/129',
      'fd00:::4',
      '10.0.8.1:443',
      'fd00::1%eth0',
      '[fd00::1]:443',
      '::ffff:10.0.0.5/97',
      'a'.repeat(301),
      `ci ${'a'.repeat(301)}`,
      Array.from({ length: 101 }, (_, i) => `account-${i}`).join('\n'),
    ]) {
      expect(withExclusionLines(JSON.stringify(plain), lines).ok).toBe(false);
    }
    expect(withExclusionLines(JSON.stringify(plain), '10.0.8.5/24')).toEqual({
      ok: false,
      error: 'Check this line: 10.0.8.5/24 That network is 10.0.8.0/24.',
    });
    expect(linesOf(saved(plain, '[fd00::4]\n::ffff:10.0.0.4\nbuild:2026:ci x/'))).toEqual([
      'fd00::4/128',
      '10.0.0.4/32',
      'build:2026:ci x/',
    ]);
    for (const account of [
      '1.0/deploy-bot',
      '2026.1/ci-runner',
      './runner',
      '123.456',
      'aa:bb:cc:dd:ee:ff',
      'db:fe:01/worker',
      'demo-ca/3f:a1:07',
      'std::runner',
    ]) {
      expect(linesOf(saved(plain, account))).toEqual([account]);
    }
    for (const unclear of [
      { mode: 'sequence', group_by: ['actor'], window_seconds: 60, steps: [] },
      { ...plain, except: [[{ field: 'src_ip', cidr: ['192.0.2.0/24', '10.0.0.0/8'] }]] },
      { ...plain, except: [[{ field: 'dest_ip', cidr: '192.0.2.0/24' }]] },
      { ...plain, except: [[{ field: 'src_ip', cidr: '192.0.2.0/24', negate: true }]] },
      { ...plain, except: [[{ field: 'src_ip', cidr: '0.0.0.0/0' }]] },
      { ...plain, except: [siemAccountExclusion('192.0.2.5')] },
      { ...plain, except: [[{ field: 'actor', equals: 'ci' }]] },
      { ...plain, except: [[...siemAccountExclusion('ci'), { field: 'host', equals: 'a' }]] },
      { ...plain, except: [siemAccountExclusion('NT AUTHORITY\\SYSTEM')] },
      { ...plain, except: [siemAccountExclusion('NT AUTHORITY\\SYSTEM', 'client/')] },
      { ...plain, except: [siemAccountExclusion(' ci', 'client/')] },
      { ...plain, except: [siemAccountExclusion('ci', 'client/ ')] },
      { ...plain, except: [siemAccountExclusion('ci', ' client/')] },
      { ...plain, except: [siemAccountExclusion('ci', 'client/\nadmin')] },
      { ...plain, except: [siemAccountExclusion('ci'), siemAccountExclusion('')] },
    ]) {
      expect(linesOf(unclear)).toBeNull();
      expect(withExclusionLines(JSON.stringify(unclear), 'three').ok).toBe(false);
    }
    expect(ruleExclusionLines('not json')).toBeNull();
  });

  it('opens every built-in single-event and threshold rule for exclusions, and keeps it as it was', () => {
    for (const { definition, rule_key } of BUILTIN_SIEM_RULES) {
      const lines = ruleExclusionLines(JSON.stringify(definition));
      expect(lines === null, rule_key).toBe(definition.mode === 'sequence');
      if (lines === null) continue;
      const reordered = JSON.stringify(definition, (_key, value: unknown) =>
        value !== null && typeof value === 'object' && !Array.isArray(value)
          ? Object.fromEntries(Object.entries(value).reverse())
          : value
      );
      expect(withExclusionLines(reordered, lines.join('\n')), rule_key).toEqual({
        ok: true,
        definition,
      });
    }
  });

  it('enforces role gating for read-only and non-admin users across IOCs, stories, and rules', () => {
    const roIocs = renderInApp(
      createElement(
        SiemWorkspaceView,
        makeViewProps({ subTab: 'iocs', canTriage: false, isAdmin: false })
      )
    );
    expect(roIocs).not.toContain('Add IOC');
    expect(roIocs).not.toContain('Revoke IOC');
    expect(roIocs).toContain('Read-only access.');

    const roStories = renderInApp(
      createElement(
        SiemWorkspaceView,
        makeViewProps({ subTab: 'stories', canTriage: false, isAdmin: false })
      )
    );
    expect(roStories).not.toContain('Promote story to case');
    expect(roStories).toContain(
      'Read-only access. Signed-in triage operators can promote attack stories to cases.'
    );

    const memberRules = renderInApp(
      createElement(
        SiemWorkspaceView,
        makeViewProps({ subTab: 'rules', canTriage: true, isAdmin: false })
      )
    );
    expect(memberRules).not.toContain('Save correlation rule');
    expect(memberRules).not.toContain('>Pause<');
    expect(memberRules).not.toContain('Exclusions');
    expect(memberRules).toContain('Administrators manage custom SIEM correlation rules.');
  });

  it('preserves EventsScreen Event log default + Hunt + new SIEM button and route aliases', () => {
    const eventsHtml = renderInApp(createElement(EventsScreen));
    expect(eventsHtml).toContain('Event log');
    expect(eventsHtml).toContain('Hunt');
    expect(eventsHtml).toContain('SIEM');
    // Event log remains default pressed button
    expect(eventsHtml).toMatch(/aria-pressed="true"[^>]*>.*Event log/);

    const containerHtml = renderInApp(createElement(SiemWorkspace));
    expect(containerHtml).toContain('High-Volume Partitioned SIEM');
    expect(containerHtml).toContain('Not run');

    const names = (q: string) =>
      searchMenu(false, q).flatMap((area) => area.tabs.map((t) => t.name));
    expect(names('ebpf')).toEqual(['cloud-posture']);
    expect(names('tetragon')).toEqual(['cloud-posture']);
    expect(names('siem')).toEqual(['events']);
    expect(names('ocsf')).toEqual(['events']);
    expect(names('attack stories')).toEqual(['events']);
  });

  it('enforces Brand Guide pure ASCII, zero raw hex/rgb colors, and mobile-safe layout', () => {
    for (const file of ['./siem-workspace.tsx', './events.tsx', '../routes.ts']) {
      const content = readFileSync(new URL(file, import.meta.url), 'utf8');
      for (let i = 0; i < content.length; i += 1) {
        expect(content.charCodeAt(i), `${file} non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
      }
      expect(content, `${file} contains raw hex color`).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
      expect(content, `${file} contains raw rgb() color`).not.toMatch(/\brgba?\s*\(/i);
    }
    const siemSrc = readFileSync(new URL('./siem-workspace.tsx', import.meta.url), 'utf8');
    expect(siemSrc).not.toMatch(/flex-wrap[^"]*shrink-0/);
  });
});
