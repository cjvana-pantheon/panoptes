import { readFileSync } from 'node:fs';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { BEHAVIORAL_PATTERN_CLASSES } from '@panoptes/core/behavioral-patterns';
import type { SiteAnalytics } from '../analytics.js';
import { ApiError, type Account, type ApiClient } from '../api.js';
import { AppContext } from '../ui.js';
import {
  BehavioralIntelligenceView,
  CaseBehavioralView,
  IdentityBehavioralView,
  InsightConflictNotice,
  anomalyScoreTone,
  attributionBarWidths,
  autoencoderResidualDisplay,
  behaviorAnalyzeResultClientSchema,
  behaviorCampaignsListClientSchema,
  behaviorFeedbackCalibrationSchema,
  behaviorInsightPromoteClientSchema,
  behaviorInsightReviewClientSchema,
  behaviorInsightsListClientSchema,
  behaviorModelInfoClientSchema,
  behaviorProfileGetClientSchema,
  behavioralCampaignViewClientSchema,
  behavioralCounterfactualClientSchema,
  behavioralInsightDetailClientSchema,
  behavioralInsightViewClientSchema,
  behavioralProfileViewClientSchema,
  calibrationPrecisionTone,
  campaignStatusLabel,
  campaignStatusTone,
  canRunBehavioralAnalysis,
  canTriageBehavioralInsights,
  dedupeBehavioralInsights,
  extractSpectralBeacon,
  formatConfidencePct,
  formatFeatureName,
  formatKillChainStage,
  formatMetricValue,
  formatPatternClassName,
  formatSpectralPeriod,
  handleInsightMutationError,
  insightEvidenceKey,
  insightPromoteInput,
  insightReviewInput,
  insightStatusLabel,
  insightStatusTone,
  mahalanobisResidualDisplay,
  mapIdentityKindToBehavioralSubject,
  parseStructuredSummaryPairs,
  patternClassLabel,
  patternClassTone,
  uncertaintyDisplay,
  type BehaviorInsightsListClient,
  type BehaviorModelInfoClient,
  type BehaviorProfileGetClient,
  type BehavioralCampaignViewClient,
  type BehavioralInsightViewClient,
} from './behavioral-intelligence-panel.js';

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
      node
    )
  );
}

const MODEL_INFO_FIXTURE: BehaviorModelInfoClient = {
  model_version: 'panoptes-behavioral-v1.0.0',
  weights_sha256: 'a'.repeat(64),
  feature_count: 36,
  pattern_classes: [...BEHAVIORAL_PATTERN_CLASSES],
  inference_mode: 'deterministic_local_zero_egress',
  cost_micros: 0,
  metrics: {
    macro_f1: 0.998,
    calibration_ece: 0.00043,
    hard_negative_fpr: 0.0006,
    ood_auroc: 1.0,
  },
};

const INSIGHT_OPEN_FIXTURE: BehavioralInsightViewClient = {
  id: '22222222-2222-4222-8222-222222222222',
  fingerprint: 'beh:user:alex@example.test:exfil',
  source: 'demo-app',
  subject_kind: 'user',
  subject_id: { untrusted: true, text: 'alex@example.test <script>xss()</script>' },
  pattern_class: 'data_exfiltration_staging',
  severity: 'critical',
  status: 'open',
  anomaly_score: 92,
  ml_confidence: 0.964,
  autoencoder_error: 0.712,
  markov_surprise: 0.84,
  beaconing_score: 0.62,
  kill_chain_stages: ['initial_access', 'privilege_escalation', 'exfiltration'],
  mitre_techniques: ['T1078', 'T1530'],
  title: { untrusted: true, text: 'Off-hours bulk export <img src=x onerror=alert(1)>' },
  summary: {
    untrusted: true,
    text: 'Actor exported 48 tables from a novel ASN after privilege change.',
  },
  feature_attributions: [
    { feature: 'exfil_action_ratio', value: 0.82, attribution: 0.64, direction: 'risk_up' },
    { feature: 'novel_asn_ratio', value: 1.0, attribution: 0.41, direction: 'risk_up' },
    { feature: 'off_hours_ratio', value: 0.95, attribution: 0.32, direction: 'risk_up' },
    { feature: 'markov_transition_surprise', value: 0.84, attribution: 0.25, direction: 'risk_up' },
    { feature: 'has_baseline_history', value: 1.0, attribution: -0.11, direction: 'risk_down' },
    { feature: 'event_count_log1p', value: 4.1, attribution: 0.05, direction: 'risk_up' },
  ],
  case_id: null,
  campaign_id: '33333333-3333-4333-8333-333333333333',
  model_version: 'panoptes-behavioral-v1.0.0',
  first_seen_at: '2026-12-28T01:00:00.000Z',
  last_seen_at: '2026-12-28T03:15:00.000Z',
  reviewed_at: null,
  review_note: null,
};

const INSIGHT_PROMOTED_FIXTURE: BehavioralInsightViewClient = {
  ...INSIGHT_OPEN_FIXTURE,
  id: '44444444-4444-4444-8444-444444444444',
  fingerprint: 'beh:api_key:ci-deploy-1:spray',
  subject_kind: 'api_key',
  subject_id: { untrusted: true, text: 'key-northwind-ci-01' },
  pattern_class: 'lateral_token_abuse',
  severity: 'high',
  status: 'promoted_to_case',
  anomaly_score: 74,
  autoencoder_error: 0.41,
  case_id: '55555555-5555-4555-8555-555555555555',
  title: { untrusted: true, text: 'API token reused across 5 unfamiliar networks' },
  reviewed_at: '2026-12-28T04:00:00.000Z',
  review_note: { untrusted: true, text: 'Escalated to incident response <b>urgent</b>' },
};

const CURRENT_INSIGHT = { ...INSIGHT_OPEN_FIXTURE, updated_at: '2026-12-28T04:00:00.001Z' };

const INSIGHTS_LIST_FIXTURE: BehaviorInsightsListClient = {
  items: [INSIGHT_OPEN_FIXTURE, INSIGHT_PROMOTED_FIXTURE],
  total: 2,
  open_count: 1,
  high_or_critical_count: 2,
};

const CAMPAIGN_FIXTURE: BehavioralCampaignViewClient = {
  id: '33333333-3333-4333-8333-333333333333',
  campaign_key: 'camp:demo-app:credential_stuffing:198.51.100.0/24',
  source: 'demo-app',
  pattern_class: 'credential_stuffing_spray',
  severity: 'high',
  status: 'active',
  title: { untrusted: true, text: 'Coordinated spray from 198.51.100.0/24 <svg onload=x>' },
  summary: {
    untrusted: true,
    text: 'Multiple accounts targeted from one synthetic RFC 5737 subnet.',
  },
  confidence: 0.91,
  shared_indicators: {
    untrusted: true,
    text: JSON.stringify({
      networks: ['198.51.100.0/24'],
      user_agent: 'SyntheticBot/1.0 <script>bad()</script>',
    }),
  },
  actor_keys: [
    { untrusted: true, text: 'user:alex@example.test' },
    { untrusted: true, text: 'user:jordan@example.test <img src=x>' },
  ],
  actor_count: 2,
  insight_count: 3,
  first_seen_at: '2026-12-28T01:00:00.000Z',
  last_seen_at: '2026-12-28T03:00:00.000Z',
};

const PROFILE_FIXTURE: BehaviorProfileGetClient = {
  profile: {
    id: '66666666-6666-4666-8666-666666666666',
    source: 'demo-app',
    subject_kind: 'user',
    subject_id: { untrusted: true, text: 'alex@example.test' },
    window_name: '24h',
    anomaly_score: 88,
    ml_pattern_class: 'data_exfiltration_staging',
    ml_confidence: 0.945,
    autoencoder_error: 0.62,
    top_attributions: INSIGHT_OPEN_FIXTURE.feature_attributions.slice(0, 5),
    baseline_deviations: {
      untrusted: true,
      text: JSON.stringify({
        baseline_velocity_ratio: 6.4,
        novel_countries: ['ZZ'],
        note: '<script>escape_me()</script>',
      }),
    },
    model_version: 'panoptes-behavioral-v1.0.0',
    event_count: 142,
    computed_at: '2026-12-28T03:20:00.000Z',
  },
  recent_insights: [INSIGHT_OPEN_FIXTURE],
};

describe('behavioral intelligence Zod client schemas', () => {
  it('keeps the exact revision from list, evidence and profile responses, including milliseconds', () => {
    const list = behaviorInsightsListClientSchema.parse({
      ...INSIGHTS_LIST_FIXTURE,
      items: [CURRENT_INSIGHT],
    });
    const detail = behavioralInsightDetailClientSchema.parse({
      ...CURRENT_INSIGHT,
      event_ids: [],
      evidence: { untrusted: true, text: '{}' },
    });
    const profile = behaviorProfileGetClientSchema.parse({
      ...PROFILE_FIXTURE,
      recent_insights: [CURRENT_INSIGHT],
    });
    expect(list.items[0]?.updated_at).toBe(CURRENT_INSIGHT.updated_at);
    expect(detail.updated_at).toBe(CURRENT_INSIGHT.updated_at);
    expect(profile.recent_insights[0]?.updated_at).toBe(CURRENT_INSIGHT.updated_at);
    expect(
      behavioralInsightViewClientSchema.parse(INSIGHT_OPEN_FIXTURE).updated_at
    ).toBeUndefined();
    expect(
      behavioralInsightViewClientSchema.safeParse({ ...CURRENT_INSIGHT, updated_at: 'yesterday' })
        .success
    ).toBe(false);
  });

  it('validates all behavior.* capability responses and rejects unwrapped untrusted fields', () => {
    expect(behaviorModelInfoClientSchema.safeParse(MODEL_INFO_FIXTURE).success).toBe(true);
    expect(
      behaviorModelInfoClientSchema.safeParse({ ...MODEL_INFO_FIXTURE, cost_micros: 10 }).success
    ).toBe(false);

    expect(
      behaviorAnalyzeResultClientSchema.safeParse({
        window: '24h',
        profiles_updated: 14,
        insights_upserted: 2,
        campaigns_upserted: 1,
        model_version: 'panoptes-behavioral-v1.0.0',
      }).success
    ).toBe(true);

    expect(behaviorInsightsListClientSchema.safeParse(INSIGHTS_LIST_FIXTURE).success).toBe(true);
    expect(
      behavioralInsightViewClientSchema.safeParse({
        ...INSIGHT_OPEN_FIXTURE,
        title: 'raw unwrapped title',
      }).success
    ).toBe(false);
    expect(
      behavioralInsightViewClientSchema.safeParse({
        ...INSIGHT_OPEN_FIXTURE,
        subject_id: 'raw unwrapped subject',
      }).success
    ).toBe(false);
    expect(
      behavioralInsightViewClientSchema.safeParse({
        ...INSIGHT_PROMOTED_FIXTURE,
        review_note: 'raw unwrapped note',
      }).success
    ).toBe(false);

    expect(
      behavioralInsightDetailClientSchema.safeParse({
        ...INSIGHT_OPEN_FIXTURE,
        evidence: { untrusted: true, text: '{"events": 48}' },
        event_ids: ['101', '102'],
      }).success
    ).toBe(true);
    expect(
      behavioralInsightDetailClientSchema.safeParse({
        ...INSIGHT_OPEN_FIXTURE,
        evidence: 'raw unwrapped evidence',
        event_ids: ['101'],
      }).success
    ).toBe(false);

    expect(
      behaviorInsightReviewClientSchema.safeParse({
        id: INSIGHT_OPEN_FIXTURE.id,
        status: 'acknowledged',
        reviewed_at: '2026-12-28T04:00:00.000Z',
      }).success
    ).toBe(true);

    expect(
      behaviorInsightPromoteClientSchema.safeParse({
        insight_id: INSIGHT_OPEN_FIXTURE.id,
        case_id: '55555555-5555-4555-8555-555555555555',
        status: 'promoted_to_case',
      }).success
    ).toBe(true);

    expect(behaviorCampaignsListClientSchema.safeParse({ items: [CAMPAIGN_FIXTURE] }).success).toBe(
      true
    );
    expect(
      behavioralCampaignViewClientSchema.safeParse({
        ...CAMPAIGN_FIXTURE,
        actor_keys: ['raw unwrapped actor'],
      }).success
    ).toBe(false);
    expect(
      behavioralCampaignViewClientSchema.safeParse({
        ...CAMPAIGN_FIXTURE,
        shared_indicators: 'raw unwrapped indicators',
      }).success
    ).toBe(false);

    expect(behaviorProfileGetClientSchema.safeParse(PROFILE_FIXTURE).success).toBe(true);
    expect(
      behavioralProfileViewClientSchema.safeParse({
        ...PROFILE_FIXTURE.profile,
        baseline_deviations: 'raw unwrapped deviations',
      }).success
    ).toBe(false);
  });
  it('validates v2 optional ensemble, calibration, uncertainty, Mahalanobis, spectral, and counterfactual schemas cleanly', () => {
    const v2ModelInfo = {
      ...MODEL_INFO_FIXTURE,
      model_version: 'panoptes-behavioral-v2.0.0',
      feature_count: 48,
      ensemble_members: 3,
      metrics: {
        ...MODEL_INFO_FIXTURE.metrics,
        mahalanobis_auroc: 0.9998,
      },
      feedback_calibration: {
        reviewed_count: 20,
        promoted_count: 11,
        acknowledged_count: 5,
        dismissed_count: 4,
        empirical_precision: 0.8,
        by_class: [
          {
            pattern_class: 'waf_evasion_origin_probe',
            reviewed: 8,
            confirmed: 7,
            dismissed: 1,
            precision: 0.875,
          },
          {
            pattern_class: 'ai_agent_mcp_abuse',
            reviewed: 4,
            confirmed: 3,
            dismissed: 1,
            precision: 0.75,
          },
        ],
      },
    };
    expect(behaviorModelInfoClientSchema.safeParse(v2ModelInfo).success).toBe(true);
    expect(
      behaviorFeedbackCalibrationSchema.safeParse({
        reviewed_count: 0,
        promoted_count: 0,
        acknowledged_count: 0,
        dismissed_count: 0,
        empirical_precision: null,
        by_class: [],
      }).success
    ).toBe(true);

    const parsedCf = behavioralCounterfactualClientSchema.safeParse({
      feature: 'exfil_action_ratio',
      current_value: 0.82,
      target_value: 0.05,
      projected_score: 38,
      score_delta: -54,
      summary: 'Lowering exfil action ratio toward baseline drops score by 54 points.',
    });
    expect(parsedCf.success).toBe(true);
    if (parsedCf.success) {
      expect(parsedCf.data.summary).toEqual({
        untrusted: true,
        text: 'Lowering exfil action ratio toward baseline drops score by 54 points.',
      });
    }

    const v2Insight = {
      ...INSIGHT_OPEN_FIXTURE,
      pattern_class: 'waf_evasion_origin_probe',
      model_version: 'panoptes-behavioral-v2.0.0',
      epistemic_uncertainty: 0.31,
      uncertainty_band: 'high',
      mahalanobis_distance: 11.42,
      dominant_period_seconds: 60,
      spectral_snr: 12.4,
      counterfactuals: [
        {
          feature: 'waf_block_to_bypass_ratio',
          current_value: 0.91,
          target_value: 0.02,
          projected_score: 34,
          score_delta: -58,
          summary: 'Eliminating WAF bypass attempts drops anomaly score to 34.',
        },
      ],
    };
    expect(behavioralInsightViewClientSchema.safeParse(v2Insight).success).toBe(true);
    expect(
      behavioralProfileViewClientSchema.safeParse({
        ...PROFILE_FIXTURE.profile,
        ml_pattern_class: 'container_runtime_escape',
        epistemic_uncertainty: 0.04,
        uncertainty_band: 'low',
        mahalanobis_distance: 9.8,
        dominant_period_seconds: 300,
        spectral_snr: 9.2,
        counterfactuals: v2Insight.counterfactuals,
      }).success
    ).toBe(true);
  });
});

describe('behavioral intelligence pure helpers and role gating', () => {
  it('maps all 16 pattern classes, v2 features, uncertainty, Mahalanobis, spectral beacons, and calibration tones', () => {
    expect(BEHAVIORAL_PATTERN_CLASSES).toHaveLength(16);
    for (const patternClass of BEHAVIORAL_PATTERN_CLASSES) {
      expect(patternClassLabel(patternClass).length).toBeGreaterThan(3);
      expect(patternClassTone(patternClass)).not.toBe('go');
    }
    expect(patternClassLabel('waf_evasion_origin_probe')).toBe('WAF evasion / origin probe');
    expect(patternClassLabel('container_runtime_escape')).toBe('Container runtime escape');
    expect(patternClassLabel('cloud_iam_control_plane_takeover')).toBe('Cloud IAM takeover');
    expect(patternClassLabel('ai_agent_mcp_abuse')).toBe('AI agent / MCP abuse');
    expect(patternClassTone('benign_routine')).toBe('neutral');
    expect(patternClassTone('data_exfiltration_staging')).toBe('stop');
    expect(patternClassTone('container_runtime_escape')).toBe('stop');
    expect(patternClassTone('cloud_iam_control_plane_takeover')).toBe('stop');
    expect(patternClassTone('credential_stuffing_spray')).toBe('warn');
    expect(patternClassTone('waf_evasion_origin_probe')).toBe('warn');
    expect(patternClassTone('ai_agent_mcp_abuse')).toBe('warn');
    expect(formatPatternClassName('ai_agent_mcp_abuse')).toBe('AI agent / MCP abuse');

    expect(formatFeatureName('fft_beaconing_power')).toBe('Spectral beaconing power (FFT)');
    expect(formatFeatureName('waf_block_to_bypass_ratio')).toBe('WAF block-to-bypass ratio');
    expect(formatFeatureName('edr_priv_or_escape_signal')).toBe('EDR privilege / escape signal');
    expect(formatFeatureName('peer_group_cosine_distance')).toBe('Peer group cosine distance');

    expect(mahalanobisResidualDisplay(10.5)).toEqual({
      label: 'Latent OOD',
      tone: 'stop',
      dot: true,
    });
    expect(mahalanobisResidualDisplay(7.6)).toEqual({
      label: 'Latent OOD (elevated)',
      tone: 'warn',
      dot: false,
    });
    expect(mahalanobisResidualDisplay(4.1)).toEqual({
      label: 'Latent in-distribution',
      tone: 'neutral',
      dot: false,
    });

    expect(uncertaintyDisplay(0.02, null)).toEqual({
      band: 'low',
      label: 'High agreement',
      tone: 'go',
      dot: false,
    });
    expect(uncertaintyDisplay(0.14, null)).toEqual({
      band: 'medium',
      label: 'Moderate uncertainty',
      tone: 'warn',
      dot: false,
    });
    expect(uncertaintyDisplay(0.32, 'high')).toEqual({
      band: 'high',
      label: 'High uncertainty -- human review needed',
      tone: 'stop',
      dot: true,
    });
    expect(uncertaintyDisplay(null, null)).toBeNull();

    expect(formatSpectralPeriod(60)).toBe('~60s period');
    expect(formatSpectralPeriod(900)).toBe('~15m period');
    expect(formatSpectralPeriod(7200)).toBe('~2.0h period');
    expect(extractSpectralBeacon(60, 12.4)).toMatchObject({
      periodLabel: '~60s period',
      badgeText: 'Spectral beacon: ~60s period (SNR 12.4)',
      tone: 'warn',
      dot: true,
    });
    expect(
      extractSpectralBeacon(
        null,
        null,
        JSON.stringify({ dominant_period_seconds: 180, spectral_snr: 6.5 })
      )
    ).toMatchObject({
      periodLabel: '~3m period',
      badgeText: 'Spectral beacon: ~3m period (SNR 6.5)',
      tone: 'warn',
    });
    expect(extractSpectralBeacon(null, null, '{}')).toBeNull();

    // Unreviewed calibration stays strictly neutral (never green)
    expect(calibrationPrecisionTone(null, 0)).toBe('neutral');
    expect(calibrationPrecisionTone(0.95, 0)).toBe('neutral');
    expect(calibrationPrecisionTone(0.85, 10)).toBe('go');
    expect(calibrationPrecisionTone(0.65, 10)).toBe('warn');
    expect(calibrationPrecisionTone(0.35, 10)).toBe('stop');

    expect(insightStatusLabel('promoted_to_case')).toBe('Promoted to case');
    expect(insightStatusTone('open')).toBe('warn');
    expect(insightStatusTone('promoted_to_case')).toBe('signal');
    expect(insightStatusTone('dismissed')).toBe('neutral');

    expect(campaignStatusLabel('active')).toBe('Active');
    expect(campaignStatusTone('active')).toBe('stop');
    expect(campaignStatusTone('monitoring')).toBe('warn');
    expect(campaignStatusTone('resolved')).toBe('neutral');

    expect(anomalyScoreTone(92)).toBe('stop');
    expect(anomalyScoreTone(60)).toBe('warn');
    expect(anomalyScoreTone(25)).toBe('neutral');

    expect(autoencoderResidualDisplay(0.71)).toEqual({
      label: 'OOD anomaly',
      tone: 'stop',
      dot: true,
    });
    expect(autoencoderResidualDisplay(0.41)).toEqual({
      label: 'OOD anomaly (elevated)',
      tone: 'warn',
      dot: false,
    });
    expect(autoencoderResidualDisplay(0.12)).toEqual({
      label: 'In-distribution',
      tone: 'neutral',
      dot: false,
    });
  });

  it('formats percentages, feature names, kill-chain stages, and top-5 attribution bars', () => {
    expect(formatConfidencePct(0.964)).toBe('96.4%');
    expect(formatConfidencePct(1)).toBe('100%');
    expect(formatMetricValue(0.998, 4)).toBe('0.9980');
    expect(formatFeatureName('exfil_action_ratio')).toBe('Exfiltration action ratio');
    expect(formatKillChainStage('privilege_escalation')).toBe('Privilege escalation');

    const bars = attributionBarWidths(INSIGHT_OPEN_FIXTURE.feature_attributions);
    expect(bars).toHaveLength(5);
    expect(bars[0]?.widthPct).toBe(100);
    expect(bars[0]?.tone).toBe('stop');
    expect(bars[0]?.directionLabel).toBe('Risk up');
    expect(bars[0]?.signedText).toBe('+0.640');
    expect(bars[4]?.tone).toBe('go');
    expect(bars[4]?.directionLabel).toBe('Risk down');
    expect(bars[4]?.signedText).toBe('-0.110');
  });

  it('enforces identity kind mapping, role gating, deduplication, and structured summary parsing', () => {
    expect(mapIdentityKindToBehavioralSubject('user')).toBe('user');
    expect(mapIdentityKindToBehavioralSubject('api_key')).toBe('api_key');
    expect(mapIdentityKindToBehavioralSubject('share_link')).toBe('share_link');
    expect(mapIdentityKindToBehavioralSubject('organisation')).toBeNull();

    expect(canRunBehavioralAnalysis('admin')).toBe(true);
    expect(canRunBehavioralAnalysis('member')).toBe(false);
    expect(canRunBehavioralAnalysis('read')).toBe(false);

    expect(canTriageBehavioralInsights('admin')).toBe(true);
    expect(canTriageBehavioralInsights('member')).toBe(true);
    expect(canTriageBehavioralInsights('read')).toBe(false);
    expect(canTriageBehavioralInsights('viewer')).toBe(false);

    const merged = dedupeBehavioralInsights([
      [INSIGHT_PROMOTED_FIXTURE],
      [INSIGHT_OPEN_FIXTURE, INSIGHT_PROMOTED_FIXTURE],
    ]);
    expect(merged.map((item) => item.id)).toEqual([
      INSIGHT_OPEN_FIXTURE.id,
      INSIGHT_PROMOTED_FIXTURE.id,
    ]);

    const pairs = parseStructuredSummaryPairs(CAMPAIGN_FIXTURE.shared_indicators.text);
    expect(pairs).toEqual([
      { key: 'Networks', value: { untrusted: true, text: '198.51.100.0/24' } },
      {
        key: 'User agent',
        value: { untrusted: true, text: 'SyntheticBot/1.0 <script>bad()</script>' },
      },
    ]);
    expect(parseStructuredSummaryPairs('not-json')).toBeNull();
  });

  it('sends the displayed revision on every review and promotion, with a class only for reviews', () => {
    const expected = { id: CURRENT_INSIGHT.id, expected_updated_at: CURRENT_INSIGHT.updated_at };
    for (const status of ['open', 'dismissed', 'acknowledged'] as const) {
      expect(insightReviewInput(CURRENT_INSIGHT, status)).toStrictEqual({
        ...expected,
        status,
        pattern_class: CURRENT_INSIGHT.pattern_class,
      });
    }
    expect(insightPromoteInput(CURRENT_INSIGHT)).toStrictEqual(expected);
  });

  it('satisfies the strict legacy review and promotion schemas for unversioned insights', () => {
    const legacyPromote = z.strictObject({ id: z.guid(), note: z.string().optional() });
    const legacyReview = legacyPromote.extend({
      status: z.enum(['open', 'acknowledged', 'dismissed']),
    });
    const insight = behavioralInsightViewClientSchema.parse(INSIGHT_OPEN_FIXTURE);
    for (const status of ['open', 'dismissed', 'acknowledged'] as const) {
      expect(legacyReview.parse(insightReviewInput(insight, status))).toStrictEqual({
        id: insight.id,
        status,
      });
    }
    expect(legacyPromote.parse(insightPromoteInput(insight))).toStrictEqual({ id: insight.id });
  });

  it('keeps the newest case read and invalidates evidence when the same insight changes', () => {
    const revised = { ...CURRENT_INSIGHT, updated_at: '2026-12-28T04:00:00.002Z' };
    expect(insightEvidenceKey(revised)).not.toBe(insightEvidenceKey(CURRENT_INSIGHT));
    expect(
      insightEvidenceKey({ ...CURRENT_INSIGHT, updated_at: '2026-12-28T05:00:00.001+01:00' })
    ).toBe(insightEvidenceKey(CURRENT_INSIGHT));
    expect(insightEvidenceKey({ ...CURRENT_INSIGHT, id: INSIGHT_PROMOTED_FIXTURE.id })).not.toBe(
      insightEvidenceKey(CURRENT_INSIGHT)
    );
    expect(insightEvidenceKey({ ...INSIGHT_OPEN_FIXTURE, status: 'dismissed' })).not.toBe(
      insightEvidenceKey(INSIGHT_OPEN_FIXTURE)
    );
    expect(dedupeBehavioralInsights([[CURRENT_INSIGHT], [revised]])).toEqual([revised]);
    expect(
      dedupeBehavioralInsights([[revised], [CURRENT_INSIGHT], [INSIGHT_OPEN_FIXTURE]])
    ).toEqual([revised]);
  });

  it('reloads on 409 conflict in both insight review and promote error handling while preserving other errors', () => {
    const onUpdatedReview = vi.fn();
    expect(
      handleInsightMutationError(
        new ApiError('conflict', 409),
        'behavior.insight_review',
        onUpdatedReview
      )
    ).toEqual({
      code: 'conflict',
      capability: 'behavior.insight_review',
    });
    expect(onUpdatedReview).toHaveBeenCalledTimes(1);

    const onUpdatedPromote = vi.fn();
    expect(
      handleInsightMutationError(
        new ApiError('conflict', 409),
        'behavior.insight_promote',
        onUpdatedPromote
      )
    ).toEqual({
      code: 'conflict',
      capability: 'behavior.insight_promote',
    });
    expect(onUpdatedPromote).toHaveBeenCalledTimes(1);

    const onUpdatedOther = vi.fn();
    expect(
      handleInsightMutationError(
        new ApiError('forbidden', 403),
        'behavior.insight_review',
        onUpdatedOther
      )
    ).toEqual({
      code: 'forbidden',
      capability: 'behavior.insight_review',
    });
    expect(
      handleInsightMutationError(
        new Error('socket reset'),
        'behavior.insight_promote',
        onUpdatedOther
      )
    ).toEqual({
      code: 'internal',
      capability: 'behavior.insight_promote',
    });
    expect(onUpdatedOther).not.toHaveBeenCalled();
  });
});

describe('behavioral intelligence rendered views', () => {
  const basePanelProps = {
    modelInfo: MODEL_INFO_FIXTURE,
    modelLoading: false,
    modelError: null,
    insights: INSIGHTS_LIST_FIXTURE,
    insightsLoading: false,
    insightsError: null,
    campaigns: [CAMPAIGN_FIXTURE],
    campaignsLoading: false,
    campaignsError: null,
    statusFilter: '',
    patternFilter: '',
    analyzeWindow: '24h' as const,
    analyzing: false,
    analyzeError: null,
    analyzeMessage: null,
    onStatusFilterChange: vi.fn(),
    onPatternFilterChange: vi.fn(),
    onClearFilters: vi.fn(),
    onAnalyzeWindowChange: vi.fn(),
    onRunAnalysis: vi.fn(),
    onReload: vi.fn(),
    onRetryCampaigns: vi.fn(),
    onRetryInsights: vi.fn(),
  };

  it('renders a conflict independently of the filtered row, escaping the affected title', () => {
    const inline = renderInApp(createElement(InsightConflictNotice));
    expect(inline).toContain('role="alert"');
    expect(inline).toContain('This insight changed. Your action was not applied.');
    const html = renderInApp(
      createElement(InsightConflictNotice, { title: CURRENT_INSIGHT.title })
    );
    expect(html).toContain('role="alert"');
    expect(html).toContain('ph-no-capture');
    expect(html).toContain(
      'This insight changed. Your action was not applied. Check the latest evidence before trying again.'
    );
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(html).not.toContain('<img src=x');
  });

  it('reports a page count for campaigns and distinguishes a successful empty read', () => {
    const page = Array.from({ length: 25 }, (_, index): BehavioralCampaignViewClient => ({
      ...CAMPAIGN_FIXTURE,
      id: `33333333-3333-4333-8333-${String(index).padStart(12, '0')}`,
      status: index === 0 ? 'active' : 'resolved',
    }));
    const html = renderInApp(
      createElement(BehavioralIntelligenceView, {
        ...basePanelProps,
        campaigns: page,
        role: 'admin',
      })
    );
    expect(html).toContain('Coordinated campaigns (25 shown)');
    expect(html).toContain('<dt>Active campaigns shown</dt><dd data-tone="stop">1</dd>');
    const empty = renderInApp(
      createElement(BehavioralIntelligenceView, { ...basePanelProps, campaigns: [], role: 'admin' })
    );
    expect(empty).toContain('Coordinated campaigns (0 shown)');
    expect(empty).toContain('<dt>Active campaigns shown</dt><dd data-tone="neutral">0</dd>');
    expect(empty).toContain('No coordinated multi-actor campaigns detected.');
  });

  it.each([
    [null, 'Loading coordinated campaigns...'],
    ['internal', 'Retry campaigns'],
    ['not_found', 'Coordinated campaigns are not enabled on this server.'],
  ] as const)('never presents an incomplete campaign read (%s) as zero', (error, message) => {
    const html = renderInApp(
      createElement(BehavioralIntelligenceView, {
        ...basePanelProps,
        campaigns: [],
        campaignsError: error,
        campaignsLoading: error === null,
        role: 'admin',
      })
    );
    expect(html).toContain(message);
    expect(html).toContain('<dt>Active campaigns shown</dt><dd data-tone="neutral">-</dd>');
    expect(html).not.toContain('Coordinated campaigns (0 shown)');
    expect(html).not.toContain('No coordinated multi-actor campaigns detected.');
    expect(html).toContain('Behavioral insights (2)');
  });

  it.each([
    [null, 'Loading behavioral insights...'],
    ['internal', 'Retry insights'],
    ['not_found', 'Behavioral insights are not enabled on this server.'],
  ] as const)('never presents an incomplete insight read (%s) as empty', (error, message) => {
    const html = renderInApp(
      createElement(BehavioralIntelligenceView, {
        ...basePanelProps,
        insights: null,
        insightsError: error,
        insightsLoading: error === null,
        role: 'admin',
      })
    );
    expect(html).toContain(message);
    expect(html).toContain('<dt>Open insights</dt><dd data-tone="neutral">-</dd>');
    expect(html).toContain('<dt>High / critical</dt><dd data-tone="neutral">-</dd>');
    expect(html).not.toContain('Behavioral insights (0)');
    expect(html).not.toContain('No behavioral insights recorded yet.');
    expect(html).toContain('Coordinated campaigns (1 shown)');
  });

  it('offers one clear action and no schedule advice when filters hide the results', () => {
    const html = renderInApp(
      createElement(BehavioralIntelligenceView, {
        ...basePanelProps,
        role: 'member',
        statusFilter: 'open',
        patternFilter: 'lateral_token_abuse',
        insights: { items: [], total: 0, open_count: 0, high_or_critical_count: 0 },
      })
    );
    expect(html).toContain('No behavioral insights match these filters.');
    expect(html.match(/>Clear filters</g)).toHaveLength(1);
    expect(html).not.toContain('hourly analysis');
  });

  it('renders populated BehavioralIntelligenceView with untrusted escaping, privacy class, and admin controls', () => {
    const html = renderInApp(
      createElement(BehavioralIntelligenceView, { ...basePanelProps, role: 'admin' }),
      'admin'
    );

    expect(html).toContain('ph-no-capture');
    expect(html).toContain('panoptes-behavioral-v1.0.0');
    expect(html).toContain('Local deterministic ML ($0.00, zero egress)');
    expect(html).toContain('Macro-F1 0.9980');
    expect(html).toContain('ECE 0.00043');
    expect(html).toContain('OOD AUROC 1.0000');
    expect(html).toContain('&lt; 1 ms local');
    expect(html).toContain('Analyze window');
    expect(html).toContain('Acknowledge');
    expect(html).toContain('Dismiss');
    expect(html).toContain('Promote to case');
    expect(html).toContain('/cases/55555555-5555-4555-8555-555555555555');
    expect(html).toContain('OOD anomaly');
    expect(html).toContain('T1078');
    expect(html).toContain('T1530');
    expect(html).toContain('Initial access');
    expect(html).toContain('Privilege escalation');
    expect(html).toContain('Exfiltration');
    expect(html).toContain('Markov surprise 84%');
    expect(html).toContain('Beaconing 62%');

    // Never injects a competing primary CTA button onto /detections.
    expect(html).not.toContain('data-variant="primary"');

    // Every untrusted HTML payload must be escaped through <Text />.
    expect(html).not.toContain('<script>xss()</script>');
    expect(html).not.toContain('<img src=x onerror=alert(1)>');
    expect(html).not.toContain('<svg onload=x>');
    expect(html).not.toContain('<script>bad()</script>');
    expect(html).not.toContain('<b>urgent</b>');
    expect(html).toContain('&lt;script&gt;xss()&lt;/script&gt;');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
  });

  it('counts every member of a large campaign, and says that only the first ones are named', () => {
    const view = (actor_count: number) =>
      renderInApp(
        createElement(BehavioralIntelligenceView, {
          ...basePanelProps,
          role: 'admin',
          campaigns: [{ ...CAMPAIGN_FIXTURE, actor_count }],
        }),
        'admin'
      ).replaceAll('<!-- -->', '');
    expect(view(12_000)).toContain(`Involved actors (${(12_000).toLocaleString()})`);
    expect(view(12_000)).toContain('Showing the first 2.');
    expect(view(2)).toContain('Involved actors (2)');
    expect(view(2)).not.toContain('Showing the first');
  });

  it('hides all mutation buttons for view-only (read) users and hides Analyze window for members', () => {
    const memberHtml = renderInApp(
      createElement(BehavioralIntelligenceView, { ...basePanelProps, role: 'member' }),
      'member'
    );
    expect(memberHtml).not.toContain('Analyze window');
    expect(memberHtml).toContain(
      'Only administrators can trigger on-demand behavioral window analysis.'
    );
    expect(memberHtml).toContain('Acknowledge');
    expect(memberHtml).toContain('Promote to case');

    const readHtml = renderInApp(
      createElement(BehavioralIntelligenceView, { ...basePanelProps, role: 'read' }),
      'member'
    );
    expect(readHtml).not.toContain('Analyze window');
    expect(readHtml).not.toContain('>Acknowledge<');
    expect(readHtml).not.toContain('>Dismiss<');
    expect(readHtml).not.toContain('>Promote to case<');
    expect(readHtml).toContain('View-only access.');
  });

  it('renders neutral Not run pills (never go) when unanalyzed or not wired', () => {
    const notWiredHtml = renderInApp(
      createElement(BehavioralIntelligenceView, {
        ...basePanelProps,
        modelInfo: null,
        modelError: 'not_found',
        insights: null,
        insightsError: 'not_found',
        campaigns: [],
        campaignsError: 'not_found',
        role: 'admin',
      })
    );
    expect(notWiredHtml).toContain('Not run');
    expect(notWiredHtml).toContain('data-tone="neutral"');
    expect(notWiredHtml).not.toContain('data-tone="go"');
    expect(notWiredHtml).not.toContain('role="alert"');
  });

  it('renders CaseBehavioralView with h3 headings, match badges, and neutral empty state', () => {
    const populated = renderInApp(
      createElement(CaseBehavioralView, {
        caseId: '55555555-5555-4555-8555-555555555555',
        insights: [INSIGHT_PROMOTED_FIXTURE, INSIGHT_OPEN_FIXTURE],
        loading: false,
        error: null,
        role: 'admin',
        onReload: vi.fn(),
      })
    );
    expect(populated).toContain('ph-no-capture');
    expect(populated).toContain('<h3');
    expect(populated).not.toContain('<h2');
    expect(populated).toContain('Linked to case');
    expect(populated).toContain('Subject match');

    const empty = renderInApp(
      createElement(CaseBehavioralView, {
        caseId: '55555555-5555-4555-8555-555555555555',
        insights: [],
        loading: false,
        error: null,
        role: 'read',
        onReload: vi.fn(),
      })
    );
    expect(empty).toContain('None recorded');
    expect(empty).toContain('this case or the subjects checked');
    expect(empty).not.toContain('Not run');
    expect(empty).toContain('data-tone="neutral"');
    expect(empty).not.toContain('data-tone="go"');
  });

  it('keeps partial case reads distinct from empty results', () => {
    for (const insights of [[], [INSIGHT_PROMOTED_FIXTURE]]) {
      const html = renderInApp(
        createElement(CaseBehavioralView, {
          caseId: '55555555-5555-4555-8555-555555555555',
          insights,
          incomplete: true,
          loading: false,
          error: null,
          role: 'member',
          onReload: vi.fn(),
        })
      );
      expect(html).toContain('Retry subject matches');
      expect(html).not.toContain('None recorded');
      expect(html.includes('Linked to case')).toBe(insights.length > 0);
    }
  });

  it('distinguishes missing profiles from unavailable analysis even with recent insights', () => {
    for (const recent_insights of [[], [INSIGHT_OPEN_FIXTURE]]) {
      const html = renderInApp(
        createElement(IdentityBehavioralView, {
          kind: 'user',
          externalId: 'northwind-user',
          windowName: '24h',
          data: { profile: null, recent_insights },
          loading: false,
          error: null,
          role: 'member',
          onWindowChange: vi.fn(),
          onReload: vi.fn(),
        })
      );
      expect(html).toContain('None recorded');
      expect(html).not.toContain('Not run');
      expect(html.includes('Recent behavioral insights')).toBe(recent_insights.length > 0);
    }
  });

  it('renders IdentityBehavioralView for user profiles and skips cleanly for organisation', () => {
    const orgHtml = renderInApp(
      createElement(IdentityBehavioralView, {
        kind: 'organisation',
        externalId: 'northwind-ledger',
        windowName: '24h',
        data: null,
        loading: false,
        error: null,
        role: 'admin',
        onWindowChange: vi.fn(),
        onReload: vi.fn(),
      })
    );
    expect(orgHtml).toContain('Not applicable');
    expect(orgHtml).toContain('lg:col-span-2');
    expect(orgHtml).toContain('ph-no-capture');
    expect(orgHtml).not.toContain('data-tone="go"');

    const userHtml = renderInApp(
      createElement(IdentityBehavioralView, {
        kind: 'user',
        externalId: 'alex@example.test',
        windowName: '24h',
        data: PROFILE_FIXTURE,
        loading: false,
        error: null,
        role: 'admin',
        onWindowChange: vi.fn(),
        onReload: vi.fn(),
      })
    );
    expect(userHtml).toContain('lg:col-span-2');
    expect(userHtml).toContain('ph-no-capture');
    expect(userHtml).toContain('Data exfiltration staging');
    expect(userHtml).toContain('88 / 100');
    expect(userHtml).toContain('OOD anomaly');
    expect(userHtml).toContain('Top feature attributions');
    expect(userHtml).toContain('Baseline deviations');
    expect(userHtml).toContain('Recent behavioral insights (1)');
    expect(userHtml).not.toContain('<script>escape_me()</script>');
    expect(userHtml).toContain('&lt;script&gt;escape_me()&lt;/script&gt;');
  });

  it('renders v2 tornado attribution bars, uncertainty pills, Mahalanobis OOD, spectral beacons, top-3 counterfactuals, and calibration strip', () => {
    const v2Insight: BehavioralInsightViewClient = {
      ...INSIGHT_OPEN_FIXTURE,
      pattern_class: 'ai_agent_mcp_abuse',
      model_version: 'panoptes-behavioral-v2.0.0',
      epistemic_uncertainty: 0.312,
      uncertainty_band: 'high',
      mahalanobis_distance: 11.42,
      dominant_period_seconds: 60,
      spectral_snr: 12.4,
      counterfactuals: [
        {
          feature: 'exfil_action_ratio',
          current_value: 0.82,
          target_value: 0.04,
          projected_score: 36,
          score_delta: -56,
          summary: {
            untrusted: true,
            text: 'Reduce bulk export ratio <script>cf()</script> to normalize score.',
          },
        },
        {
          feature: 'novel_asn_ratio',
          current_value: 1.0,
          target_value: 0.0,
          projected_score: 54,
          score_delta: -38,
          summary: { untrusted: true, text: 'Access from expected corporate ASN.' },
        },
        {
          feature: 'off_hours_ratio',
          current_value: 0.95,
          target_value: 0.1,
          projected_score: 68,
          score_delta: -24,
          summary: { untrusted: true, text: 'Activity during normal working hours.' },
        },
        {
          feature: 'event_count_log1p',
          current_value: 4.1,
          target_value: 2.0,
          projected_score: 80,
          score_delta: -12,
          summary: { untrusted: true, text: 'Fourth counterfactual should be clipped.' },
        },
      ],
    };

    const v2ModelInfo: BehaviorModelInfoClient = {
      ...MODEL_INFO_FIXTURE,
      model_version: 'panoptes-behavioral-v2.0.0',
      feature_count: 48,
      ensemble_members: 3,
      metrics: {
        ...MODEL_INFO_FIXTURE.metrics,
        mahalanobis_auroc: 0.9998,
      },
      feedback_calibration: {
        reviewed_count: 16,
        promoted_count: 10,
        acknowledged_count: 4,
        dismissed_count: 2,
        empirical_precision: 0.875,
        by_class: [
          {
            pattern_class: 'ai_agent_mcp_abuse',
            reviewed: 6,
            confirmed: 5,
            dismissed: 1,
            precision: 0.833,
          },
        ],
      },
    };

    const html = renderInApp(
      createElement(BehavioralIntelligenceView, {
        ...basePanelProps,
        modelInfo: v2ModelInfo,
        insights: {
          items: [v2Insight],
          total: 1,
          open_count: 1,
          high_or_critical_count: 1,
        },
        role: 'admin',
      }),
      'admin'
    );

    // Model v2 metrics & Operator Feedback Calibration strip
    expect(html).toContain('3-member ensemble');
    expect(html).toContain('Mahalanobis AUROC 0.9998');
    expect(html).toContain('Operator feedback calibration');
    expect(html).toContain('Empirical precision 87.5%');
    expect(html).toContain('10 promoted, 4 ack');
    expect(html).toContain('Per-class calibration breakdown (1)');

    // Diverging tornado attribution bars (pure CSS tokens, semantic role="img")
    expect(html).toContain('role="img"');
    expect(html).toContain('0.000 baseline');
    expect(html).toContain('var(--status-go)');
    expect(html).toContain('var(--status-stop)');

    // Epistemic uncertainty, Mahalanobis OOD, and Spectral DFT beacon badge
    expect(html).toContain('AI agent / MCP abuse');
    expect(html).toContain('High uncertainty -- human review needed (JSD 0.312)');
    expect(html).toContain('Latent OOD (Mahalanobis 11.42)');
    expect(html).toContain('Spectral beacon: ~60s period (SNR 12.4)');

    // Top-3 Counterfactuals card with untrusted escaping
    expect(html).toContain('What would normalize this?');
    expect(html).toContain('Top 3 counterfactuals');
    expect(html).toContain('-56 pts');
    expect(html).toContain('&lt;script&gt;cf()&lt;/script&gt;');
    expect(html).not.toContain('<script>cf()</script>');
    expect(html).not.toContain('Fourth counterfactual should be clipped.');

    // Unreviewed calibration stays strictly neutral (never green)
    const unreviewedHtml = renderInApp(
      createElement(BehavioralIntelligenceView, {
        ...basePanelProps,
        modelInfo: {
          ...v2ModelInfo,
          feedback_calibration: {
            reviewed_count: 0,
            promoted_count: 0,
            acknowledged_count: 0,
            dismissed_count: 0,
            empirical_precision: null,
            by_class: [],
          },
        },
        insights: { items: [], total: 0, open_count: 0, high_or_critical_count: 0 },
        role: 'admin',
      })
    );
    expect(unreviewedHtml).toContain('Precision: Not run');
    expect(unreviewedHtml).not.toContain('data-tone="go"');
    expect(unreviewedHtml).toContain(
      'No behavioral insights recorded yet. The worker schedules an hourly analysis when the last 24 hours contain activity. Choose Analyze window above to run an analysis now.'
    );
    // The console cannot tell whether an analysis found nothing or has not run yet.
    expect(unreviewedHtml).toContain('None recorded');

    const unreviewedReadHtml = renderInApp(
      createElement(BehavioralIntelligenceView, {
        ...basePanelProps,
        modelInfo: v2ModelInfo,
        insights: { items: [], total: 0, open_count: 0, high_or_critical_count: 0 },
        role: 'read',
      }),
      'member'
    );
    expect(unreviewedReadHtml).toContain(
      'No behavioral insights recorded yet. The worker schedules an hourly analysis when the last 24 hours contain activity.'
    );
    expect(unreviewedReadHtml).not.toContain('Choose Analyze window');

    // Profile view renders v2 uncertainty, Mahalanobis, spectral beacon, and counterfactuals too
    const v2ProfileHtml = renderInApp(
      createElement(IdentityBehavioralView, {
        kind: 'user',
        externalId: 'alex@example.test',
        windowName: '24h',
        data: {
          profile: {
            ...PROFILE_FIXTURE.profile!,
            epistemic_uncertainty: 0.03,
            uncertainty_band: 'low',
            mahalanobis_distance: 9.4,
            dominant_period_seconds: 120,
            spectral_snr: 10.2,
            counterfactuals: v2Insight.counterfactuals?.slice(0, 2),
          },
          recent_insights: [],
        },
        loading: false,
        error: null,
        role: 'admin',
        onWindowChange: vi.fn(),
        onReload: vi.fn(),
      })
    );
    expect(v2ProfileHtml).toContain('High agreement (JSD 0.030)');
    expect(v2ProfileHtml).toContain('Latent OOD (Mahalanobis 9.40)');
    expect(v2ProfileHtml).toContain('Spectral beacon: ~2m period (SNR 10.2)');
    expect(v2ProfileHtml).toContain('What would normalize this?');
  });
});

describe('brand compliance and ASCII hygiene audit', () => {
  it('keeps behavioral-intelligence-panel.tsx strictly ASCII, free of raw hex/rgb colors, and calm copy', () => {
    const content = readFileSync(
      new URL('./behavioral-intelligence-panel.tsx', import.meta.url),
      'utf8'
    );
    for (let i = 0; i < content.length; i += 1) {
      expect(content.charCodeAt(i), `non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
    }
    expect(content).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    expect(content).not.toMatch(/\brgba?\s*\(/i);
    expect(content).not.toContain('&#');
  });
});
