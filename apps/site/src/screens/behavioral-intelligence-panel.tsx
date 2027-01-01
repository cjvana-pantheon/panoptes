// Behavioral Intelligence & Pattern Analytics UI across /detections, /cases/:id, and /identity.
// Consumes deterministic local ML capabilities (behavior.*) with zero raw hex colors,
// strict UntrustedText (<Text />) wrapping, .ph-no-capture privacy boundaries, and role gating.

import {
  ArrowUpRight,
  CaretRight,
  ChartBar,
  Gauge,
  Lightbulb,
  Play,
  Scales,
  ShieldWarning,
  UsersThree,
  Waveform,
} from '@phosphor-icons/react';
import type { IdentityKind, UntrustedText } from '@panoptes/core';
import {
  BEHAVIORAL_CAMPAIGN_STATUSES,
  BEHAVIORAL_INSIGHT_STATUSES,
  BEHAVIORAL_PATTERN_CLASSES,
  BEHAVIORAL_SUBJECT_KINDS,
  BEHAVIORAL_WINDOWS,
  type BehavioralCampaignStatus,
  type BehavioralInsightStatus,
  type BehavioralPatternClass,
  type BehavioralSubjectKind,
  type BehavioralWindow,
} from '@panoptes/core/behavioral-patterns';
import { type ReactNode, useId, useRef, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf } from '../api.js';
import { SEVERITIES, label } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { identitiesOfKeys, type IdentityRef } from '../identity.js';
import { useLoad } from '../load.js';
import { Button, ErrorNotice, Field, INPUT, Link, Mark, Text, useApp } from '../ui.js';
import { kpi, KpiStrip, StatusPill, type Tone } from './parity-ui.js';
import { isCapabilityNotWired, safeOutside } from './parity-v2-api.js';
import './parity-v2.css';
import { actionLink, bar, outside } from './workflow-ui.js';

// ---------------------------------------------------------------------------
// 1. Client Zod Contracts (synchronized with @panoptes/capabilities behavior.*)
// ---------------------------------------------------------------------------

export const behaviorFeedbackCalibrationClassSchema = z.object({
  pattern_class: z.string(),
  reviewed: z.int().min(0),
  confirmed: z.int().min(0),
  dismissed: z.int().min(0),
  precision: z.number().min(0).max(1).nullable(),
});
export type BehaviorFeedbackCalibrationClass = z.output<
  typeof behaviorFeedbackCalibrationClassSchema
>;

export const behaviorFeedbackCalibrationSchema = z.object({
  reviewed_count: z.int().min(0),
  promoted_count: z.int().min(0),
  acknowledged_count: z.int().min(0),
  dismissed_count: z.int().min(0),
  empirical_precision: z.number().min(0).max(1).nullable(),
  by_class: z.array(behaviorFeedbackCalibrationClassSchema).optional().default([]),
});
export type BehaviorFeedbackCalibration = z.output<typeof behaviorFeedbackCalibrationSchema>;

export const behaviorModelInfoClientSchema = z.object({
  model_version: z.string(),
  weights_sha256: z.string(),
  feature_count: z.int().min(1),
  pattern_classes: z.array(z.string()),
  ensemble_members: z.int().min(1).optional(),
  inference_mode: z.literal('deterministic_local_zero_egress'),
  cost_micros: z.literal(0),
  metrics: z.object({
    macro_f1: z.number(),
    calibration_ece: z.number(),
    hard_negative_fpr: z.number(),
    ood_auroc: z.number(),
    mahalanobis_auroc: z.number().optional(),
  }),
  feedback_calibration: behaviorFeedbackCalibrationSchema.optional(),
});
export type BehaviorModelInfoClient = z.output<typeof behaviorModelInfoClientSchema>;

export const behaviorAnalyzeResultClientSchema = z.object({
  window: z.enum(BEHAVIORAL_WINDOWS),
  profiles_updated: z.int().min(0),
  insights_upserted: z.int().min(0),
  campaigns_upserted: z.int().min(0),
  model_version: z.string(),
});
export type BehaviorAnalyzeResultClient = z.output<typeof behaviorAnalyzeResultClientSchema>;

export const behavioralAttributionClientSchema = z.object({
  feature: z.string(),
  value: z.number(),
  attribution: z.number(),
  direction: z.enum(['risk_up', 'risk_down', 'neutral']),
});
export type BehavioralAttributionClient = z.output<typeof behavioralAttributionClientSchema>;

export const UNCERTAINTY_BANDS = ['low', 'medium', 'high'] as const;
export type UncertaintyBandClient = (typeof UNCERTAINTY_BANDS)[number];

export const behavioralCounterfactualClientSchema = z.object({
  feature: z.string(),
  current_value: z.number(),
  target_value: z.number(),
  projected_score: z.number(),
  score_delta: z.number(),
  summary: safeOutside,
});
export type BehavioralCounterfactualClient = z.output<typeof behavioralCounterfactualClientSchema>;

export const behavioralInsightViewClientSchema = z.object({
  id: z.guid(),
  fingerprint: z.string(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: outside,
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
  anomaly_score: z.int().min(0).max(100),
  ml_confidence: z.number().min(0).max(1),
  autoencoder_error: z.number().min(0),
  markov_surprise: z.number().min(0).max(1),
  beaconing_score: z.number().min(0).max(1),
  epistemic_uncertainty: z.number().min(0).max(1).nullable().optional(),
  uncertainty_band: z.enum(UNCERTAINTY_BANDS).nullable().optional(),
  mahalanobis_distance: z.number().min(0).nullable().optional(),
  counterfactuals: z.array(behavioralCounterfactualClientSchema).optional(),
  dominant_period_seconds: z.number().min(0).nullable().optional(),
  spectral_snr: z.number().min(0).nullable().optional(),
  kill_chain_stages: z.array(z.string()),
  mitre_techniques: z.array(z.string()),
  title: outside,
  summary: outside,
  feature_attributions: z.array(behavioralAttributionClientSchema),
  case_id: z.guid().nullable(),
  campaign_id: z.guid().nullable(),
  model_version: z.string(),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
  updated_at: z.iso.datetime({ offset: true }).optional(),
  reviewed_at: z.string().nullable(),
  review_note: outside.nullable(),
});
export type BehavioralInsightViewClient = z.output<typeof behavioralInsightViewClientSchema>;

export const behavioralInsightDetailClientSchema = behavioralInsightViewClientSchema.extend({
  evidence: outside,
  event_ids: z.array(z.string()),
});
export type BehavioralInsightDetailClient = z.output<typeof behavioralInsightDetailClientSchema>;

export const behaviorInsightsListClientSchema = z.object({
  items: z.array(behavioralInsightViewClientSchema),
  total: z.int().min(0),
  open_count: z.int().min(0),
  high_or_critical_count: z.int().min(0),
});
export type BehaviorInsightsListClient = z.output<typeof behaviorInsightsListClientSchema>;

export const behaviorInsightReviewClientSchema = z.object({
  id: z.guid(),
  status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
  reviewed_at: z.string(),
});
export type BehaviorInsightReviewClient = z.output<typeof behaviorInsightReviewClientSchema>;

export const behaviorInsightPromoteClientSchema = z.object({
  insight_id: z.guid(),
  case_id: z.guid(),
  status: z.literal('promoted_to_case'),
});
export type BehaviorInsightPromoteClient = z.output<typeof behaviorInsightPromoteClientSchema>;

export const behavioralCampaignViewClientSchema = z.object({
  id: z.guid(),
  campaign_key: z.string(),
  source: z.string(),
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_CAMPAIGN_STATUSES),
  title: outside,
  summary: outside,
  confidence: z.number().min(0).max(1),
  shared_indicators: outside,
  actor_keys: z.array(outside),
  actor_count: z.int().min(0),
  insight_count: z.int().min(0),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
});
export type BehavioralCampaignViewClient = z.output<typeof behavioralCampaignViewClientSchema>;

export const behaviorCampaignsListClientSchema = z.object({
  items: z.array(behavioralCampaignViewClientSchema),
});
export type BehaviorCampaignsListClient = z.output<typeof behaviorCampaignsListClientSchema>;

export const behavioralProfileViewClientSchema = z.object({
  id: z.guid(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: outside,
  window_name: z.enum(BEHAVIORAL_WINDOWS),
  anomaly_score: z.int().min(0).max(100),
  ml_pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  ml_confidence: z.number().min(0).max(1),
  autoencoder_error: z.number().min(0),
  epistemic_uncertainty: z.number().min(0).max(1).nullable().optional(),
  uncertainty_band: z.enum(UNCERTAINTY_BANDS).nullable().optional(),
  mahalanobis_distance: z.number().min(0).nullable().optional(),
  counterfactuals: z.array(behavioralCounterfactualClientSchema).optional(),
  dominant_period_seconds: z.number().min(0).nullable().optional(),
  spectral_snr: z.number().min(0).nullable().optional(),
  top_attributions: z.array(behavioralAttributionClientSchema),
  baseline_deviations: outside,
  model_version: z.string(),
  event_count: z.int().min(0),
  computed_at: z.string(),
});
export type BehavioralProfileViewClient = z.output<typeof behavioralProfileViewClientSchema>;

export const behaviorProfileGetClientSchema = z.object({
  profile: behavioralProfileViewClientSchema.nullable(),
  recent_insights: z.array(behavioralInsightViewClientSchema),
});
export type BehaviorProfileGetClient = z.output<typeof behaviorProfileGetClientSchema>;

// ---------------------------------------------------------------------------
// 2. Pure Display, Calibration, Role-Gating & Safe Formatting Helpers
// ---------------------------------------------------------------------------

const PATTERN_CLASS_LABELS: Readonly<Record<BehavioralPatternClass, string>> = {
  benign_routine: 'Benign routine',
  credential_stuffing_spray: 'Credential stuffing / spray',
  impossible_travel_hijack: 'Impossible travel hijack',
  privilege_escalation_chain: 'Privilege escalation chain',
  data_exfiltration_staging: 'Data exfiltration staging',
  lateral_token_abuse: 'Lateral token abuse',
  persistence_backdoor_install: 'Persistence / backdoor install',
  defense_evasion_tamper: 'Defense evasion / tamper',
  automated_scraping_beaconing: 'Automated scraping / beaconing',
  supply_chain_deploy_abuse: 'Supply-chain / deploy abuse',
  webhook_replay_flood: 'Webhook replay flood',
  insider_slow_burn_drift: 'Insider slow-burn drift',
  waf_evasion_origin_probe: 'WAF evasion / origin probe',
  container_runtime_escape: 'Container runtime escape',
  cloud_iam_control_plane_takeover: 'Cloud IAM takeover',
  ai_agent_mcp_abuse: 'AI agent / MCP abuse',
};

const INSIGHT_STATUS_LABELS: Readonly<Record<BehavioralInsightStatus, string>> = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  dismissed: 'Dismissed',
  promoted_to_case: 'Promoted to case',
};

const CAMPAIGN_STATUS_LABELS: Readonly<Record<BehavioralCampaignStatus, string>> = {
  active: 'Active',
  monitoring: 'Monitoring',
  resolved: 'Resolved',
};

const WINDOW_LABELS: Readonly<Record<BehavioralWindow, string>> = {
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
  '90d': 'Last 90 days',
};

const FEATURE_LABELS: Readonly<Record<string, string>> = {
  event_count_log1p: 'Event volume (log1p)',
  window_duration_hours: 'Window duration (hours)',
  events_per_hour_log1p: 'Events per hour (log1p)',
  baseline_velocity_ratio: 'Baseline velocity ratio',
  baseline_mad_zscore: 'Baseline MAD z-score',
  peer_velocity_ratio: 'Peer velocity ratio',
  has_baseline_history: 'Baseline history present',
  failure_ratio: 'Failure ratio',
  denied_ratio: 'Denied ratio',
  auth_failure_count_log1p: 'Auth failures (log1p)',
  distinct_actions_ratio: 'Distinct actions ratio',
  action_entropy: 'Action entropy',
  target_entropy: 'Target entropy',
  distinct_targets_log1p: 'Distinct targets (log1p)',
  distinct_networks_log1p: 'Distinct networks (log1p)',
  distinct_countries_log1p: 'Distinct countries (log1p)',
  distinct_asns_log1p: 'Distinct ASNs (log1p)',
  distinct_user_agents_log1p: 'Distinct user agents (log1p)',
  novel_country_ratio: 'Novel country ratio',
  novel_asn_ratio: 'Novel ASN ratio',
  novel_network_ratio: 'Novel network ratio',
  threat_list_hit_ratio: 'Threat list hit ratio',
  circadian_anomaly_score: 'Circadian anomaly score',
  off_hours_ratio: 'Off-hours ratio',
  inter_arrival_cv: 'Inter-arrival CV',
  beaconing_regularity: 'Beaconing regularity',
  burstiness_fano: 'Burstiness (Fano factor)',
  impossible_travel_score: 'Impossible travel score',
  markov_transition_surprise: 'Markov transition surprise',
  kill_chain_depth: 'Kill-chain depth',
  priv_action_ratio: 'Privileged action ratio',
  exfil_action_ratio: 'Exfiltration action ratio',
  persistence_action_ratio: 'Persistence action ratio',
  evasion_destructive_ratio: 'Evasion / destructive ratio',
  is_privileged_actor: 'Privileged actor weight',
  cross_actor_campaign_signal: 'Cross-actor campaign signal',
  fft_beaconing_power: 'Spectral beaconing power (FFT)',
  inter_arrival_entropy: 'Inter-arrival gap entropy',
  ewma_velocity_acceleration: 'EWMA velocity acceleration',
  session_ja3_ua_drift: 'Session JA3 / UA drift',
  waf_block_to_bypass_ratio: 'WAF block-to-bypass ratio',
  edr_runtime_alert_density: 'EDR runtime alert density',
  edr_priv_or_escape_signal: 'EDR privilege / escape signal',
  siem_ioc_hit_ratio: 'SIEM IOC hit ratio',
  siem_k8s_or_cloud_admin_ratio: 'SIEM K8s / cloud admin ratio',
  target_sensitivity_weighted_ratio: 'Target sensitivity ratio',
  peer_group_cosine_distance: 'Peer group cosine distance',
  dwell_time_persistence_score: 'Dwell-time persistence score',
};

/** Benign autoencoder validation MSE percentiles (Head B p99 and p99.9). */
export const AUTOENCODER_WARN_MSE = 0.35;
export const AUTOENCODER_OOD_MSE = 0.53;

/** Benign 24-dim latent Mahalanobis distance percentiles (v2.0.0 p99 and p99.9). */
export const MAHALANOBIS_WARN_DISTANCE = 7.24;
export const MAHALANOBIS_OOD_DISTANCE = 8.76;

/** Calibrated JSD epistemic uncertainty thresholds across 3 ensemble members. */
export const UNCERTAINTY_MEDIUM_THRESHOLD = 0.08;
export const UNCERTAINTY_HIGH_THRESHOLD = 0.25;

export interface ResidualDisplay {
  readonly label: string;
  readonly tone: Tone;
  readonly dot: boolean;
}

export interface UncertaintyDisplay {
  readonly band: UncertaintyBandClient;
  readonly label: string;
  readonly tone: Tone;
  readonly dot: boolean;
}

export interface SpectralBeaconDisplay {
  readonly periodSeconds: number;
  readonly snr: number | null;
  readonly periodLabel: string;
  readonly badgeText: string;
  readonly tone: Tone;
  readonly dot: boolean;
}

export interface AttributionBarItem {
  readonly item: BehavioralAttributionClient;
  readonly widthPct: number;
  readonly tone: Tone;
  readonly directionLabel: string;
  readonly signedText: string;
}

export function patternClassLabel(patternClass: BehavioralPatternClass): string {
  return PATTERN_CLASS_LABELS[patternClass];
}

export function formatPatternClassName(rawClass: string): string {
  if (rawClass in PATTERN_CLASS_LABELS) {
    return PATTERN_CLASS_LABELS[rawClass as BehavioralPatternClass];
  }
  return label(rawClass);
}

export function patternClassTone(patternClass: BehavioralPatternClass): Tone {
  switch (patternClass) {
    case 'benign_routine':
      return 'neutral';
    case 'impossible_travel_hijack':
    case 'privilege_escalation_chain':
    case 'data_exfiltration_staging':
    case 'persistence_backdoor_install':
    case 'defense_evasion_tamper':
    case 'supply_chain_deploy_abuse':
    case 'container_runtime_escape':
    case 'cloud_iam_control_plane_takeover':
      return 'stop';
    case 'credential_stuffing_spray':
    case 'lateral_token_abuse':
    case 'automated_scraping_beaconing':
    case 'webhook_replay_flood':
    case 'insider_slow_burn_drift':
    case 'waf_evasion_origin_probe':
    case 'ai_agent_mcp_abuse':
      return 'warn';
  }
}

export function insightStatusLabel(status: BehavioralInsightStatus): string {
  return INSIGHT_STATUS_LABELS[status];
}

export function insightStatusTone(status: BehavioralInsightStatus): Tone {
  switch (status) {
    case 'open':
      return 'warn';
    case 'promoted_to_case':
      return 'signal';
    case 'acknowledged':
    case 'dismissed':
      return 'neutral';
  }
}

export function campaignStatusLabel(status: BehavioralCampaignStatus): string {
  return CAMPAIGN_STATUS_LABELS[status];
}

export function campaignStatusTone(status: BehavioralCampaignStatus): Tone {
  switch (status) {
    case 'active':
      return 'stop';
    case 'monitoring':
      return 'warn';
    case 'resolved':
      return 'neutral';
  }
}

export function anomalyScoreTone(score: number): Tone {
  if (score >= 80) return 'stop';
  if (score >= 50) return 'warn';
  return 'neutral';
}

export function autoencoderResidualDisplay(error: number): ResidualDisplay {
  const safe = Number.isFinite(error) && error >= 0 ? error : 0;
  if (safe >= AUTOENCODER_OOD_MSE) {
    return { label: 'OOD anomaly', tone: 'stop', dot: true };
  }
  if (safe >= AUTOENCODER_WARN_MSE) {
    return { label: 'OOD anomaly (elevated)', tone: 'warn', dot: false };
  }
  return { label: 'In-distribution', tone: 'neutral', dot: false };
}

export function mahalanobisResidualDisplay(distance: number): ResidualDisplay {
  const safe = Number.isFinite(distance) && distance >= 0 ? distance : 0;
  if (safe >= MAHALANOBIS_OOD_DISTANCE) {
    return { label: 'Latent OOD', tone: 'stop', dot: true };
  }
  if (safe >= MAHALANOBIS_WARN_DISTANCE) {
    return { label: 'Latent OOD (elevated)', tone: 'warn', dot: false };
  }
  return { label: 'Latent in-distribution', tone: 'neutral', dot: false };
}

export function uncertaintyDisplay(
  epistemicUncertainty?: number | null,
  uncertaintyBand?: UncertaintyBandClient | null
): UncertaintyDisplay | null {
  let resolvedBand: UncertaintyBandClient | null = uncertaintyBand ?? null;
  if (
    resolvedBand === null &&
    epistemicUncertainty !== undefined &&
    epistemicUncertainty !== null &&
    Number.isFinite(epistemicUncertainty)
  ) {
    if (epistemicUncertainty >= UNCERTAINTY_HIGH_THRESHOLD) {
      resolvedBand = 'high';
    } else if (epistemicUncertainty >= UNCERTAINTY_MEDIUM_THRESHOLD) {
      resolvedBand = 'medium';
    } else {
      resolvedBand = 'low';
    }
  }
  if (resolvedBand === null) return null;
  switch (resolvedBand) {
    case 'low':
      return { band: 'low', label: 'High agreement', tone: 'go', dot: false };
    case 'medium':
      return { band: 'medium', label: 'Moderate uncertainty', tone: 'warn', dot: false };
    case 'high':
      return {
        band: 'high',
        label: 'High uncertainty -- human review needed',
        tone: 'stop',
        dot: true,
      };
  }
}

export function formatSpectralPeriod(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '';
  if (seconds < 120) {
    return `~${String(Math.max(1, Math.round(seconds)))}s period`;
  }
  if (seconds < 7200) {
    return `~${String(Math.max(1, Math.round(seconds / 60)))}m period`;
  }
  return `~${(seconds / 3600).toFixed(1)}h period`;
}

export function extractSpectralBeacon(
  dominantPeriodSeconds?: number | null,
  spectralSnr?: number | null,
  baselineDeviationsJson?: string,
  beaconingScore = 0
): SpectralBeaconDisplay | null {
  let period: number | null =
    typeof dominantPeriodSeconds === 'number' &&
    Number.isFinite(dominantPeriodSeconds) &&
    dominantPeriodSeconds > 0
      ? dominantPeriodSeconds
      : null;
  let snr: number | null =
    typeof spectralSnr === 'number' && Number.isFinite(spectralSnr) && spectralSnr >= 0
      ? spectralSnr
      : null;

  if (period === null && baselineDeviationsJson) {
    try {
      const parsed: unknown = JSON.parse(baselineDeviationsJson);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const rec = parsed as Record<string, unknown>;
        if (
          typeof rec['dominant_period_seconds'] === 'number' &&
          Number.isFinite(rec['dominant_period_seconds']) &&
          rec['dominant_period_seconds'] > 0
        ) {
          period = rec['dominant_period_seconds'];
        }
        if (
          snr === null &&
          typeof rec['spectral_snr'] === 'number' &&
          Number.isFinite(rec['spectral_snr']) &&
          rec['spectral_snr'] >= 0
        ) {
          snr = rec['spectral_snr'];
        }
      }
    } catch {
      // Ignore non-JSON baseline deviations safely.
    }
  }

  if (period === null) return null;
  const periodLabel = formatSpectralPeriod(period);
  const snrText = snr !== null ? ` (SNR ${snr.toFixed(1)})` : '';
  const highSignal = (snr !== null && snr >= 5) || beaconingScore >= 0.5;
  return {
    periodSeconds: period,
    snr,
    periodLabel,
    badgeText: `Spectral beacon: ${periodLabel}${snrText}`,
    tone: highSignal ? 'warn' : 'neutral',
    dot: snr !== null && snr >= 8,
  };
}

export function calibrationPrecisionTone(precision: number | null, reviewedCount: number): Tone {
  if (reviewedCount <= 0 || precision === null || !Number.isFinite(precision)) return 'neutral';
  if (precision >= 0.8) return 'go';
  if (precision >= 0.5) return 'warn';
  return 'stop';
}

export function formatConfidencePct(ratio: number): string {
  const clamped = Number.isFinite(ratio) ? Math.max(0, Math.min(1, ratio)) : 0;
  const pct = Math.round(clamped * 1000) / 10;
  return Number.isInteger(pct) ? `${pct.toFixed(0)}%` : `${pct.toFixed(1)}%`;
}

export function formatMetricValue(value: number, digits = 4): string {
  const safe = Number.isFinite(value) ? value : 0;
  return safe.toFixed(digits);
}

export function formatFeatureName(feature: string): string {
  return FEATURE_LABELS[feature] ?? label(feature);
}

export function formatKillChainStage(stage: string): string {
  return label(stage.replaceAll('-', '_'));
}

export function attributionBarWidths(
  attributions: readonly BehavioralAttributionClient[]
): readonly AttributionBarItem[] {
  const topFive = attributions.slice(0, 5);
  const maxAbs = topFive.reduce(
    (best, entry) =>
      Math.max(best, Math.abs(Number.isFinite(entry.attribution) ? entry.attribution : 0)),
    0
  );
  return topFive.map((item) => {
    const raw = Number.isFinite(item.attribution) ? item.attribution : 0;
    const mag = Math.abs(raw);
    const widthPct = maxAbs > 0 ? Math.max(6, Math.min(100, Math.round((mag / maxAbs) * 100))) : 0;
    const tone: Tone =
      item.direction === 'risk_up' ? 'stop' : item.direction === 'risk_down' ? 'go' : 'neutral';
    const directionLabel =
      item.direction === 'risk_up'
        ? 'Risk up'
        : item.direction === 'risk_down'
          ? 'Risk down'
          : 'Neutral';
    const signedText = `${raw >= 0 ? '+' : ''}${raw.toFixed(3)}`;
    return { item, widthPct, tone, directionLabel, signedText };
  });
}

export function mapIdentityKindToBehavioralSubject(
  kind: IdentityKind
): BehavioralSubjectKind | null {
  switch (kind) {
    case 'user':
    case 'api_key':
    case 'share_link':
      return kind;
    case 'organisation':
      return null;
  }
}

/** Only administrators trigger on-demand behavioral window runs from the console. */
export function canRunBehavioralAnalysis(role: string): boolean {
  return role === 'admin';
}

/** View-only (read) users never see review or case-promotion buttons. */
export function canTriageBehavioralInsights(role: string): boolean {
  return role === 'admin' || role === 'member';
}

export function dedupeBehavioralInsights(
  lists: readonly (readonly BehavioralInsightViewClient[])[]
): BehavioralInsightViewClient[] {
  const byId = new Map<string, BehavioralInsightViewClient>();
  for (const list of lists) {
    for (const item of list) {
      const previous = byId.get(item.id);
      // A case's direct and subject reads can straddle a fresh analysis.
      if (
        !previous ||
        (item.updated_at &&
          (!previous.updated_at || Date.parse(item.updated_at) > Date.parse(previous.updated_at)))
      ) {
        byId.set(item.id, item);
      }
    }
  }
  return [...byId.values()].sort(
    (a, b) =>
      b.anomaly_score - a.anomaly_score ||
      Date.parse(b.last_seen_at) - Date.parse(a.last_seen_at) ||
      a.id.localeCompare(b.id)
  );
}

export interface UntrustedSummaryPair {
  readonly key: string;
  readonly value: UntrustedText;
}

/**
 * Parses a JSON-encoded untrusted object into labeled UntrustedText pairs so every rendered
 * value continues to flow strictly through <Text value={...} />.
 */
export function parseStructuredSummaryPairs(
  untrustedJsonText: string
): readonly UntrustedSummaryPair[] | null {
  try {
    const parsed: unknown = JSON.parse(untrustedJsonText);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    const entries = Object.entries(parsed as Record<string, unknown>);
    if (entries.length === 0) return [];
    const pairs: UntrustedSummaryPair[] = [];
    for (const [key, raw] of entries) {
      if (raw === null || raw === undefined) continue;
      if (Array.isArray(raw)) {
        if (raw.length === 0) continue;
        pairs.push({
          key: label(key),
          value: {
            untrusted: true,
            text: raw
              .map((entry) => (typeof entry === 'string' ? entry : JSON.stringify(entry)))
              .join(', '),
          },
        });
      } else if (typeof raw === 'string' || typeof raw === 'number' || typeof raw === 'boolean') {
        pairs.push({
          key: label(key),
          value: { untrusted: true, text: String(raw) },
        });
      } else {
        pairs.push({
          key: label(key),
          value: { untrusted: true, text: JSON.stringify(raw) },
        });
      }
    }
    return pairs;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 3. Shared Sub-Components
// ---------------------------------------------------------------------------

function AnomalyScoreMeter({ score }: { score: number }): ReactNode {
  const safe = Math.max(0, Math.min(100, Math.round(Number.isFinite(score) ? score : 0)));
  const tone = anomalyScoreTone(safe);
  return (
    <div className="min-w-0 space-y-1">
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
        <span className="font-medium text-muted">Anomaly score</span>
        <span className="font-mono font-semibold tabular-nums text-ink">{safe} / 100</span>
      </div>
      <div
        className="sla-bar"
        role="progressbar"
        aria-label="Anomaly score"
        aria-valuenow={safe}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuetext={`${safe} out of 100`}
      >
        <div className="sla-fill" data-tone={tone} style={{ width: `${safe}%` }} />
      </div>
    </div>
  );
}

function AttributionBars({
  attributions,
}: {
  attributions: readonly BehavioralAttributionClient[];
}): ReactNode {
  const bars = attributionBarWidths(attributions);
  if (bars.length === 0) {
    return <p className="text-xs text-muted">No feature attributions recorded for this window.</p>;
  }
  return (
    <div className="min-w-0 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted">
        <span className="inline-flex items-center gap-1.5">
          <span
            aria-hidden="true"
            className="inline-block h-2 w-2 rounded-full"
            style={{ background: 'var(--status-go)' }}
          />
          &lt;- Risk down
        </span>
        <span className="font-mono tabular-nums">0.000 baseline</span>
        <span className="inline-flex items-center gap-1.5">
          Risk up -&gt;
          <span
            aria-hidden="true"
            className="inline-block h-2 w-2 rounded-full"
            style={{ background: 'var(--status-stop)' }}
          />
        </span>
      </div>
      <ul className="space-y-2" aria-label="Top diverging feature attributions">
        {bars.map(({ item, widthPct, directionLabel, signedText }) => {
          const isRiskUp = item.direction === 'risk_up';
          const isRiskDown = item.direction === 'risk_down';
          const barColor = isRiskDown
            ? 'var(--status-go)'
            : isRiskUp
              ? widthPct >= 60
                ? 'var(--status-stop)'
                : 'var(--status-warn)'
              : 'var(--ink-fg-3)';
          return (
            <li key={item.feature} className="min-w-0 space-y-1 text-xs">
              <div className="grid grid-cols-1 gap-1 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-baseline">
                <span className="min-w-0 font-medium text-ink [overflow-wrap:anywhere]">
                  {formatFeatureName(item.feature)}{' '}
                  <span className="font-mono text-muted">({formatMetricValue(item.value, 2)})</span>
                </span>
                <span className="font-mono tabular-nums" style={{ color: barColor }}>
                  {directionLabel} {signedText}
                </span>
              </div>
              <div
                role="img"
                aria-label={`${formatFeatureName(item.feature)} attribution: ${directionLabel} ${signedText} (${String(widthPct)}% of peak driver)`}
                className="grid h-2.5 w-full grid-cols-[minmax(0,1fr)_1px_minmax(0,1fr)] items-center overflow-hidden rounded-full"
                style={{ background: 'var(--ink-3)' }}
              >
                <div className="flex h-full min-w-0 justify-end">
                  {isRiskDown ? (
                    <div
                      className="h-full rounded-l-full"
                      style={{ width: `${String(widthPct)}%`, background: 'var(--status-go)' }}
                    />
                  ) : null}
                </div>
                <div className="h-full w-px" style={{ background: 'var(--ink-4)' }} />
                <div className="flex h-full min-w-0 justify-start">
                  {isRiskUp ? (
                    <div
                      className="h-full rounded-r-full"
                      style={{ width: `${String(widthPct)}%`, background: barColor }}
                    />
                  ) : !isRiskDown ? (
                    <div className="h-full w-1" style={{ background: 'var(--ink-fg-3)' }} />
                  ) : null}
                </div>
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function CounterfactualsCard({
  counterfactuals,
}: {
  counterfactuals: readonly BehavioralCounterfactualClient[] | undefined;
}): ReactNode {
  const top = (counterfactuals ?? []).slice(0, 3);
  if (top.length === 0) return null;
  return (
    <div
      role="region"
      aria-label="What would normalize this score"
      className="ph-no-capture space-y-2 rounded-[var(--radius-control)] border border-line bg-page p-3 text-xs"
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <Lightbulb size={14} aria-hidden="true" />
          <p className="font-semibold text-ink">What would normalize this?</p>
        </div>
        <StatusPill tone="neutral">Top {top.length} counterfactuals</StatusPill>
      </div>
      <ol className="space-y-2" aria-label="Counterfactual normalization levers">
        {top.map((cf, index) => {
          const roundedProjected = Math.max(0, Math.min(100, Math.round(cf.projected_score)));
          const roundedDelta = Math.round(cf.score_delta);
          const deltaLabel = `${roundedDelta > 0 ? '+' : ''}${String(roundedDelta)} pts`;
          const improves = cf.score_delta < 0;
          return (
            <li
              key={`${cf.feature}-${String(index)}`}
              className="min-w-0 space-y-1 rounded-[var(--radius-sm)] border border-line bg-sunken px-2.5 py-2"
            >
              <div className={bar + ' justify-between'}>
                <span className="min-w-0 font-medium text-ink [overflow-wrap:anywhere]">
                  {formatFeatureName(cf.feature)}{' '}
                  <span className="font-mono tabular-nums text-muted">
                    ({formatMetricValue(cf.current_value, 2)} -&gt;{' '}
                    {formatMetricValue(cf.target_value, 2)})
                  </span>
                </span>
                <div className={bar}>
                  <span className="font-mono tabular-nums text-muted">
                    Projected {roundedProjected} / 100
                  </span>
                  <StatusPill tone={improves ? 'go' : 'neutral'}>{deltaLabel}</StatusPill>
                </div>
              </div>
              <p className="text-muted [overflow-wrap:anywhere]">
                <Text value={cf.summary} />
              </p>
            </li>
          );
        })}
      </ol>
    </div>
  );
}

function FeedbackCalibrationStrip({
  calibration,
}: {
  calibration: BehaviorFeedbackCalibration;
}): ReactNode {
  const confirmedCount = calibration.promoted_count + calibration.acknowledged_count;
  const precisionTone = calibrationPrecisionTone(
    calibration.empirical_precision,
    calibration.reviewed_count
  );
  const precisionText =
    calibration.reviewed_count === 0 || calibration.empirical_precision === null
      ? 'Precision: Not run'
      : `Empirical precision ${formatConfidencePct(calibration.empirical_precision)}`;

  return (
    <div
      role="region"
      aria-label="Operator feedback calibration health"
      className="ph-no-capture space-y-2 rounded-[var(--radius-control)] border border-line bg-page px-3 py-2.5 text-xs"
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <Scales size={14} aria-hidden="true" />
          <span className="tag-type text-muted">Operator feedback calibration</span>
          <StatusPill tone={precisionTone} dot={precisionTone === 'stop'}>
            {precisionText}
          </StatusPill>
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono tabular-nums text-muted">
          <span>
            Reviewed <strong className="text-ink">{calibration.reviewed_count}</strong>
          </span>
          <span>
            Confirmed <strong className="text-ink">{confirmedCount}</strong> (
            {calibration.promoted_count} promoted, {calibration.acknowledged_count} ack)
          </span>
          <span>
            Dismissed <strong className="text-ink">{calibration.dismissed_count}</strong>
          </span>
        </div>
      </div>

      {calibration.by_class.length > 0 ? (
        <details className="rounded-[var(--radius-sm)] border border-line bg-sunken px-2.5 py-1.5">
          <summary className="cursor-pointer font-medium text-ink">
            Per-class calibration breakdown ({calibration.by_class.length})
          </summary>
          <ul className="mt-2 grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
            {calibration.by_class.map((entry) => {
              const clsTone = calibrationPrecisionTone(entry.precision, entry.reviewed);
              return (
                <li
                  key={entry.pattern_class}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-line bg-page px-2 py-1"
                >
                  <span className="min-w-0 font-medium text-ink [overflow-wrap:anywhere]">
                    {formatPatternClassName(entry.pattern_class)}
                  </span>
                  <span className="inline-flex items-center gap-1.5 font-mono tabular-nums text-muted">
                    <span>
                      {entry.confirmed}/{entry.reviewed}
                    </span>
                    <StatusPill tone={clsTone}>
                      {entry.reviewed === 0 || entry.precision === null
                        ? 'Not run'
                        : formatConfidencePct(entry.precision)}
                    </StatusPill>
                  </span>
                </li>
              );
            })}
          </ul>
        </details>
      ) : null}
    </div>
  );
}

function StructuredUntrustedDetails({
  value,
  emptyText,
}: {
  value: UntrustedText;
  emptyText: string;
}): ReactNode {
  const pairs = parseStructuredSummaryPairs(value.text);
  if (pairs === null) {
    return (
      <p className="font-mono text-xs text-ink [overflow-wrap:anywhere]">
        <Text value={value} />
      </p>
    );
  }
  if (pairs.length === 0) {
    return <p className="text-xs text-muted">{emptyText}</p>;
  }
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
      {pairs.map((pair) => (
        <div key={pair.key} className="min-w-0">
          <dt className="text-muted">{pair.key}</dt>
          <dd className="font-mono text-ink [overflow-wrap:anywhere]">
            <Text value={pair.value} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

/** Older servers do not yet return updated_at. Invalidate their evidence on visible changes. */
export function insightEvidenceKey(insight: BehavioralInsightViewClient): string {
  const revision = insight.updated_at
    ? Date.parse(insight.updated_at)
    : [
        insight.last_seen_at,
        insight.reviewed_at,
        insight.status,
        insight.pattern_class,
        insight.severity,
      ].join(':');
  return `behavior-insight-detail:${insight.id}:${revision}`;
}

function InsightEvidenceDisclosure({
  insight,
  onRefresh,
}: {
  insight: BehavioralInsightViewClient;
  onRefresh: () => void;
}): ReactNode {
  const { api, analytics } = useApp();
  const [open, setOpen] = useState(false);
  const key = insightEvidenceKey(insight);
  const detailLoad = useLoad(
    () => api.call('behavior.insight_get', { id: insight.id }, behavioralInsightDetailClientSchema),
    key,
    { enabled: open }
  );

  return (
    <details
      className="rounded-[var(--radius-control)] border border-line bg-page px-3 py-2 text-xs"
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary className="flex cursor-pointer list-none items-center gap-1.5 font-medium text-ink [&::-webkit-details-marker]:hidden">
        <CaretRight size={14} aria-hidden="true" />
        Evidence payload
      </summary>
      <div className="mt-2 space-y-2">
        {detailLoad.error ? (
          isCapabilityNotWired(detailLoad.error) ? (
            <p className="text-muted">Detailed evidence lookup is not enabled on this server.</p>
          ) : (
            <ErrorNotice
              code={detailLoad.error}
              surface="page"
              capability="behavior.insight_get"
              analytics={analytics}
            />
          )
        ) : detailLoad.loading || !detailLoad.data ? (
          <p role="status" className="text-muted">
            Loading evidence...
          </p>
        ) : insightEvidenceKey(detailLoad.data) !== key ? (
          <div role="alert" className="v2-callout" data-tone="warn">
            <p>This insight changed. Refresh the insight to see the latest evidence.</p>
            <Button variant="secondary" onClick={() => onRefresh()}>
              Refresh insight
            </Button>
          </div>
        ) : (
          <>
            <p className="font-mono text-muted">
              Supporting events: {detailLoad.data.event_ids.length}
            </p>
            <pre tabIndex={0} className="parity-pre ph-no-capture">
              <Text value={detailLoad.data.evidence} />
            </pre>
          </>
        )}
      </div>
    </details>
  );
}

type InsightAction = 'acknowledge' | 'dismiss' | 'reopen' | 'promote';

type InsightMutationCapability = 'behavior.insight_review' | 'behavior.insight_promote';

/**
 * Classifies an insight review/promotion error and triggers a reload on 409 conflict
 * so stale status or case links refresh immediately while preserving error display.
 */
export function handleInsightMutationError(
  caught: unknown,
  capability: InsightMutationCapability,
  onUpdated?: () => void
): { code: string; capability: InsightMutationCapability } {
  const code = errorCodeOf(caught);
  if (code === 'conflict') {
    onUpdated?.();
  }
  return { code, capability };
}

type InsightReviewStatus = 'open' | 'acknowledged' | 'dismissed';

export function insightPromoteInput(
  insight: Pick<BehavioralInsightViewClient, 'id' | 'updated_at'>
) {
  return {
    id: insight.id,
    ...(insight.updated_at ? { expected_updated_at: insight.updated_at } : {}),
  };
}

/** Servers that omit updated_at reject both review guards as unknown fields. */
export function insightReviewInput(
  insight: Pick<BehavioralInsightViewClient, 'id' | 'pattern_class' | 'updated_at'>,
  status: InsightReviewStatus
) {
  if (!insight.updated_at) return { id: insight.id, status };
  return { ...insightPromoteInput(insight), status, pattern_class: insight.pattern_class };
}

export function InsightConflictNotice({ title }: { title?: UntrustedText }): ReactNode {
  return (
    <div role="alert" className="v2-callout ph-no-capture" data-tone="warn">
      <p>
        This insight changed. Your action was not applied. Check the latest evidence before trying
        again.
      </p>
      {title ? (
        <p className="text-xs text-muted">
          <Text value={title} />
        </p>
      ) : null}
    </div>
  );
}

type ChangedInsight = Pick<BehavioralInsightViewClient, 'id' | 'title'>;
interface InsightUpdates {
  onUpdated: (changed?: ChangedInsight) => void;
  conflictId: string | undefined;
}

/** Keep the alert beside the action, or above results if a reload filters out the changed row. */
function useInsightUpdates(onReload: () => void, items: readonly BehavioralInsightViewClient[]) {
  const [conflict, setConflict] = useState<ChangedInsight | null>(null);
  function onUpdated(changed?: ChangedInsight) {
    setConflict(changed ?? null);
    onReload();
  }
  const notice =
    conflict && !items.some((item) => item.id === conflict.id) ? (
      <InsightConflictNotice title={conflict.title} />
    ) : null;
  return { notice, updates: { onUpdated, conflictId: conflict?.id } };
}

function BehavioralInsightCard({
  insight,
  headingLevel = 4,
  canTriage,
  showActions = true,
  matchBadge,
  updates: { onUpdated, conflictId },
}: {
  insight: BehavioralInsightViewClient;
  headingLevel?: 3 | 4;
  canTriage: boolean;
  showActions?: boolean;
  matchBadge?: string;
  updates: InsightUpdates;
}): ReactNode {
  const { api, analytics } = useApp();
  const [busy, setBusy] = useState<InsightAction | null>(null);
  const [error, setError] = useState<{ code: string; capability: string } | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [promotedCaseId, setPromotedCaseId] = useState<string | null>(null);

  const residual = autoencoderResidualDisplay(insight.autoencoder_error);
  const mahalanobis =
    insight.mahalanobis_distance !== undefined && insight.mahalanobis_distance !== null
      ? mahalanobisResidualDisplay(insight.mahalanobis_distance)
      : null;
  const uncertainty = uncertaintyDisplay(insight.epistemic_uncertainty, insight.uncertainty_band);
  const spectral = extractSpectralBeacon(
    insight.dominant_period_seconds,
    insight.spectral_snr,
    undefined,
    insight.beaconing_score
  );
  const linkedCaseId = promotedCaseId ?? insight.case_id;
  const Heading = headingLevel === 3 ? 'h3' : 'h4';

  function mutationFailed(caught: unknown, capability: InsightMutationCapability) {
    const failure = handleInsightMutationError(caught, capability, () =>
      onUpdated({ id: insight.id, title: insight.title })
    );
    if (failure.code !== 'conflict') setError(failure);
  }

  async function review(nextStatus: InsightReviewStatus, kind: InsightAction) {
    if (busy !== null) return;
    setBusy(kind);
    setError(null);
    setStatusMessage(null);
    try {
      const updated = await api.call(
        'behavior.insight_review',
        insightReviewInput(insight, nextStatus),
        behaviorInsightReviewClientSchema
      );
      setStatusMessage(`Insight marked ${insightStatusLabel(updated.status).toLowerCase()}.`);
      onUpdated();
    } catch (caught) {
      mutationFailed(caught, 'behavior.insight_review');
    } finally {
      setBusy(null);
    }
  }

  async function promote() {
    if (busy !== null) return;
    setBusy('promote');
    setError(null);
    setStatusMessage(null);
    try {
      const promoted = await api.call(
        'behavior.insight_promote',
        insightPromoteInput(insight),
        behaviorInsightPromoteClientSchema
      );
      setPromotedCaseId(promoted.case_id);
      setStatusMessage(`Promoted to case ${shortId(promoted.case_id)}.`);
      onUpdated();
    } catch (caught) {
      mutationFailed(caught, 'behavior.insight_promote');
    } finally {
      setBusy(null);
    }
  }

  return (
    <li className="ph-no-capture min-w-0 space-y-3 rounded-[var(--radius-control)] border border-line bg-sunken p-3.5 text-sm [overflow-wrap:anywhere]">
      <div className={bar + ' justify-between'}>
        <Heading className="min-w-0 text-sm font-semibold text-ink">
          <Text value={insight.title} />
        </Heading>
        <div className={bar}>
          <Mark value={insight.severity} />
          <StatusPill tone={insightStatusTone(insight.status)}>
            {insightStatusLabel(insight.status)}
          </StatusPill>
          <StatusPill tone={patternClassTone(insight.pattern_class)}>
            {patternClassLabel(insight.pattern_class)}
          </StatusPill>
          {matchBadge ? <StatusPill tone="neutral">{matchBadge}</StatusPill> : null}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
        <span className="min-w-0">
          {label(insight.subject_kind)}:{' '}
          <code className="font-mono text-ink">
            <Text value={insight.subject_id} />
          </code>
        </span>
        <span className="font-mono">Source: {insight.source}</span>
        <span>
          Seen <time dateTime={insight.first_seen_at}>{formatTime(insight.first_seen_at)}</time> to{' '}
          <time dateTime={insight.last_seen_at}>{formatTime(insight.last_seen_at)}</time>
        </span>
        <span className="font-mono">{insight.model_version}</span>
      </div>

      <p className="text-sm text-muted">
        <Text value={insight.summary} />
      </p>

      <div className="grid grid-cols-1 gap-3 rounded-[var(--radius-control)] border border-line bg-page p-3 md:grid-cols-2">
        <div className="min-w-0 space-y-2">
          <AnomalyScoreMeter score={insight.anomaly_score} />
          <div className={bar}>
            <StatusPill tone="neutral">
              Confidence {formatConfidencePct(insight.ml_confidence)}
            </StatusPill>
            {uncertainty ? (
              <span className="parity-pill parity-pill-wrap" data-tone={uncertainty.tone}>
                {uncertainty.dot ? <span className="parity-dot" aria-hidden="true" /> : null}
                {uncertainty.label}
                {insight.epistemic_uncertainty !== undefined &&
                insight.epistemic_uncertainty !== null
                  ? ` (JSD ${formatMetricValue(insight.epistemic_uncertainty, 3)})`
                  : ''}
              </span>
            ) : null}
          </div>
          <div className={bar + ' text-xs'}>
            <span className="parity-pill parity-pill-wrap" data-tone={residual.tone}>
              {residual.dot ? <span className="parity-dot" aria-hidden="true" /> : null}
              {residual.label} (MSE {formatMetricValue(insight.autoencoder_error, 3)})
            </span>
            {mahalanobis &&
            insight.mahalanobis_distance !== undefined &&
            insight.mahalanobis_distance !== null ? (
              <span className="parity-pill parity-pill-wrap" data-tone={mahalanobis.tone}>
                {mahalanobis.dot ? <span className="parity-dot" aria-hidden="true" /> : null}
                {mahalanobis.label} (Mahalanobis{' '}
                {formatMetricValue(insight.mahalanobis_distance, 2)})
              </span>
            ) : null}
          </div>
          <div className={bar + ' text-xs'}>
            <StatusPill tone={insight.markov_surprise >= 0.5 ? 'warn' : 'neutral'}>
              Markov surprise {formatConfidencePct(insight.markov_surprise)}
            </StatusPill>
            <StatusPill tone={insight.beaconing_score >= 0.5 ? 'warn' : 'neutral'}>
              Beaconing {formatConfidencePct(insight.beaconing_score)}
            </StatusPill>
            {spectral ? (
              <span className="parity-pill parity-pill-wrap" data-tone={spectral.tone}>
                {spectral.dot ? <span className="parity-dot" aria-hidden="true" /> : null}
                <Waveform size={12} aria-hidden="true" />
                {spectral.badgeText}
              </span>
            ) : null}
          </div>
        </div>

        <div className="min-w-0 space-y-1.5">
          <p className="tag-type text-muted">Top feature attributions</p>
          <AttributionBars attributions={insight.feature_attributions} />
        </div>
      </div>

      <CounterfactualsCard counterfactuals={insight.counterfactuals} />

      {insight.kill_chain_stages.length > 0 || insight.mitre_techniques.length > 0 ? (
        <div className="flex flex-col gap-2 text-xs">
          {insight.kill_chain_stages.length > 0 ? (
            <div className={bar}>
              <span className="tag-type text-muted">Kill chain</span>
              <span className="flex flex-wrap items-center gap-1">
                {insight.kill_chain_stages.map((stage, index) => (
                  <span key={`${stage}-${index}`} className="inline-flex items-center gap-1">
                    {index > 0 ? (
                      <span className="path-arrow" aria-hidden="true">
                        -&gt;
                      </span>
                    ) : null}
                    <span className="rounded-[var(--radius-sm)] border border-line bg-page px-1.5 py-0.5 font-mono text-ink">
                      {formatKillChainStage(stage)}
                    </span>
                  </span>
                ))}
              </span>
            </div>
          ) : null}
          {insight.mitre_techniques.length > 0 ? (
            <div className={bar}>
              <span className="tag-type text-muted">MITRE ATT&amp;CK</span>
              {insight.mitre_techniques.map((tech) => (
                <span
                  key={tech}
                  className="rounded-[var(--radius-sm)] border border-line bg-page px-1.5 py-0.5 font-mono text-ink"
                >
                  {tech}
                </span>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}

      {insight.review_note ? (
        <div className="space-y-1 rounded-[var(--radius-control)] border border-line bg-page px-3 py-2 text-xs">
          <p className="font-medium text-muted">
            Review note
            {insight.reviewed_at ? ` (${formatTime(insight.reviewed_at)})` : ''}
          </p>
          <p className="whitespace-pre-wrap text-ink [overflow-wrap:anywhere]">
            <Text value={insight.review_note} />
          </p>
        </div>
      ) : null}

      {linkedCaseId ? (
        <div className={bar + ' text-xs'}>
          <StatusPill tone="signal">Linked case</StatusPill>
          <Link
            to={`/cases/${linkedCaseId}`}
            className={actionLink + ' inline-flex items-center gap-1'}
          >
            Open case {shortId(linkedCaseId)}
            <ArrowUpRight size={14} aria-hidden="true" />
          </Link>
        </div>
      ) : null}

      <InsightEvidenceDisclosure insight={insight} onRefresh={onUpdated} />

      {showActions ? (
        canTriage ? (
          <div className="space-y-2 border-t border-line pt-2.5">
            <div className={bar}>
              {insight.status !== 'acknowledged' && insight.status !== 'promoted_to_case' ? (
                <Button
                  variant="secondary"
                  busy={busy === 'acknowledge'}
                  busyLabel="Acknowledging..."
                  disabled={busy !== null}
                  onClick={() => void review('acknowledged', 'acknowledge')}
                >
                  Acknowledge
                </Button>
              ) : null}
              {insight.status !== 'dismissed' && insight.status !== 'promoted_to_case' ? (
                <Button
                  variant="secondary"
                  busy={busy === 'dismiss'}
                  busyLabel="Dismissing..."
                  disabled={busy !== null}
                  onClick={() => void review('dismissed', 'dismiss')}
                >
                  Dismiss
                </Button>
              ) : null}
              {insight.status === 'acknowledged' || insight.status === 'dismissed' ? (
                <Button
                  variant="quiet"
                  busy={busy === 'reopen'}
                  busyLabel="Reopening..."
                  disabled={busy !== null}
                  onClick={() => void review('open', 'reopen')}
                >
                  Reopen
                </Button>
              ) : null}
              {linkedCaseId === null && insight.status !== 'promoted_to_case' ? (
                <Button
                  variant="secondary"
                  busy={busy === 'promote'}
                  busyLabel="Promoting..."
                  disabled={busy !== null}
                  onClick={() => void promote()}
                >
                  Promote to case
                </Button>
              ) : null}
            </div>
            {error ? (
              <ErrorNotice
                code={error.code}
                surface="form"
                capability={error.capability}
                analytics={analytics}
              />
            ) : conflictId === insight.id ? (
              <InsightConflictNotice />
            ) : statusMessage ? (
              <p role="status" className="text-xs text-success">
                {statusMessage}
              </p>
            ) : null}
          </div>
        ) : (
          <p className="border-t border-line pt-2 text-xs text-muted">
            View-only access. Triage permissions are required to review or promote insights.
          </p>
        )
      ) : null}
    </li>
  );
}

// ---------------------------------------------------------------------------
// 4. Detections Screen Panel: <BehavioralIntelligencePanel />
// ---------------------------------------------------------------------------

export interface BehavioralIntelligenceViewProps {
  modelInfo: BehaviorModelInfoClient | null;
  modelLoading: boolean;
  modelError: string | null;
  insights: BehaviorInsightsListClient | null;
  insightsLoading: boolean;
  insightsError: string | null;
  campaigns: readonly BehavioralCampaignViewClient[];
  campaignsLoading: boolean;
  campaignsError: string | null;
  role: string;
  statusFilter: string;
  patternFilter: string;
  analyzeWindow: BehavioralWindow;
  analyzing: boolean;
  analyzeError: string | null;
  analyzeMessage: string | null;
  onStatusFilterChange: (next: string) => void;
  onPatternFilterChange: (next: string) => void;
  onClearFilters: () => void;
  onAnalyzeWindowChange: (next: BehavioralWindow) => void;
  onRunAnalysis: () => void;
  onReload: () => void;
  onRetryCampaigns: () => void;
  onRetryInsights: () => void;
}

export function BehavioralIntelligenceView({
  modelInfo,
  modelLoading,
  modelError,
  insights,
  insightsLoading,
  insightsError,
  campaigns,
  campaignsLoading,
  campaignsError,
  role,
  statusFilter,
  patternFilter,
  analyzeWindow,
  analyzing,
  analyzeError,
  analyzeMessage,
  onStatusFilterChange,
  onPatternFilterChange,
  onClearFilters,
  onAnalyzeWindowChange,
  onRunAnalysis,
  onReload,
  onRetryCampaigns,
  onRetryInsights,
}: BehavioralIntelligenceViewProps): ReactNode {
  const { analytics } = useApp();
  const headingId = useId();
  const windowId = useId();
  const statusId = useId();
  const patternId = useId();
  const statusSelect = useRef<HTMLSelectElement>(null);

  const canAnalyze = canRunBehavioralAnalysis(role);
  const canTriage = canTriageBehavioralInsights(role);
  const notWired =
    isCapabilityNotWired(modelError) &&
    isCapabilityNotWired(insightsError) &&
    isCapabilityNotWired(campaignsError);

  const activeCampaigns = campaigns.filter((c) => c.status === 'active').length;
  const campaignsReady = campaignsError === null && (!campaignsLoading || campaigns.length > 0);
  const insightsReady = insightsError === null && insights !== null;
  const hasFilters = statusFilter !== '' || patternFilter !== '';
  const items = insights?.items ?? [];
  const { notice, updates } = useInsightUpdates(onReload, items);

  return (
    <section
      aria-labelledby={headingId}
      className="parity-panel ph-no-capture min-w-0 [overflow-wrap:anywhere]"
    >
      <div className="parity-panel-head">
        <div className={bar}>
          <Gauge size={18} aria-hidden="true" />
          <h2 id={headingId} className="text-base font-semibold text-ink">
            Behavioral intelligence
          </h2>
          {modelInfo ? (
            <>
              <span className="parity-pill parity-pill-wrap" data-tone="signal">
                Local deterministic ML ($0.00, zero egress)
              </span>
              <code className="font-mono text-xs text-muted">{modelInfo.model_version}</code>
            </>
          ) : modelLoading ? (
            <StatusPill tone="neutral">Loading model</StatusPill>
          ) : (
            <StatusPill tone="neutral">Not run</StatusPill>
          )}
        </div>

        {canAnalyze && !notWired ? (
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-0">
              <Field label="Analysis window" htmlFor={windowId}>
                <select
                  id={windowId}
                  className={INPUT}
                  value={analyzeWindow}
                  disabled={analyzing}
                  onChange={(event) => {
                    const next = BEHAVIORAL_WINDOWS.find((w) => w === event.target.value);
                    if (next) onAnalyzeWindowChange(next);
                  }}
                >
                  {BEHAVIORAL_WINDOWS.map((w) => (
                    <option key={w} value={w}>
                      {WINDOW_LABELS[w]} ({w})
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <Button
              variant="secondary"
              busy={analyzing}
              busyLabel="Analyzing..."
              onClick={onRunAnalysis}
            >
              <Play size={15} aria-hidden="true" />
              Analyze window
            </Button>
          </div>
        ) : null}
      </div>

      {!canAnalyze && !notWired ? (
        <p className="text-xs text-muted">
          Only administrators can trigger on-demand behavioral window analysis.
        </p>
      ) : null}

      {analyzeError ? (
        <ErrorNotice
          code={analyzeError}
          surface="form"
          capability="behavior.analyze"
          analytics={analytics}
        />
      ) : analyzeMessage ? (
        <p role="status" className="text-xs text-success">
          {analyzeMessage}
        </p>
      ) : null}

      {notWired ? (
        <div className="v2-callout" data-tone="neutral" role="status">
          <div className={bar}>
            <StatusPill tone="neutral">Not run</StatusPill>
            <span>
              Behavioral intelligence capabilities are not enabled on this API instance. Rule-based
              detections above remain active.
            </span>
          </div>
        </div>
      ) : (
        <>
          {modelInfo ? (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2 rounded-[var(--radius-control)] border border-line bg-page px-3 py-2 text-xs">
                <span className="tag-type text-muted">Model metrics</span>
                <StatusPill tone="neutral">
                  Macro-F1 {formatMetricValue(modelInfo.metrics.macro_f1, 4)}
                </StatusPill>
                <StatusPill tone="neutral">
                  ECE {formatMetricValue(modelInfo.metrics.calibration_ece, 5)}
                </StatusPill>
                <StatusPill tone="neutral">
                  Benign FPR {formatConfidencePct(modelInfo.metrics.hard_negative_fpr)}
                </StatusPill>
                <StatusPill tone="neutral">
                  OOD AUROC {formatMetricValue(modelInfo.metrics.ood_auroc, 4)}
                </StatusPill>
                {modelInfo.metrics.mahalanobis_auroc !== undefined ? (
                  <StatusPill tone="neutral">
                    Mahalanobis AUROC {formatMetricValue(modelInfo.metrics.mahalanobis_auroc, 4)}
                  </StatusPill>
                ) : null}
                <span className="font-mono text-muted">
                  {modelInfo.feature_count} features / {modelInfo.pattern_classes.length} classes
                  {modelInfo.ensemble_members
                    ? ` / ${String(modelInfo.ensemble_members)}-member ensemble`
                    : ''}
                </span>
              </div>
              {modelInfo.feedback_calibration ? (
                <FeedbackCalibrationStrip calibration={modelInfo.feedback_calibration} />
              ) : null}
            </div>
          ) : modelError && !isCapabilityNotWired(modelError) ? (
            <ErrorNotice
              code={modelError}
              surface="page"
              capability="behavior.model_info"
              analytics={analytics}
            />
          ) : null}

          <KpiStrip
            label="Behavioral intelligence summary"
            items={[
              {
                term: 'Open insights',
                ...kpi(
                  insightsReady,
                  insights?.open_count,
                  insights && insights.open_count > 0 ? 'warn' : 'neutral'
                ),
              },
              {
                term: 'High / critical',
                ...kpi(
                  insightsReady,
                  insights?.high_or_critical_count,
                  insights && insights.high_or_critical_count > 0 ? 'stop' : 'neutral'
                ),
              },
              {
                term: 'Active campaigns shown',
                ...kpi(campaignsReady, activeCampaigns, activeCampaigns > 0 ? 'stop' : 'neutral'),
              },
              {
                term: 'Model latency',
                value: '< 1 ms local',
              },
            ]}
          />

          <div className="space-y-3">
            <div className="parity-panel-head">
              <h3 className="inline-flex items-center gap-2 text-sm font-semibold text-ink">
                <ChartBar size={16} aria-hidden="true" />
                Behavioral insights{insightsReady ? ` (${insights.total})` : ''}
              </h3>
            </div>

            <div className="parity-filters">
              <div className="parity-field">
                <Field label="Insight status" htmlFor={statusId}>
                  <select
                    id={statusId}
                    ref={statusSelect}
                    className={INPUT}
                    value={statusFilter}
                    onChange={(event) => onStatusFilterChange(event.target.value)}
                  >
                    <option value="">All statuses</option>
                    {BEHAVIORAL_INSIGHT_STATUSES.map((status) => (
                      <option key={status} value={status}>
                        {insightStatusLabel(status)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Pattern class" htmlFor={patternId}>
                  <select
                    id={patternId}
                    className={INPUT}
                    value={patternFilter}
                    onChange={(event) => onPatternFilterChange(event.target.value)}
                  >
                    <option value="">All pattern classes</option>
                    {BEHAVIORAL_PATTERN_CLASSES.map((pattern) => (
                      <option key={pattern} value={pattern}>
                        {patternClassLabel(pattern)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              {hasFilters ? (
                <Button
                  variant="quiet"
                  onClick={() => {
                    onClearFilters();
                    statusSelect.current?.focus();
                  }}
                >
                  Clear filters
                </Button>
              ) : null}
            </div>

            {notice}
            {isCapabilityNotWired(insightsError) ? (
              <p role="status" className="text-sm text-muted">
                Behavioral insights are not enabled on this server.
              </p>
            ) : insightsError ? (
              <div className="space-y-2">
                <ErrorNotice
                  code={insightsError}
                  surface="page"
                  capability="behavior.insights_list"
                  analytics={analytics}
                />
                <Button variant="secondary" onClick={onRetryInsights}>
                  Retry insights
                </Button>
              </div>
            ) : insightsLoading && !insights ? (
              <p role="status" className="text-sm text-muted">
                Loading behavioral insights...
              </p>
            ) : items.length === 0 ? (
              <div className="v2-callout" data-tone="neutral" role="status">
                <div className={bar}>
                  <StatusPill tone="neutral">
                    {hasFilters ? 'No matches' : 'None recorded'}
                  </StatusPill>
                  <span>
                    {hasFilters
                      ? 'No behavioral insights match these filters. Clear filters to view all insights.'
                      : `No behavioral insights recorded yet. The worker schedules an hourly analysis when the last 24 hours contain activity.${canAnalyze ? ' Choose Analyze window above to run an analysis now.' : ''}`}
                  </span>
                </div>
              </div>
            ) : (
              <ul className="space-y-3" aria-label="Behavioral insights">
                {items.map((insight) => (
                  <BehavioralInsightCard
                    key={insight.id}
                    insight={insight}
                    headingLevel={4}
                    canTriage={canTriage}
                    updates={updates}
                  />
                ))}
              </ul>
            )}
          </div>

          <div className="space-y-3 border-t border-line pt-4">
            <h3 className="inline-flex items-center gap-2 text-sm font-semibold text-ink">
              <UsersThree size={16} aria-hidden="true" />
              Coordinated campaigns{campaignsReady ? ` (${campaigns.length} shown)` : ''}
            </h3>

            {isCapabilityNotWired(campaignsError) ? (
              <p role="status" className="text-sm text-muted">
                Coordinated campaigns are not enabled on this server.
              </p>
            ) : campaignsError ? (
              <div className="space-y-2">
                <ErrorNotice
                  code={campaignsError}
                  surface="page"
                  capability="behavior.campaigns_list"
                  analytics={analytics}
                />
                <Button variant="secondary" onClick={onRetryCampaigns}>
                  Retry campaigns
                </Button>
              </div>
            ) : campaignsLoading && campaigns.length === 0 ? (
              <p role="status" className="text-sm text-muted">
                Loading coordinated campaigns...
              </p>
            ) : campaigns.length === 0 ? (
              <p className="text-sm text-muted">No coordinated multi-actor campaigns detected.</p>
            ) : (
              <ul className="space-y-3" aria-label="Coordinated behavioral campaigns">
                {campaigns.map((campaign) => (
                  <li
                    key={campaign.id}
                    className="ph-no-capture min-w-0 space-y-2.5 rounded-[var(--radius-control)] border border-line bg-sunken p-3.5 text-sm [overflow-wrap:anywhere]"
                  >
                    <div className={bar + ' justify-between'}>
                      <h4 className="min-w-0 text-sm font-semibold text-ink">
                        <Text value={campaign.title} />
                      </h4>
                      <div className={bar}>
                        <Mark value={campaign.severity} />
                        <StatusPill tone={campaignStatusTone(campaign.status)}>
                          {campaignStatusLabel(campaign.status)}
                        </StatusPill>
                        <StatusPill tone={patternClassTone(campaign.pattern_class)}>
                          {patternClassLabel(campaign.pattern_class)}
                        </StatusPill>
                      </div>
                    </div>

                    <p className="text-sm text-muted">
                      <Text value={campaign.summary} />
                    </p>

                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
                      <span className="font-mono">
                        Confidence {formatConfidencePct(campaign.confidence)}
                      </span>
                      <span className="font-mono">
                        {campaign.insight_count}{' '}
                        {campaign.insight_count === 1 ? 'insight' : 'insights'}
                      </span>
                      <span className="font-mono">Source: {campaign.source}</span>
                      <span>
                        <time dateTime={campaign.first_seen_at}>
                          {formatTime(campaign.first_seen_at)}
                        </time>{' '}
                        to{' '}
                        <time dateTime={campaign.last_seen_at}>
                          {formatTime(campaign.last_seen_at)}
                        </time>
                      </span>
                    </div>

                    {campaign.actor_keys.length > 0 ? (
                      <div className="space-y-1">
                        <p className="tag-type text-muted">
                          Involved actors ({campaign.actor_count.toLocaleString()})
                        </p>
                        {campaign.actor_count > campaign.actor_keys.length ? (
                          <p className="text-xs text-muted">
                            Showing the first {campaign.actor_keys.length}.
                          </p>
                        ) : null}
                        <div className="flex flex-wrap gap-1.5">
                          {campaign.actor_keys.map((actor, index) => (
                            <span
                              key={`${campaign.id}-actor-${index}`}
                              className="rounded-[var(--radius-sm)] border border-line bg-page px-2 py-0.5 font-mono text-xs text-ink [overflow-wrap:anywhere]"
                            >
                              <Text value={actor} />
                            </span>
                          ))}
                        </div>
                      </div>
                    ) : null}

                    <div className="space-y-1 rounded-[var(--radius-control)] border border-line bg-page p-2.5">
                      <p className="tag-type text-muted">Shared indicators</p>
                      <StructuredUntrustedDetails
                        value={campaign.shared_indicators}
                        emptyText="No shared indicators recorded."
                      />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </section>
  );
}

export function BehavioralIntelligencePanel({ revision = 0 }: { revision?: number }): ReactNode {
  const { api, account } = useApp();
  const [statusFilter, setStatusFilter] = useState('');
  const [patternFilter, setPatternFilter] = useState('');
  const [analyzeWindow, setAnalyzeWindow] = useState<BehavioralWindow>('24h');
  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);
  const [analyzeMessage, setAnalyzeMessage] = useState<string | null>(null);

  const modelLoad = useLoad(
    () => api.call('behavior.model_info', {}, behaviorModelInfoClientSchema),
    `behavior-model-info:${revision}`
  );

  const insightsQuery = {
    limit: 50,
    ...(statusFilter ? { status: statusFilter } : {}),
    ...(patternFilter ? { pattern_class: patternFilter } : {}),
  };
  const insightsLoad = useLoad(
    () => api.call('behavior.insights_list', insightsQuery, behaviorInsightsListClientSchema),
    `behavior-insights:${revision}:${JSON.stringify(insightsQuery)}`
  );

  const campaignsLoad = useLoad(
    () => api.call('behavior.campaigns_list', { limit: 25 }, behaviorCampaignsListClientSchema),
    `behavior-campaigns:${revision}`
  );

  function reloadAll() {
    modelLoad.reload();
    insightsLoad.reload();
    campaignsLoad.reload();
  }

  async function runAnalysis() {
    if (analyzing || !canRunBehavioralAnalysis(account.role)) return;
    setAnalyzing(true);
    setAnalyzeError(null);
    setAnalyzeMessage(null);
    try {
      const result = await api.call(
        'behavior.analyze',
        { window: analyzeWindow },
        behaviorAnalyzeResultClientSchema
      );
      setAnalyzeMessage(
        `Analyzed ${result.window} window: ${result.profiles_updated} ${result.profiles_updated === 1 ? 'profile' : 'profiles'} updated, ${result.insights_upserted} ${result.insights_upserted === 1 ? 'insight' : 'insights'}, ${result.campaigns_upserted} ${result.campaigns_upserted === 1 ? 'campaign' : 'campaigns'}.`
      );
      reloadAll();
    } catch (caught) {
      setAnalyzeError(errorCodeOf(caught));
    } finally {
      setAnalyzing(false);
    }
  }

  return (
    <BehavioralIntelligenceView
      modelInfo={modelLoad.data}
      modelLoading={modelLoad.loading}
      modelError={modelLoad.error}
      insights={insightsLoad.data}
      insightsLoading={insightsLoad.loading}
      insightsError={insightsLoad.error}
      campaigns={campaignsLoad.data?.items ?? []}
      campaignsLoading={campaignsLoad.loading}
      campaignsError={campaignsLoad.error}
      role={account.role}
      statusFilter={statusFilter}
      patternFilter={patternFilter}
      analyzeWindow={analyzeWindow}
      analyzing={analyzing}
      analyzeError={analyzeError}
      analyzeMessage={analyzeMessage}
      onStatusFilterChange={setStatusFilter}
      onPatternFilterChange={setPatternFilter}
      onClearFilters={() => {
        setStatusFilter('');
        setPatternFilter('');
      }}
      onAnalyzeWindowChange={setAnalyzeWindow}
      onRunAnalysis={() => void runAnalysis()}
      onReload={reloadAll}
      onRetryCampaigns={campaignsLoad.reload}
      onRetryInsights={insightsLoad.reload}
    />
  );
}

// ---------------------------------------------------------------------------
// 5. Case Detail Section: <CaseBehavioralSection />
// ---------------------------------------------------------------------------

export interface CaseBehavioralViewProps {
  caseId: string;
  incomplete?: boolean;
  insights: readonly BehavioralInsightViewClient[];
  loading: boolean;
  error: string | null;
  role: string;
  onReload: () => void;
}

export function CaseBehavioralView(props: CaseBehavioralViewProps): ReactNode {
  const { notice, updates } = useInsightUpdates(props.onReload, props.insights);
  return (
    <>
      {notice}
      {props.incomplete && !props.error && !props.loading ? (
        <div className="v2-callout ph-no-capture" data-tone="warn" role="alert">
          <div className={bar}>
            <span>Some subject matches could not be loaded.</span>
            <Button variant="secondary" onClick={props.onReload}>
              Retry subject matches
            </Button>
          </div>
        </div>
      ) : null}
      <CaseBehavioralResults {...props} updates={updates} />
    </>
  );
}

function CaseBehavioralResults({
  caseId,
  incomplete,
  insights,
  loading,
  error,
  role,
  onReload,
  updates,
}: CaseBehavioralViewProps & { updates: InsightUpdates }): ReactNode {
  const { analytics } = useApp();
  const canTriage = canTriageBehavioralInsights(role);

  if (error && isCapabilityNotWired(error)) {
    return (
      <div className="v2-callout ph-no-capture" data-tone="neutral" role="status">
        <div className={bar}>
          <StatusPill tone="neutral">Not run</StatusPill>
          <span>Behavioral intelligence analysis is not active on this server revision.</span>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="ph-no-capture space-y-2">
        <ErrorNotice
          code={error}
          surface="page"
          capability="behavior.insights_list"
          analytics={analytics}
        />
        <Button variant="secondary" onClick={onReload}>
          Retry behavioral insights
        </Button>
      </div>
    );
  }

  if (loading && insights.length === 0) {
    return (
      <p role="status" className="text-sm text-muted">
        Loading behavioral insights...
      </p>
    );
  }

  if (insights.length === 0) {
    if (incomplete) return null;
    return (
      <div className="v2-callout ph-no-capture" data-tone="neutral">
        <div className={bar}>
          <StatusPill tone="neutral">None recorded</StatusPill>
          <span>No behavioral insights were found for this case or the subjects checked.</span>
        </div>
      </div>
    );
  }

  return (
    <ul className="ph-no-capture space-y-3" aria-label="Case behavioral insights">
      {insights.map((insight) => (
        <BehavioralInsightCard
          key={insight.id}
          insight={insight}
          headingLevel={3}
          canTriage={canTriage}
          matchBadge={insight.case_id === caseId ? 'Linked to case' : 'Subject match'}
          updates={updates}
        />
      ))}
    </ul>
  );
}

function isUntrustedTextValue(
  value: UntrustedText | readonly IdentityRef[]
): value is UntrustedText {
  return !Array.isArray(value);
}

export function CaseBehavioralSection({
  caseId,
  identityKeys,
  networkKeys,
}: {
  caseId: string;
  identityKeys: UntrustedText | readonly IdentityRef[];
  networkKeys: readonly string[];
}): ReactNode {
  const { api, account } = useApp();
  const parsedIdentities: readonly IdentityRef[] = isUntrustedTextValue(identityKeys)
    ? identitiesOfKeys(identityKeys)
    : identityKeys;

  const subjectQueries: readonly { subject_kind: BehavioralSubjectKind; subject_id: string }[] = [
    ...parsedIdentities
      .flatMap((identity) => {
        const subjectKind = mapIdentityKindToBehavioralSubject(identity.kind);
        return subjectKind ? [{ subject_kind: subjectKind, subject_id: identity.id }] : [];
      })
      .slice(0, 4),
    ...networkKeys
      .filter((net) => net.trim() !== '')
      .slice(0, 3)
      .map((net) => ({ subject_kind: 'network' as const, subject_id: net })),
  ];

  const loadKey = JSON.stringify({ caseId, subjectQueries });
  const loaded = useLoad(async () => {
    const direct = await api.call(
      'behavior.insights_list',
      { case_id: caseId, limit: 25 },
      behaviorInsightsListClientSchema
    );
    const subjectResults = await Promise.all(
      subjectQueries.map((query) =>
        api
          .call(
            'behavior.insights_list',
            { subject_kind: query.subject_kind, subject_id: query.subject_id, limit: 10 },
            behaviorInsightsListClientSchema
          )
          .catch(() => null)
      )
    );
    return {
      insights: dedupeBehavioralInsights([
        direct.items,
        ...subjectResults.map((res) => res?.items ?? []),
      ]),
      incomplete: subjectResults.some((res) => res === null),
    };
  }, `case-behavior:${loadKey}`);

  return (
    <CaseBehavioralView
      key={caseId}
      caseId={caseId}
      insights={loaded.data?.insights ?? []}
      incomplete={loaded.data?.incomplete ?? false}
      loading={loaded.loading}
      error={loaded.error}
      role={account.role}
      onReload={loaded.reload}
    />
  );
}

// ---------------------------------------------------------------------------
// 6. Identity Profile Card: <IdentityBehavioralCard />
// ---------------------------------------------------------------------------

export interface IdentityBehavioralViewProps {
  kind: IdentityKind;
  externalId: string;
  windowName: BehavioralWindow;
  data: BehaviorProfileGetClient | null;
  loading: boolean;
  error: string | null;
  role: string;
  onWindowChange: (next: BehavioralWindow) => void;
  onReload: () => void;
}

export function IdentityBehavioralView({
  kind,
  externalId,
  windowName,
  data,
  loading,
  error,
  role,
  onWindowChange,
  onReload,
}: IdentityBehavioralViewProps): ReactNode {
  const { analytics } = useApp();
  const headingId = useId();
  const windowId = useId();
  const subjectKind = mapIdentityKindToBehavioralSubject(kind);
  const canTriage = canTriageBehavioralInsights(role);
  const recentInsights = data?.recent_insights ?? [];
  const { notice, updates } = useInsightUpdates(onReload, recentInsights);

  if (subjectKind === null) {
    return (
      <section
        aria-labelledby={headingId}
        className="ph-no-capture min-w-0 space-y-2 rounded-[var(--radius-control)] border border-line bg-surface p-4 text-sm [overflow-wrap:anywhere] lg:col-span-2"
      >
        <div className={bar + ' justify-between'}>
          <h2 id={headingId} className="inline-flex items-center gap-2 font-semibold text-ink">
            <ShieldWarning size={17} aria-hidden="true" />
            Behavioral intelligence
          </h2>
          <StatusPill tone="neutral">Not applicable</StatusPill>
        </div>
        <p className="text-sm text-muted">
          Behavioral anomaly profiles are computed for individual actors (users, API keys, and share
          links), not organisation records.
        </p>
      </section>
    );
  }

  const profile = data?.profile ?? null;
  const residual = profile ? autoencoderResidualDisplay(profile.autoencoder_error) : null;
  const profileMahalanobis =
    profile && profile.mahalanobis_distance !== undefined && profile.mahalanobis_distance !== null
      ? mahalanobisResidualDisplay(profile.mahalanobis_distance)
      : null;
  const profileUncertainty = profile
    ? uncertaintyDisplay(profile.epistemic_uncertainty, profile.uncertainty_band)
    : null;
  const profileSpectral = profile
    ? extractSpectralBeacon(
        profile.dominant_period_seconds,
        profile.spectral_snr,
        profile.baseline_deviations.text
      )
    : null;
  const notWired = isCapabilityNotWired(error);

  return (
    <section
      aria-labelledby={headingId}
      className="ph-no-capture min-w-0 space-y-4 rounded-[var(--radius-control)] border border-line bg-surface p-4 text-sm [overflow-wrap:anywhere] lg:col-span-2"
    >
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className={bar}>
          <Gauge size={18} aria-hidden="true" />
          <h2 id={headingId} className="font-semibold text-ink">
            Behavioral intelligence
          </h2>
          {profile ? (
            <StatusPill tone={patternClassTone(profile.ml_pattern_class)}>
              {patternClassLabel(profile.ml_pattern_class)}
            </StatusPill>
          ) : loading ? (
            <StatusPill tone="neutral">Loading</StatusPill>
          ) : null}
        </div>
        <div className="min-w-0">
          <Field label="Profile window" htmlFor={windowId}>
            <select
              id={windowId}
              className={INPUT}
              value={windowName}
              onChange={(event) => {
                const next = BEHAVIORAL_WINDOWS.find((w) => w === event.target.value);
                if (next) onWindowChange(next);
              }}
            >
              {BEHAVIORAL_WINDOWS.map((w) => (
                <option key={w} value={w}>
                  {WINDOW_LABELS[w]} ({w})
                </option>
              ))}
            </select>
          </Field>
        </div>
      </div>

      {notice}
      {notWired ? (
        <div className="v2-callout" data-tone="neutral" role="status">
          <div className={bar}>
            <StatusPill tone="neutral">Not run</StatusPill>
            <span>Behavioral profile analysis is not enabled on this API instance.</span>
          </div>
        </div>
      ) : error ? (
        <div className="space-y-2">
          <ErrorNotice
            code={error}
            surface="page"
            capability="behavior.profile_get"
            analytics={analytics}
          />
          <Button variant="secondary" onClick={onReload}>
            Retry profile
          </Button>
        </div>
      ) : loading && !data ? (
        <p role="status" className="text-sm text-muted">
          Loading behavioral profile...
        </p>
      ) : !profile && recentInsights.length === 0 ? (
        <div className="v2-callout" data-tone="neutral">
          <div className={bar}>
            <StatusPill tone="neutral">None recorded</StatusPill>
            <span>
              No behavioral profile is recorded for{' '}
              <code className="font-mono text-ink">
                <Text value={{ untrusted: true, text: externalId }} />
              </code>{' '}
              in the {windowName} window.
            </span>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          {profile && residual ? (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="min-w-0 space-y-3 rounded-[var(--radius-control)] border border-line bg-sunken p-3.5">
                <AnomalyScoreMeter score={profile.anomaly_score} />
                <div className={bar}>
                  <StatusPill tone="neutral">
                    Confidence {formatConfidencePct(profile.ml_confidence)}
                  </StatusPill>
                  {profileUncertainty ? (
                    <span
                      className="parity-pill parity-pill-wrap"
                      data-tone={profileUncertainty.tone}
                    >
                      {profileUncertainty.dot ? (
                        <span className="parity-dot" aria-hidden="true" />
                      ) : null}
                      {profileUncertainty.label}
                      {profile.epistemic_uncertainty !== undefined &&
                      profile.epistemic_uncertainty !== null
                        ? ` (JSD ${formatMetricValue(profile.epistemic_uncertainty, 3)})`
                        : ''}
                    </span>
                  ) : null}
                </div>
                <div className={bar}>
                  <span className="parity-pill parity-pill-wrap" data-tone={residual.tone}>
                    {residual.dot ? <span className="parity-dot" aria-hidden="true" /> : null}
                    {residual.label} (MSE {formatMetricValue(profile.autoencoder_error, 3)})
                  </span>
                  {profileMahalanobis &&
                  profile.mahalanobis_distance !== undefined &&
                  profile.mahalanobis_distance !== null ? (
                    <span
                      className="parity-pill parity-pill-wrap"
                      data-tone={profileMahalanobis.tone}
                    >
                      {profileMahalanobis.dot ? (
                        <span className="parity-dot" aria-hidden="true" />
                      ) : null}
                      {profileMahalanobis.label} (Mahalanobis{' '}
                      {formatMetricValue(profile.mahalanobis_distance, 2)})
                    </span>
                  ) : null}
                  {profileSpectral ? (
                    <span className="parity-pill parity-pill-wrap" data-tone={profileSpectral.tone}>
                      {profileSpectral.dot ? (
                        <span className="parity-dot" aria-hidden="true" />
                      ) : null}
                      <Waveform size={12} aria-hidden="true" />
                      {profileSpectral.badgeText}
                    </span>
                  ) : null}
                </div>
                <dl className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
                  <div className="min-w-0">
                    <dt className="text-muted">Subject</dt>
                    <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                      <Text value={profile.subject_id} />
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-muted">Window events</dt>
                    <dd className="font-mono tabular-nums text-ink">
                      {profile.event_count} ({profile.window_name})
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-muted">Model version</dt>
                    <dd className="font-mono text-ink">{profile.model_version}</dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-muted">Computed</dt>
                    <dd className="text-ink">
                      <time dateTime={profile.computed_at}>{formatTime(profile.computed_at)}</time>
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="min-w-0 space-y-2 rounded-[var(--radius-control)] border border-line bg-sunken p-3.5">
                <h3 className="tag-type text-muted">Top feature attributions</h3>
                <AttributionBars attributions={profile.top_attributions} />
              </div>

              {profile.counterfactuals && profile.counterfactuals.length > 0 ? (
                <div className="min-w-0 md:col-span-2">
                  <CounterfactualsCard counterfactuals={profile.counterfactuals} />
                </div>
              ) : null}

              <div className="min-w-0 space-y-2 rounded-[var(--radius-control)] border border-line bg-sunken p-3.5 md:col-span-2">
                <h3 className="tag-type text-muted">Baseline deviations</h3>
                <StructuredUntrustedDetails
                  value={profile.baseline_deviations}
                  emptyText="No baseline deviations recorded for this window."
                />
              </div>
            </div>
          ) : (
            <div className="v2-callout" data-tone="neutral">
              <div className={bar}>
                <StatusPill tone="neutral">None recorded</StatusPill>
                <span>No {windowName} behavioral profile snapshot recorded yet.</span>
              </div>
            </div>
          )}

          {recentInsights.length > 0 ? (
            <div className="space-y-2.5">
              <h3 className="text-sm font-semibold text-ink">
                Recent behavioral insights ({recentInsights.length})
              </h3>
              <ul className="space-y-3" aria-label="Recent identity behavioral insights">
                {recentInsights.map((insight) => (
                  <BehavioralInsightCard
                    key={insight.id}
                    insight={insight}
                    headingLevel={4}
                    canTriage={canTriage}
                    updates={updates}
                  />
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      )}
    </section>
  );
}

export function IdentityBehavioralCard({
  kind,
  externalId,
}: {
  kind: IdentityKind;
  externalId: string;
}): ReactNode {
  const { api, account } = useApp();
  const [windowName, setWindowName] = useState<BehavioralWindow>('24h');
  const subjectKind = mapIdentityKindToBehavioralSubject(kind);

  const loaded = useLoad(
    async () => {
      if (subjectKind === null) return null;
      return api.call(
        'behavior.profile_get',
        { subject_kind: subjectKind, subject_id: externalId, window_name: windowName },
        behaviorProfileGetClientSchema
      );
    },
    `behavior-profile:${subjectKind ?? 'none'}:${externalId}:${windowName}`,
    { enabled: subjectKind !== null }
  );

  return (
    <IdentityBehavioralView
      key={`${kind}:${externalId}`}
      kind={kind}
      externalId={externalId}
      windowName={windowName}
      data={loaded.data}
      loading={loaded.loading}
      error={loaded.error}
      role={account.role}
      onWindowChange={setWindowName}
      onReload={loaded.reload}
    />
  );
}
