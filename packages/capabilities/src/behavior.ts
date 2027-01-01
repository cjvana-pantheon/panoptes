// Behavioral Intelligence & Statistical Pattern capabilities.
//
// Runs 100% deterministically and locally ($0.00, zero network egress) using the
// bundled v2.0.0 multi-head behavioral ML ensemble (3-member calibrated deep
// ensemble + benign-only Denoising Autoencoder + 24-dim latent Mahalanobis OOD +
// analytical Input x Gradient attributions + counterfactual simulator) paired
// with live cross-layer SIEM/EDR/finding fusion, spectral DFT beaconing, EWMA
// velocity acceleration, peer-group cosine distance, Markov kill-chain,
// impossible-travel, robust MAD baseline, and cross-actor campaign analysis.
//
// Untrusted event and subject text is sanitized for storage constraints and wrapped
// with `untrusted(...)` / `untrustedJson(...)` before leaving any capability.

import { createHash } from 'node:crypto';
import {
  BEHAVIORAL_MODEL_VERSION,
  getBehavioralModelMetadata,
  scoreBehavioralFeatures,
} from '@panoptes/core/behavioral-ml';
import {
  BEHAVIORAL_CAMPAIGN_STATUSES,
  BEHAVIORAL_INSIGHT_STATUSES,
  BEHAVIORAL_PATTERN_CLASSES,
  BEHAVIORAL_SUBJECT_KINDS,
  BEHAVIORAL_WINDOWS,
  PanoptesError,
  SEVERITIES,
  behavioralCampaignSteps,
  clientsUsualInWindow,
  collectPeerHabits,
  computePeerGroupCosineDistance,
  countFingerprintChanges,
  deriveNetworkPrefix,
  eventsOfUnknownClient,
  extractBehavioralFeatures,
  hasEnoughBehavioralEvidence,
  matchSiemIocs,
  normalizeIpAddress,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
  type ActorBehavioralSummary,
  type BehavioralCampaignCandidate,
  type ClientFingerprint,
  type BehavioralBaselineStats,
  type BehavioralPeerStats,
  type BehavioralWindowInput,
  type PeerActivity,
  type PeerHabits,
  type BehavioralCounterfactual,
  type BehavioralEventInput,
  type ExtractedBehavioralFeatures,
  type BehavioralFeatureAttribution,
  type BehavioralMlPrediction,
  type BehavioralPatternClass,
  type BehavioralSubjectKind,
  type BehavioralWindow,
  type CrossLayerBehavioralSignals,
  type NormalizedSiemEvent,
  type Severity,
  type SiemIocEntry,
  type SiemIocType,
  type SiemOutcome,
  type SiemSourceType,
  type SiemWafAction,
  type UncertaintyBand,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { defineCapability, storedTextSchema, type HandlerCtx } from './define.js';
import {
  BASELINE_METRIC,
  BASELINE_WINDOW,
  enrichedBaselineSchema,
  type EnrichedBaseline,
} from './detect/baselines.js';

const WINDOW_MS: Readonly<Record<BehavioralWindow, number>> = {
  '24h': 24 * 3_600_000,
  '7d': 7 * 86_400_000,
  '30d': 30 * 86_400_000,
  '90d': 90 * 86_400_000,
};

const ANALYSIS_EVENT_LIMIT = 50_000;
/** How long, in milliseconds, one stretch of analysis may hold the process before other work runs. */
const ANALYSIS_SLICE_MS = 25;
const CROSS_LAYER_SIEM_LIMIT = 10_000;
const CROSS_LAYER_EDR_LIMIT = 500;
const CROSS_LAYER_FINDINGS_LIMIT = 1_000;
const CROSS_LAYER_IOCS_LIMIT = 5_000;
const INSIGHT_EVENT_IDS_MAX = 500;

const UNCERTAINTY_BANDS = ['low', 'medium', 'high'] as const;
const UNCERTAINTY_MEDIUM_THRESHOLD = 0.08;
const UNCERTAINTY_HIGH_THRESHOLD = 0.25;

const PATTERN_CLASS_LABELS: Readonly<Record<BehavioralPatternClass, string>> = {
  benign_routine: 'Routine activity',
  credential_stuffing_spray: 'Credential stuffing or spray',
  impossible_travel_hijack: 'Impossible travel session hijack',
  privilege_escalation_chain: 'Privilege escalation chain',
  data_exfiltration_staging: 'Data exfiltration staging',
  lateral_token_abuse: 'Lateral token abuse',
  persistence_backdoor_install: 'Persistence mechanism installation',
  defense_evasion_tamper: 'Defense evasion or control tampering',
  automated_scraping_beaconing: 'Automated scraping or beaconing',
  supply_chain_deploy_abuse: 'Supply chain or deployment abuse',
  webhook_replay_flood: 'Webhook replay flood',
  insider_slow_burn_drift: 'Insider slow-burn behavioral drift',
  waf_evasion_origin_probe: 'WAF evasion or origin probe',
  container_runtime_escape: 'Container runtime escape',
  cloud_iam_control_plane_takeover: 'Cloud IAM control-plane takeover',
  ai_agent_mcp_abuse: 'AI agent or MCP tool abuse',
};

const PATTERN_CLASS_MITRE: Readonly<Record<BehavioralPatternClass, readonly string[]>> = {
  benign_routine: [],
  credential_stuffing_spray: ['T1110.003', 'T1110.004'],
  impossible_travel_hijack: ['T1078', 'T1539'],
  privilege_escalation_chain: ['T1098', 'T1078'],
  data_exfiltration_staging: ['T1530', 'T1567'],
  lateral_token_abuse: ['T1528', 'T1550'],
  persistence_backdoor_install: ['T1098.001', 'T1053.003'],
  defense_evasion_tamper: ['T1562', 'T1562.001'],
  automated_scraping_beaconing: ['T1119', 'T1071'],
  supply_chain_deploy_abuse: ['T1195.002'],
  webhook_replay_flood: ['T1498'],
  insider_slow_burn_drift: ['T1078', 'T1530'],
  waf_evasion_origin_probe: ['T1190', 'T1595'],
  container_runtime_escape: ['T1611', 'T1068'],
  cloud_iam_control_plane_takeover: ['T1098', 'T1078.004', 'T1562'],
  ai_agent_mcp_abuse: ['T1059', 'T1552', 'T1087'],
};

const HIGH_IMPACT_CLASSES = new Set<BehavioralPatternClass>([
  'defense_evasion_tamper',
  'privilege_escalation_chain',
  'data_exfiltration_staging',
  'persistence_backdoor_install',
  'supply_chain_deploy_abuse',
  'impossible_travel_hijack',
  'waf_evasion_origin_probe',
  'container_runtime_escape',
  'cloud_iam_control_plane_takeover',
  'ai_agent_mcp_abuse',
]);

const SENSITIVE_TARGET_KIND_SET = new Set([
  'iam_role',
  'iam_policy',
  'iam_principal',
  'k8s_cluster',
  'k8s_workload',
  'k8s_rbac',
  'cluster_role',
  'cloud_account',
  'storage_bucket',
  'db_table',
  'database_object',
  'table',
  'secret',
  'kms_key',
  'audit_log',
  'mcp_server',
  'llm_endpoint',
  'api_key',
]);

const IOC_SIGNAL_TAGS = new Set([
  'ioc_hit',
  'threat_intel',
  'malicious_ip',
  'dns_tunneling_suspect',
  'dga_suspect',
  'c2_beacon',
]);

const CLOUD_K8S_ADMIN_TOKENS = [
  'iam',
  'policy',
  'role',
  'rbac',
  'clusterrole',
  'accesskey',
  'admin',
  'secret',
  'kms',
  'trail',
  'audit',
  'mfa',
  'exec',
  'privilege',
  'branch_protection',
  'workflow',
  'deploy_key',
  'token',
] as const;

const EDR_PRIV_ESCAPE_MITRE_PREFIXES = [
  'T1611',
  'T1068',
  'T1548',
  'T1014',
  'T1055',
  'T1620',
] as const;

const EDR_PRIV_ESCAPE_RULE_TOKENS = [
  'escape',
  'priv',
  'ptrace',
  'memfd',
  'bpf',
  'kernel',
  'namespace',
  'mount',
  'rootkit',
  'userfaultfd',
  'io_uring',
  'setuid',
  'sudo',
  'container',
] as const;

const NUL = String.fromCharCode(0);

function trimmedNoteSchema() {
  return z
    .string()
    .trim()
    .min(1)
    .max(2000)
    .refine((text) => !text.includes(NUL) && text.isWellFormed(), {
      message: 'the text must not hold a NUL character or an unpaired surrogate',
    });
}

function round4(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.round(value * 10_000) / 10_000;
}

function stripControlChars(input: string, maxLen: number): string {
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      out += ' ';
    } else {
      out += input[i] ?? '';
    }
  }
  let bounded = out.replace(/\s+/g, ' ').trim();
  if (bounded.length > maxLen) {
    bounded = bounded.slice(0, maxLen);
    const last = bounded.charCodeAt(bounded.length - 1);
    if (last >= 0xd800 && last <= 0xdbff) bounded = bounded.slice(0, -1);
    bounded = bounded.trim();
  }
  return bounded;
}

function toAsciiClean(input: string, maxLen: number): string {
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += input[i] ?? '';
    } else {
      out += ' ';
    }
  }
  return out.replace(/\s+/g, ' ').trim().slice(0, maxLen).trim();
}

export const featureAttributionViewSchema = z.object({
  feature: z.string(),
  value: z.number(),
  attribution: z.number(),
  direction: z.enum(['risk_up', 'risk_down', 'neutral']),
});
export type FeatureAttributionView = z.output<typeof featureAttributionViewSchema>;

export const counterfactualViewSchema = z.object({
  feature: z.string(),
  current_value: z.number(),
  target_value: z.number(),
  projected_score: z.number(),
  score_delta: z.number(),
  summary: z.string(),
});
export type CounterfactualView = z.output<typeof counterfactualViewSchema>;

export const behavioralInsightViewSchema = z.object({
  id: z.guid(),
  fingerprint: z.string(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: untrustedTextSchema,
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
  anomaly_score: z.int().min(0).max(100),
  ml_confidence: z.number(),
  autoencoder_error: z.number(),
  epistemic_uncertainty: z.number().min(0).max(1),
  uncertainty_band: z.enum(UNCERTAINTY_BANDS),
  mahalanobis_distance: z.number().min(0),
  counterfactuals: z.array(counterfactualViewSchema),
  dominant_period_seconds: z.number().nullable(),
  spectral_snr: z.number().nullable(),
  markov_surprise: z.number(),
  beaconing_score: z.number(),
  kill_chain_stages: z.array(z.string()),
  mitre_techniques: z.array(z.string()),
  title: untrustedTextSchema,
  summary: untrustedTextSchema,
  feature_attributions: z.array(featureAttributionViewSchema),
  case_id: z.guid().nullable(),
  campaign_id: z.guid().nullable(),
  model_version: z.string(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
  updated_at: z.date(),
  reviewed_at: z.date().nullable(),
  review_note: untrustedTextSchema.nullable(),
});
export type BehavioralInsightView = z.output<typeof behavioralInsightViewSchema>;

export const behavioralProfileViewSchema = z.object({
  id: z.guid(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: untrustedTextSchema,
  window_name: z.enum(BEHAVIORAL_WINDOWS),
  anomaly_score: z.int().min(0).max(100),
  ml_pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  ml_confidence: z.number(),
  autoencoder_error: z.number(),
  epistemic_uncertainty: z.number().min(0).max(1),
  uncertainty_band: z.enum(UNCERTAINTY_BANDS),
  mahalanobis_distance: z.number().min(0),
  counterfactuals: z.array(counterfactualViewSchema),
  dominant_period_seconds: z.number().nullable(),
  spectral_snr: z.number().nullable(),
  top_attributions: z.array(featureAttributionViewSchema),
  baseline_deviations: untrustedTextSchema,
  model_version: z.string(),
  event_count: z.int().min(0),
  computed_at: z.date(),
});
export type BehavioralProfileView = z.output<typeof behavioralProfileViewSchema>;

// A campaign can hold thousands of members and shared indicators. The list names only the first.
const CAMPAIGN_ACTORS_MAX = 100;
const CAMPAIGN_INDICATORS_MAX = 50;

export const behavioralCampaignViewSchema = z.object({
  id: z.guid(),
  campaign_key: z.string(),
  source: z.string(),
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_CAMPAIGN_STATUSES),
  title: untrustedTextSchema,
  summary: untrustedTextSchema,
  confidence: z.number(),
  shared_indicators: untrustedTextSchema,
  /** The most unusual members, at most 100. `actor_count` is the number of all members. */
  actor_keys: z.array(untrustedTextSchema).max(CAMPAIGN_ACTORS_MAX),
  actor_count: z.int().min(0),
  insight_count: z.int().min(0),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});
export type BehavioralCampaignView = z.output<typeof behavioralCampaignViewSchema>;

function mapMlAttributions(
  attributions: readonly BehavioralFeatureAttribution[],
  predictedClass: BehavioralPatternClass
): FeatureAttributionView[] {
  return attributions.map((item) => {
    const signedRisk = predictedClass === 'benign_routine' ? -item.attribution : item.attribution;
    const direction: 'risk_up' | 'risk_down' | 'neutral' =
      signedRisk > 0.01 ? 'risk_up' : signedRisk < -0.01 ? 'risk_down' : 'neutral';
    return {
      feature: item.feature,
      value: round4(item.value),
      attribution: round4(signedRisk),
      direction,
    };
  });
}

function normalizeStoredAttributions(raw: unknown): FeatureAttributionView[] {
  if (!Array.isArray(raw)) return [];
  const out: FeatureAttributionView[] = [];
  for (const entry of raw) {
    if (entry === null || typeof entry !== 'object') continue;
    const rec = entry as Record<string, unknown>;
    const feature = typeof rec.feature === 'string' ? rec.feature : '';
    const value = typeof rec.value === 'number' && Number.isFinite(rec.value) ? rec.value : 0;
    const attribution =
      typeof rec.attribution === 'number' && Number.isFinite(rec.attribution) ? rec.attribution : 0;
    const rawDir = rec.direction;
    const direction: 'risk_up' | 'risk_down' | 'neutral' =
      rawDir === 'risk_up' || rawDir === 'elevated'
        ? 'risk_up'
        : rawDir === 'risk_down' || rawDir === 'suppressed'
          ? 'risk_down'
          : 'neutral';
    if (feature.length > 0) {
      out.push({ feature, value, attribution, direction });
    }
  }
  return out;
}

function deriveUncertaintyBand(
  epistemicUncertainty: number,
  storedBand?: unknown
): UncertaintyBand {
  if (storedBand === 'low' || storedBand === 'medium' || storedBand === 'high') {
    return storedBand;
  }
  if (epistemicUncertainty >= UNCERTAINTY_HIGH_THRESHOLD) return 'high';
  if (epistemicUncertainty >= UNCERTAINTY_MEDIUM_THRESHOLD) return 'medium';
  return 'low';
}

function mapCounterfactuals(
  counterfactuals: readonly BehavioralCounterfactual[]
): CounterfactualView[] {
  return counterfactuals.slice(0, 5).map((item) => ({
    feature: item.feature,
    current_value: round4(item.current_value),
    target_value: round4(item.target_value),
    projected_score: round4(item.projected_score),
    score_delta: round4(item.score_delta),
    summary: toAsciiClean(item.summary, 400) || `Nudging ${item.feature} lowers anomaly score.`,
  }));
}

function normalizeStoredCounterfactuals(raw: unknown): CounterfactualView[] {
  if (!Array.isArray(raw)) return [];
  const out: CounterfactualView[] = [];
  for (const entry of raw) {
    if (entry === null || typeof entry !== 'object') continue;
    const rec = entry as Record<string, unknown>;
    const feature = typeof rec.feature === 'string' ? toAsciiClean(rec.feature, 100) : '';
    if (feature.length === 0) continue;
    const currentValue =
      typeof rec.current_value === 'number' && Number.isFinite(rec.current_value)
        ? round4(rec.current_value)
        : 0;
    const targetValue =
      typeof rec.target_value === 'number' && Number.isFinite(rec.target_value)
        ? round4(rec.target_value)
        : 0;
    const projectedScore =
      typeof rec.projected_score === 'number' && Number.isFinite(rec.projected_score)
        ? round4(rec.projected_score)
        : 0;
    const scoreDelta =
      typeof rec.score_delta === 'number' && Number.isFinite(rec.score_delta)
        ? round4(rec.score_delta)
        : 0;
    const summary =
      typeof rec.summary === 'string' && rec.summary.trim().length > 0
        ? toAsciiClean(rec.summary, 400)
        : `Nudging ${feature} toward baseline reduces anomaly score.`;
    out.push({
      feature,
      current_value: currentValue,
      target_value: targetValue,
      projected_score: projectedScore,
      score_delta: scoreDelta,
      summary,
    });
  }
  return out;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function readFiniteNumber(obj: Record<string, unknown> | null, key: string): number | null {
  if (!obj) return null;
  const val = obj[key];
  return typeof val === 'number' && Number.isFinite(val) ? round4(val) : null;
}

function extractSpectralFromContainers(
  primary: unknown,
  fallback?: unknown
): { dominant_period_seconds: number | null; spectral_snr: number | null } {
  const pObj = asRecord(primary);
  const fObj = asRecord(fallback);
  const rawPeriod =
    readFiniteNumber(pObj, 'dominant_period_seconds') ??
    readFiniteNumber(fObj, 'dominant_period_seconds');
  const dominantPeriodSeconds = rawPeriod !== null && rawPeriod > 0 ? rawPeriod : null;
  const rawSnr = readFiniteNumber(pObj, 'spectral_snr') ?? readFiniteNumber(fObj, 'spectral_snr');
  const spectralSnr = rawSnr !== null && rawSnr >= 0 ? rawSnr : null;
  return { dominant_period_seconds: dominantPeriodSeconds, spectral_snr: spectralSnr };
}

const rawInsightRowSchema = z.object({
  id: z.guid(),
  fingerprint: z.string(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: z.string(),
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
  anomaly_score: z.int(),
  ml_confidence: z.number(),
  autoencoder_error: z.number(),
  epistemic_uncertainty: z.number().default(0),
  mahalanobis_distance: z.number().default(0),
  counterfactuals: z.unknown().optional(),
  markov_surprise: z.number(),
  beaconing_score: z.number(),
  kill_chain_stages: z.array(z.string()),
  mitre_techniques: z.array(z.string()),
  title: z.string(),
  summary: z.string(),
  feature_attributions: z.unknown(),
  spectral_meta: z.unknown().optional(),
  baseline_meta: z.unknown().optional(),
  stored_uncertainty_band: z.string().nullable().optional(),
  evidence: z.record(z.string(), z.unknown()).optional(),
  case_id: z.guid().nullable(),
  campaign_id: z.guid().nullable(),
  model_version: z.string(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
  updated_at: z.date(),
  reviewed_at: z.date().nullable(),
  review_note: z.string().nullable(),
});

const rawInsightDetailRowSchema = rawInsightRowSchema.extend({
  evidence: z.record(z.string(), z.unknown()),
  event_ids: z.array(z.string()),
});

const rawProfileRowSchema = z.object({
  id: z.guid(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: z.string(),
  window_name: z.enum(BEHAVIORAL_WINDOWS),
  anomaly_score: z.int(),
  ml_pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  ml_confidence: z.number(),
  autoencoder_error: z.number(),
  epistemic_uncertainty: z.number().default(0),
  mahalanobis_distance: z.number().default(0),
  counterfactuals: z.unknown().optional(),
  top_attributions: z.unknown(),
  baseline_deviations: z.record(z.string(), z.unknown()),
  model_version: z.string(),
  event_count: z.int(),
  computed_at: z.date(),
});

const rawCampaignRowSchema = z.object({
  id: z.guid(),
  campaign_key: z.string(),
  source: z.string(),
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_CAMPAIGN_STATUSES),
  title: z.string(),
  summary: z.string(),
  confidence: z.number(),
  shared_indicators: z.record(z.string(), z.unknown()),
  actor_keys: z.array(z.string()),
  actor_count: z.int(),
  insight_count: z.int(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});

function toInsightView(raw: unknown): BehavioralInsightView {
  const row = rawInsightRowSchema.parse(raw);
  const evidenceObj = row.evidence;
  const spectral = extractSpectralFromContainers(
    row.spectral_meta ?? evidenceObj?.spectral,
    row.baseline_meta ?? evidenceObj?.baseline_deviations
  );
  const storedBand = row.stored_uncertainty_band ?? evidenceObj?.uncertainty_band;
  const epistemic = round4(Math.min(1, Math.max(0, row.epistemic_uncertainty)));
  const mahalanobis = round4(Math.max(0, row.mahalanobis_distance));
  return {
    id: row.id,
    fingerprint: row.fingerprint,
    source: row.source,
    subject_kind: row.subject_kind,
    subject_id: untrusted(row.subject_id),
    pattern_class: row.pattern_class,
    severity: row.severity,
    status: row.status,
    anomaly_score: row.anomaly_score,
    ml_confidence: row.ml_confidence,
    autoencoder_error: row.autoencoder_error,
    epistemic_uncertainty: epistemic,
    uncertainty_band: deriveUncertaintyBand(epistemic, storedBand),
    mahalanobis_distance: mahalanobis,
    counterfactuals: normalizeStoredCounterfactuals(row.counterfactuals),
    dominant_period_seconds: spectral.dominant_period_seconds,
    spectral_snr: spectral.spectral_snr,
    markov_surprise: row.markov_surprise,
    beaconing_score: row.beaconing_score,
    kill_chain_stages: row.kill_chain_stages,
    mitre_techniques: row.mitre_techniques,
    title: untrusted(row.title),
    summary: untrusted(row.summary),
    feature_attributions: normalizeStoredAttributions(row.feature_attributions),
    case_id: row.case_id,
    campaign_id: row.campaign_id,
    model_version: row.model_version,
    first_seen_at: row.first_seen_at,
    last_seen_at: row.last_seen_at,
    updated_at: row.updated_at,
    reviewed_at: row.reviewed_at,
    review_note: row.review_note === null ? null : untrusted(row.review_note),
  };
}

function toProfileView(raw: unknown): BehavioralProfileView {
  const row = rawProfileRowSchema.parse(raw);
  const spectral = extractSpectralFromContainers(row.baseline_deviations);
  const epistemic = round4(Math.min(1, Math.max(0, row.epistemic_uncertainty)));
  const mahalanobis = round4(Math.max(0, row.mahalanobis_distance));
  return {
    id: row.id,
    source: row.source,
    subject_kind: row.subject_kind,
    subject_id: untrusted(row.subject_id),
    window_name: row.window_name,
    anomaly_score: row.anomaly_score,
    ml_pattern_class: row.ml_pattern_class,
    ml_confidence: row.ml_confidence,
    autoencoder_error: row.autoencoder_error,
    epistemic_uncertainty: epistemic,
    uncertainty_band: deriveUncertaintyBand(epistemic, row.baseline_deviations.uncertainty_band),
    mahalanobis_distance: mahalanobis,
    counterfactuals: normalizeStoredCounterfactuals(row.counterfactuals),
    dominant_period_seconds: spectral.dominant_period_seconds,
    spectral_snr: spectral.spectral_snr,
    top_attributions: normalizeStoredAttributions(row.top_attributions),
    baseline_deviations: untrustedJson(row.baseline_deviations),
    model_version: row.model_version,
    event_count: row.event_count,
    computed_at: row.computed_at,
  };
}

function toCampaignView(raw: unknown): BehavioralCampaignView {
  const row = rawCampaignRowSchema.parse(raw);
  return {
    id: row.id,
    campaign_key: row.campaign_key,
    source: row.source,
    pattern_class: row.pattern_class,
    severity: row.severity,
    status: row.status,
    title: untrusted(row.title),
    summary: untrusted(row.summary),
    confidence: row.confidence,
    shared_indicators: untrustedJson(row.shared_indicators),
    actor_keys: row.actor_keys.map(untrusted),
    actor_count: row.actor_count,
    insight_count: row.insight_count,
    first_seen_at: row.first_seen_at,
    last_seen_at: row.last_seen_at,
  };
}

function toBehavioralBaselineStats(stats: EnrichedBaseline): BehavioralBaselineStats {
  let hourlyCountsUtc: number[] | undefined;
  if (stats.hourly_counts) {
    hourlyCountsUtc = Array.from(
      { length: 24 },
      (_, hour) => stats.hourly_counts?.[String(hour)] ?? 0
    );
  }
  let medianDaily: number | undefined;
  let madDaily: number | undefined;
  if (stats.action_daily_median) {
    let sumMed = 0;
    let sumMadSq = 0;
    for (const [action, med] of Object.entries(stats.action_daily_median)) {
      if (Number.isFinite(med) && med > 0) {
        sumMed += med;
        const mad = stats.action_daily_mad?.[action] ?? 0;
        if (Number.isFinite(mad) && mad > 0) sumMadSq += mad * mad;
      }
    }
    if (sumMed > 0) {
      medianDaily = sumMed;
      madDaily = Math.sqrt(sumMadSq);
    }
  }
  // Baselines from before `action_days` was stored cannot tell a routine from a single day.
  const dailyActions = Object.entries(stats.action_days ?? {}).map(([action, days]) => {
    const median = stats.action_daily_median?.[action] ?? 0;
    return [action, { median, mad: stats.action_daily_mad?.[action] ?? 0, days }] as const;
  });
  return {
    active_days: stats.active_days,
    events: stats.events,
    ...(dailyActions.length > 0 ? { daily_actions: Object.fromEntries(dailyActions) } : {}),
    enough_history: stats.enough_history,
    countries: stats.countries,
    network_numbers: stats.network_numbers,
    networks: stats.networks,
    usual_hours_utc: stats.usual_hours_utc,
    busiest_day: stats.busiest_day,
    ...(stats.known_networks !== undefined ? { known_networks: stats.known_networks } : {}),
    ...(stats.usual_user_agents !== undefined
      ? { usual_user_agents: stats.usual_user_agents }
      : {}),
    ...(hourlyCountsUtc !== undefined ? { hourly_counts_utc: hourlyCountsUtc } : {}),
    ...(medianDaily !== undefined
      ? {
          median_events_per_window: medianDaily,
          mad_events_per_window: madDaily ?? 0,
          baseline_window_hours: 24,
        }
      : {}),
  };
}

const rawEventRowSchema = z.object({
  id: z.string(),
  at: z.date(),
  source: z.string(),
  actor_kind: z.string(),
  actor_id: z.string().nullable(),
  target_kind: z.string().nullable(),
  target_id: z.string().nullable(),
  action: z.string(),
  outcome: z.string(),
  ip: z.string().nullable(),
  asn: z.number().nullable(),
  country: z.string().nullable(),
  user_agent: z.string().nullable(),
  address_lists: z.array(z.string()),
});
type RawEventRow = z.output<typeof rawEventRowSchema>;

function subjectForEvent(
  event: RawEventRow
): { subject_kind: BehavioralSubjectKind; subject_id: string } | null {
  if (
    event.actor_id !== null &&
    (event.actor_kind === 'user' ||
      event.actor_kind === 'admin' ||
      event.actor_kind === 'api_key' ||
      event.actor_kind === 'share_link')
  ) {
    const clean = stripControlChars(event.actor_id, 300);
    if (clean.length > 0) {
      return {
        subject_kind: event.actor_kind === 'admin' ? 'user' : event.actor_kind,
        subject_id: clean,
      };
    }
  }
  const network = deriveNetworkPrefix(event.ip);
  if (network !== null) {
    return { subject_kind: 'network', subject_id: network };
  }
  const rawTarget =
    event.target_kind && event.target_id
      ? `${event.target_kind}:${event.target_id}`
      : (event.target_id ?? event.target_kind);
  if (rawTarget) {
    const clean = stripControlChars(rawTarget, 300);
    if (clean.length > 0) return { subject_kind: 'target', subject_id: clean };
  }
  return null;
}

function medianNumber(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid] ?? 0;
  return ((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2;
}

function isAnomalous(prediction: BehavioralMlPrediction): boolean {
  return (
    prediction.anomaly_score >= 45 ||
    (prediction.predicted_class !== 'benign_routine' && prediction.confidence >= 0.6)
  );
}

// An outlier score measures how unusual a window looks. Critical severity also needs
// evidence of impact in the events that actually contributed to the score.
function deriveInsightSeverity(
  prediction: BehavioralMlPrediction,
  extracted: ExtractedBehavioralFeatures
): { severity: Severity; reason: string } {
  const { features, disabledProtection, markov } = extracted;
  const { anomaly_score: score, predicted_class: pattern, confidence } = prediction;
  const highImpact = HIGH_IMPACT_CLASSES.has(pattern) && confidence >= 0.75;
  if (score >= 75) {
    if (disabledProtection) return { severity: 'critical', reason: 'A protection was disabled.' };
    if (features.edr_priv_or_escape_signal > 0)
      return {
        severity: 'critical',
        reason: 'An endpoint alert was critical or flagged privilege escalation or escape.',
      };
    if (highImpact && markov.matchedStageCount >= 3)
      return { severity: 'critical', reason: 'A high-impact pattern spans at least three stages.' };
  }
  const corroborated =
    disabledProtection ||
    features.threat_list_hit_ratio > 0 ||
    features.siem_ioc_hit_ratio > 0 ||
    features.edr_runtime_alert_density > 0 ||
    features.waf_block_to_bypass_ratio > 0 ||
    features.edr_priv_or_escape_signal > 0;
  if (corroborated)
    return { severity: 'high', reason: 'Additional activity or telemetry supports the anomaly.' };
  if (highImpact || (pattern !== 'benign_routine' && score >= 65))
    return {
      severity: 'high',
      reason: 'The model identified a high-impact or high-scoring pattern.',
    };
  return { severity: 'medium', reason: 'The activity is unusual. Check the evidence for impact.' };
}

function insightFingerprint(
  source: string,
  subjectKind: BehavioralSubjectKind,
  subjectId: string,
  patternClass: BehavioralPatternClass,
  windowName: BehavioralWindow,
  lastSeenAt: Date
): string {
  const dayBucket = lastSeenAt.toISOString().slice(0, 10);
  const digest = createHash('sha256')
    .update(`${source}|${subjectKind}|${subjectId}|${patternClass}|${windowName}|${dayBucket}`)
    .digest('hex')
    .slice(0, 48);
  return `beh_${digest}`;
}

interface StoredInsight {
  readonly fingerprint: string;
  readonly campaign_id: string | null;
  readonly severity: Severity;
  readonly pattern_class: BehavioralPatternClass;
  /** Every label that this insight had. It names them all, so a review covers them. */
  readonly classes: readonly BehavioralPatternClass[];
  readonly status: string;
  readonly anomaly_score: number;
  readonly last_seen_at: Date;
}

/**
 * Lock only this subject's insights, just before deciding which to continue. A review or case
 * promotion can commit while the worker scores subjects. Wait for it and use the committed status
 * so a new class cannot inherit a decision about the previous one.
 */
function storedInsights(
  tx: TransactionSql,
  subject: { source: string; subject_kind: BehavioralSubjectKind; subject_id: string },
  windowName: BehavioralWindow,
  since: Date
): Promise<StoredInsight[]> {
  return tx<StoredInsight[]>`
    select fingerprint, campaign_id, severity, pattern_class, status, anomaly_score, last_seen_at,
           array(select jsonb_array_elements_text(
             case when jsonb_typeof(evidence->'pattern_classes') = 'array'
                  then evidence->'pattern_classes' else jsonb_build_array(pattern_class) end
           )) as classes
    from behavioral_insights
    where subject_kind = ${subject.subject_kind} and subject_id = ${subject.subject_id}
      and source = ${subject.source} and last_seen_at >= ${since}
      and evidence->>'window' = ${windowName}
    order by last_seen_at desc, created_at desc, id desc
    for update`;
}

/**
 * The insight that a new evaluation of the same subject continues. The model changes its label as
 * activity goes on, and a day ends at midnight, but one open insight is enough to ask for a look.
 * An insight that somebody reviewed covers only the labels and the day that they saw, so that a
 * dismissed false alarm cannot hide an attack.
 */
function continuedInsight(
  stored: readonly StoredInsight[],
  patternClass: BehavioralPatternClass,
  lastSeenAt: Date
): StoredInsight | undefined {
  const day = lastSeenAt.toISOString().slice(0, 10);
  return (
    stored.find(
      (insight) =>
        insight.status !== 'open' &&
        insight.classes.includes(patternClass) &&
        insight.last_seen_at.toISOString().slice(0, 10) === day
    ) ?? stored.find((insight) => insight.status === 'open')
  );
}

/**
 * Finds the campaigns that an earlier run stored. A key names the first event and every member, and
 * both change as the window moves, so an hourly run would store the same campaign again each time.
 * It is the same one when it began less than a day earlier, was active since the first event of
 * this one, and shares at least half of the members of the smaller of the two.
 */
async function storedCampaignKeys(
  tx: TransactionSql,
  campaigns: readonly BehavioralCampaignCandidate[]
): Promise<Map<BehavioralCampaignCandidate, string>> {
  const found = new Map<BehavioralCampaignCandidate, string>();
  if (campaigns.length === 0) return found;
  const members = campaigns.flatMap((camp, n) => camp.actor_keys.map((key) => ({ n, key })));
  const matches = await tx<{ n: number; campaign_key: string }[]>`
    with current as (
      select * from unnest(
        ${campaigns.map((_, n) => n)}::int[],
        ${campaigns.map((camp) => stripControlChars(camp.source, 100))}::text[],
        ${campaigns.map((camp) => camp.first_seen_at)}::timestamptz[],
        ${campaigns.map((camp) => camp.last_seen_at)}::timestamptz[],
        ${campaigns.map((camp) => camp.actor_keys.length)}::int[]
      ) as c(n, source, first_seen_at, last_seen_at, size)
    ), member as (
      select * from unnest(
        ${members.map((member) => member.n)}::int[], ${members.map((member) => member.key)}::text[]
      ) as m(n, key)
    ), stored as (
      select b.campaign_key, b.source, b.first_seen_at, b.last_seen_at,
             cardinality(b.actor_keys) as size, k.key
      from behavioral_campaigns b cross join lateral unnest(b.actor_keys) as k(key)
      where b.status <> 'resolved'
        and b.last_seen_at >= (select min(first_seen_at) from current)
    )
    select c.n, s.campaign_key
    from member m join current c using (n)
    join stored s on s.key = m.key and s.source = c.source
      and s.last_seen_at >= c.first_seen_at and s.first_seen_at <= c.last_seen_at
      and s.first_seen_at > c.first_seen_at - interval '1 day'
    group by c.n, c.size, s.campaign_key, s.size
    having count(*) * 2 >= least(c.size, s.size)
    order by count(*) desc, c.n, s.campaign_key`;
  const taken = new Set<string>();
  for (const { n, campaign_key: key } of matches) {
    const camp = campaigns[n];
    if (!camp || found.has(camp) || taken.has(key)) continue;
    found.set(camp, key);
    taken.add(key);
  }
  return found;
}

function pickJsonStr(
  obj: Record<string, unknown> | null | undefined,
  keys: readonly string[]
): string | null {
  if (!obj) return null;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) return val.trim();
  }
  return null;
}

function isCloudOrK8sAdminSiemEvent(ev: {
  source_type: SiemSourceType;
  action: string;
  category: string;
  severity: Severity;
}): boolean {
  if (
    ev.source_type !== 'k8s_audit' &&
    ev.source_type !== 'cloud_audit' &&
    ev.source_type !== 'scm_audit'
  ) {
    return false;
  }
  if (ev.severity === 'high' || ev.severity === 'critical') return true;
  // A category that only repeats the source type says nothing about this event.
  const category = ev.category === ev.source_type ? '' : ev.category;
  const hay = `${ev.action} ${category}`.toLowerCase();
  return CLOUD_K8S_ADMIN_TOKENS.some((tok) => hay.includes(tok));
}

function isEdrPrivOrEscapeDetection(det: {
  rule_id: string;
  severity: Severity;
  mitre_techniques: readonly string[];
}): boolean {
  if (det.severity === 'critical') return true;
  for (const tech of det.mitre_techniques) {
    if (EDR_PRIV_ESCAPE_MITRE_PREFIXES.some((prefix) => tech.startsWith(prefix))) {
      return true;
    }
  }
  const ruleLower = det.rule_id.toLowerCase();
  return EDR_PRIV_ESCAPE_RULE_TOKENS.some((tok) => ruleLower.includes(tok));
}

function stripTargetPrefix(raw: string): string {
  const idx = raw.indexOf(':');
  return idx > 0 && idx < raw.length - 1 ? raw.slice(idx + 1) : raw;
}

export interface BehavioralAnalysisCtx {
  db: Sql | TransactionSql;
  now: () => Date;
  signal?: AbortSignal;
  assertActive?: () => void;
}

export interface BehavioralAnalysisOptions {
  window?: BehavioralWindow;
  source?: string;
}

export interface BehavioralAnalysisResult {
  window: BehavioralWindow;
  profiles_updated: number;
  insights_upserted: number;
  campaigns_upserted: number;
  cross_layer_enriched: number;
  model_version: string;
}

/**
 * Runs deterministic local behavioral ML v2 & cross-layer statistical pattern analysis
 * over recent activity events fused with SIEM telemetry, eBPF EDR detections, and open
 * findings, upserting `behavioral_profiles`, `behavioral_campaigns`, and
 * `behavioral_insights`. Executes 100% locally with zero network egress.
 */
export async function runBehavioralAnalysis(
  ctx: BehavioralAnalysisCtx,
  opts: BehavioralAnalysisOptions = {}
): Promise<BehavioralAnalysisResult> {
  ctx.signal?.throwIfAborted();
  ctx.assertActive?.();

  const windowName: BehavioralWindow = opts.window ?? '24h';
  const sourceFilter = opts.source !== undefined ? opts.source.trim() : undefined;
  const windowMs = WINDOW_MS[windowName];

  const execute = async (tx: TransactionSql): Promise<BehavioralAnalysisResult> => {
    await tx`select pg_advisory_xact_lock(hashtextextended('behavioral-analysis', 0))`.signal(
      ctx.signal
    );
    ctx.signal?.throwIfAborted();
    ctx.assertActive?.();
    // A queued analysis can wait behind another run. Anchor the window once it owns the lock.
    const now = ctx.now();
    const since = new Date(now.getTime() - windowMs);

    const rawRows = await tx`
      select id::text, at, source, actor_kind, actor_id, target_kind, target_id,
             action, outcome, host(ip) as ip, asn, country, user_agent, address_lists
      from (
        select id, at, source, actor_kind, actor_id, target_kind, target_id,
               action, outcome, ip, asn, country, user_agent, address_lists
        from events
        where at >= ${since} and at <= ${now}
          and action <> 'risk_score_crossed'
          ${sourceFilter ? tx`and source = ${sourceFilter}` : tx``}
        order by at desc, id desc
        limit ${ANALYSIS_EVENT_LIMIT}
      ) recent
      order by at asc, id asc`;

    if (rawRows.length === 0) {
      return {
        window: windowName,
        profiles_updated: 0,
        insights_upserted: 0,
        campaigns_upserted: 0,
        cross_layer_enriched: 0,
        model_version: BEHAVIORAL_MODEL_VERSION,
      };
    }

    const parsedEvents = rawRows.map((row) => rawEventRowSchema.parse(row));

    interface SubjectGroup {
      groupKey: string;
      source: string;
      subject_kind: BehavioralSubjectKind;
      subject_id: string;
      events: RawEventRow[];
      behavioralEvents: BehavioralEventInput[];
      actionCounts: Map<string, number>;
      ips: Set<string>;
      targetTokens: Set<string>;
      sensitiveTargetKindsCount: number;
      totalEventTargetsCount: number;
    }

    const groups = new Map<string, SubjectGroup>();
    const identitySubjectIds = new Set<string>();

    for (const ev of parsedEvents) {
      const cleanSource = stripControlChars(ev.source, 100);
      if (cleanSource.length === 0) continue;
      const subject = subjectForEvent(ev);
      if (subject === null) continue;
      const groupKey = `${cleanSource}\0${subject.subject_kind}\0${subject.subject_id}`;
      let group = groups.get(groupKey);
      if (!group) {
        group = {
          groupKey,
          source: cleanSource,
          subject_kind: subject.subject_kind,
          subject_id: subject.subject_id,
          events: [],
          behavioralEvents: [],
          actionCounts: new Map<string, number>(),
          ips: new Set<string>(),
          targetTokens: new Set<string>(),
          sensitiveTargetKindsCount: 0,
          totalEventTargetsCount: 0,
        };
        groups.set(groupKey, group);
      }
      group.events.push(ev);
      group.actionCounts.set(ev.action, (group.actionCounts.get(ev.action) ?? 0) + 1);
      const normIp = ev.ip ? normalizeIpAddress(ev.ip) : null;
      if (normIp) group.ips.add(normIp);
      if (ev.target_id) {
        const cleanTarget = ev.target_id.trim().toLowerCase();
        if (cleanTarget.length > 0) {
          group.targetTokens.add(cleanTarget);
          if (ev.target_kind) {
            const cleanKind = ev.target_kind.trim().toLowerCase();
            group.targetTokens.add(`${cleanKind}:${cleanTarget}`);
            group.totalEventTargetsCount += 1;
            if (SENSITIVE_TARGET_KIND_SET.has(cleanKind)) {
              group.sensitiveTargetKindsCount += 1;
            }
          }
        }
      }
      group.behavioralEvents.push({
        id: ev.id,
        at: ev.at,
        source: cleanSource,
        action: ev.action,
        outcome: ev.outcome,
        actor_kind: ev.actor_kind,
        actor_id: ev.actor_id,
        target_kind: ev.target_kind,
        target_id: ev.target_id,
        ip: ev.ip,
        network: deriveNetworkPrefix(ev.ip),
        country: ev.country,
        asn: ev.asn,
        user_agent: ev.user_agent,
        address_lists: ev.address_lists,
      });
      if (
        subject.subject_kind === 'user' ||
        subject.subject_kind === 'api_key' ||
        subject.subject_kind === 'share_link'
      ) {
        identitySubjectIds.add(subject.subject_id);
      }
    }

    if (groups.size === 0) {
      return {
        window: windowName,
        profiles_updated: 0,
        insights_upserted: 0,
        campaigns_upserted: 0,
        cross_layer_enriched: 0,
        model_version: BEHAVIORAL_MODEL_VERSION,
      };
    }

    const baselinesBySubject = new Map<string, BehavioralBaselineStats>();
    const teamAdminSet = new Set<string>();
    const idList = [...identitySubjectIds];

    if (idList.length > 0) {
      const baselineRows = await tx<{ subject_kind: string; subject_id: string; stats: unknown }[]>`
        select subject_kind, subject_id, stats
        from baselines
        where metric = ${BASELINE_METRIC} and window_name = ${BASELINE_WINDOW}
          and subject_id = any(${idList}::text[])`;
      for (const row of baselineRows) {
        const parsed = enrichedBaselineSchema.safeParse(row.stats);
        if (parsed.success) {
          baselinesBySubject.set(
            `${row.subject_kind}:${row.subject_id}`,
            toBehavioralBaselineStats(parsed.data)
          );
        }
      }

      const adminRows = await tx<{ kind: string; external_id: string }[]>`
        select kind, external_id
        from identities
        where team_admin = true and external_id = any(${idList}::text[])`;
      for (const row of adminRows) {
        teamAdminSet.add(`${row.kind}:${row.external_id}`);
      }
    }

    ctx.signal?.throwIfAborted();
    ctx.assertActive?.();

    // -----------------------------------------------------------------------
    // Live Cross-Layer Telemetry Fusion (SIEM, Active IOCs, eBPF EDR, Findings)
    // -----------------------------------------------------------------------
    interface RawSiemCrossRow {
      observed_at: Date;
      source_type: SiemSourceType;
      source_name: string;
      category: string;
      action: string;
      outcome: SiemOutcome;
      severity: Severity;
      host: string | null;
      actor: string | null;
      target: string | null;
      src_ip: string | null;
      dest_ip: string | null;
      http_path: string | null;
      http_status: number | null;
      waf_action: SiemWafAction | null;
      user_agent: string | null;
      tags: string[];
      indicators: string[];
      attrs: Record<string, unknown>;
      raw_digest: string;
    }

    interface RawEdrCrossRow {
      id: string;
      rule_id: string;
      hostname: string;
      container_id: string | null;
      severity: Severity;
      mitre_techniques: string[];
      runtime_evidence: Record<string, unknown>;
      event_count: number;
    }

    interface RawFindingCrossRow {
      id: string;
      severity: Severity;
      location: Record<string, unknown> | null;
      evidence: Record<string, unknown> | null;
      asset_key: string;
      asset_name: string;
      asset_kind: string;
      asset_attrs: Record<string, unknown> | null;
    }

    interface RawIocCrossRow {
      id: string;
      ioc_type: SiemIocType;
      ioc_value: string;
      severity: Severity;
      confidence: number;
      source: string;
      description: string | null;
      tags: string[];
      active: boolean;
      expires_at: Date | null;
    }

    const [siemRows, iocRows, edrRows, findingRows] = await Promise.all([
      tx<RawSiemCrossRow[]>`
        select observed_at, source_type, source_name, category, action, outcome, severity,
               host, actor, target, host(src_ip) as src_ip, host(dest_ip) as dest_ip,
               http_path, http_status, waf_action, user_agent, tags, indicators, attrs, raw_digest
        from (
          select id, observed_at, source_type, source_name, category, action, outcome, severity,
                 host, actor, target, src_ip, dest_ip,
                 http_path, http_status, waf_action, user_agent, tags, indicators, attrs, raw_digest
          from public.siem_events
          where observed_at >= ${since} and observed_at <= ${now}
            -- Flow logs name no account and would fill the limit. Only known bad addresses matter.
            and (source_type <> 'network_flow' or tags && '{ioc_hit}')
          order by observed_at desc, id desc
          limit ${CROSS_LAYER_SIEM_LIMIT}
        ) recent_siem
        order by observed_at asc, id asc`,
      tx<RawIocCrossRow[]>`
        select id, ioc_type, ioc_value, severity, confidence, source, description,
               tags, active, expires_at
        from public.siem_iocs
        where active and (expires_at is null or expires_at > ${now})
        limit ${CROSS_LAYER_IOCS_LIMIT}`,
      tx<RawEdrCrossRow[]>`
        select id, rule_id, hostname, container_id, severity, mitre_techniques,
               runtime_evidence, event_count
        from public.edr_detections
        where status in ('open', 'investigating')
          and last_seen_at >= ${since}
        order by last_seen_at desc
        limit ${CROSS_LAYER_EDR_LIMIT}`,
      tx<RawFindingCrossRow[]>`
        select f.id, f.severity, f.location, f.evidence,
               a.key as asset_key, a.name as asset_name, a.kind as asset_kind,
               a.attrs as asset_attrs
        from public.findings f
        join public.assets a on a.id = f.asset_id
        where f.status in ('open', 'triaged', 'awaiting_promotion')
        order by f.last_seen_at desc
        limit ${CROSS_LAYER_FINDINGS_LIMIT}`,
    ]);

    ctx.signal?.throwIfAborted();
    ctx.assertActive?.();

    // Matching, scoring and correlation never wait for I/O, and `behavior.analyze` runs them inside
    // the API process. After each slice, let other requests run and stop if this call was abandoned.
    let sliceStart = performance.now();
    const letOtherWorkRun = async (): Promise<void> => {
      if (performance.now() - sliceStart < ANALYSIS_SLICE_MS) return;
      await new Promise<void>((resolve) => setImmediate(resolve));
      ctx.signal?.throwIfAborted();
      ctx.assertActive?.();
      sliceStart = performance.now();
    };

    // Index subjects for O(1) cross-layer matching without cross-contaminating shared office /24s.
    const groupsByActor = new Map<string, SubjectGroup[]>();
    const groupsByIp = new Map<string, SubjectGroup[]>();
    const groupsByNetworkSubject = new Map<string, SubjectGroup[]>();
    const groupsByTarget = new Map<string, SubjectGroup[]>();
    const pushIdx = (map: Map<string, SubjectGroup[]>, key: string, grp: SubjectGroup) => {
      const k = key.trim().toLowerCase();
      if (!k) return;
      const list = map.get(k);
      if (list) {
        // One subject is indexed at a time, so if it is in the list already it is the last one.
        if (list.at(-1) !== grp) list.push(grp);
      } else {
        map.set(k, [grp]);
      }
    };

    for (const group of groups.values()) {
      await letOtherWorkRun();
      if (
        group.subject_kind === 'user' ||
        group.subject_kind === 'api_key' ||
        group.subject_kind === 'share_link'
      ) {
        pushIdx(groupsByActor, group.subject_id, group);
        pushIdx(groupsByActor, `${group.subject_kind}:${group.subject_id}`, group);
      } else if (group.subject_kind === 'network') {
        pushIdx(groupsByNetworkSubject, group.subject_id, group);
      } else if (group.subject_kind === 'target') {
        pushIdx(groupsByTarget, group.subject_id, group);
        pushIdx(groupsByTarget, stripTargetPrefix(group.subject_id), group);
      }
      for (const ip of group.ips) {
        pushIdx(groupsByIp, ip, group);
      }
      for (const tok of group.targetTokens) {
        pushIdx(groupsByTarget, tok, group);
      }
    }

    // Match SIEM events against active IOCs once for the batch.
    const iocHitDigests = new Set<string>();
    if (siemRows.length > 0 && iocRows.length > 0) {
      const iocEntries: SiemIocEntry[] = iocRows.map((r) => ({
        id: r.id,
        ioc_type: r.ioc_type,
        ioc_value: r.ioc_value,
        severity: r.severity,
        confidence: r.confidence,
        source: r.source,
        description: r.description,
        tags: r.tags,
        active: r.active,
        expires_at: r.expires_at,
      }));
      const normalizedForIoc: NormalizedSiemEvent[] = siemRows.map((row) => ({
        observed_at: row.observed_at.toISOString(),
        source_type: row.source_type,
        source_name: row.source_name,
        category: row.category,
        action: row.action,
        outcome: row.outcome,
        severity: row.severity,
        ...(row.host !== null ? { host: row.host } : {}),
        ...(row.actor !== null ? { actor: row.actor } : {}),
        ...(row.target !== null ? { target: row.target } : {}),
        ...(row.src_ip !== null ? { src_ip: row.src_ip } : {}),
        ...(row.dest_ip !== null ? { dest_ip: row.dest_ip } : {}),
        ...(row.http_path !== null ? { http_path: row.http_path } : {}),
        ...(row.http_status !== null ? { http_status: row.http_status } : {}),
        ...(row.waf_action !== null ? { waf_action: row.waf_action } : {}),
        ...(row.user_agent !== null ? { user_agent: row.user_agent } : {}),
        tags: row.tags,
        indicators: row.indicators,
        mitre_techniques: [],
        attrs: row.attrs,
        raw_digest: row.raw_digest,
      }));
      for (const hit of matchSiemIocs(normalizedForIoc, iocEntries, now)) {
        iocHitDigests.add(hit.event_digest);
      }
    }

    /**
     * What the matched SIEM rows say about one subject. Rows from a shared address that name no
     * actor count for every subject behind it, so they are kept once for the address: a copy for
     * each subject would take an entry for every pair of subject and row.
     */
    interface SiemMatches {
      members: readonly SubjectGroup[];
      rowCount: number;
      wafBlockCount: number;
      /** Position of the first blocked row, or infinity. */
      firstWafBlock: number;
      /** Positions of the WAF rows that were let through. */
      wafSuccesses: number[];
      iocHitCount: number;
      k8sOrCloudAdminCount: number;
      fingerprints: Array<{ ms: number; seq: number; ja3: string | null; ua: string | null }>;
      targets: Set<string>;
    }

    const siemByGroup = new Map<string, SiemMatches>();
    const siemBySharedIp = new Map<string, SiemMatches>();
    const matchesIn = (
      map: Map<string, SiemMatches>,
      key: string,
      members: readonly SubjectGroup[]
    ): SiemMatches => {
      let matches = map.get(key);
      if (!matches) {
        matches = {
          members,
          rowCount: 0,
          wafBlockCount: 0,
          firstWafBlock: Infinity,
          wafSuccesses: [],
          iocHitCount: 0,
          k8sOrCloudAdminCount: 0,
          fingerprints: [],
          targets: new Set<string>(),
        };
        map.set(key, matches);
      }
      return matches;
    };
    const siemBySuspiciousHost = new Map<string, Set<SiemMatches>>();

    const TYPED_ACTOR_PREFIXES = new Set(['user', 'admin', 'api_key', 'share_link']);

    for (const [position, row] of siemRows.entries()) {
      await letOtherWorkRun();
      const matched = new Set<SubjectGroup>();
      let shared: SiemMatches | null = null;
      if (row.actor) {
        const actorLower = row.actor.trim().toLowerCase();
        const exactMatches = groupsByActor.get(actorLower);
        if (exactMatches && exactMatches.length > 0) {
          for (const g of exactMatches) matched.add(g);
        } else {
          const colonIdx = actorLower.indexOf(':');
          if (colonIdx > 0 && colonIdx < actorLower.length - 1) {
            const prefix = actorLower.slice(0, colonIdx);
            const stripped = stripTargetPrefix(actorLower);
            if (prefix === 'admin') {
              for (const g of groupsByActor.get(`user:${stripped}`) ?? []) matched.add(g);
            } else if (!TYPED_ACTOR_PREFIXES.has(prefix)) {
              for (const g of groupsByActor.get(stripped) ?? []) matched.add(g);
            }
          }
        }
      }
      if (row.src_ip) {
        const normIp = normalizeIpAddress(row.src_ip);
        if (normIp) {
          const ipGroups = groupsByIp.get(normIp) ?? [];
          if (ipGroups.length === 1 && ipGroups[0]) {
            matched.add(ipGroups[0]);
          } else if (!row.actor && ipGroups.length > 1) {
            shared = matchesIn(siemBySharedIp, normIp, ipGroups);
          }
          const netPrefix = deriveNetworkPrefix(normIp);
          if (netPrefix) {
            for (const g of groupsByNetworkSubject.get(netPrefix.toLowerCase()) ?? []) {
              if (shared === null || !g.ips.has(normIp)) matched.add(g);
            }
          }
        }
      }
      if (matched.size === 0 && shared === null) {
        const targetCandidates = [row.host, row.target, row.http_path]
          .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
          .map((v) => v.trim().toLowerCase());
        for (const cand of targetCandidates) {
          for (const g of groupsByTarget.get(cand) ?? []) {
            if (g.subject_kind === 'target') matched.add(g);
          }
        }
      }
      if (matched.size === 0 && shared === null) continue;

      const isWaf = row.source_type === 'waf_http';
      const isWafBlocked =
        isWaf &&
        (row.outcome === 'blocked' ||
          row.waf_action === 'block' ||
          row.waf_action === 'rate_limit' ||
          row.http_status === 403 ||
          row.http_status === 429);
      const isWafSuccess =
        isWaf &&
        !isWafBlocked &&
        (row.outcome === 'success' ||
          (row.http_status !== null && row.http_status >= 200 && row.http_status < 300));
      const isIocHit =
        iocHitDigests.has(row.raw_digest) ||
        row.indicators.length > 0 ||
        row.tags.some((t) => IOC_SIGNAL_TAGS.has(t.toLowerCase()));
      const isCloudK8sAdmin = isCloudOrK8sAdminSiemEvent(row);
      const ja3Raw = pickJsonStr(row.attrs, ['ja3', 'ja3_hash', 'tls_ja3']);
      const ja3 = ja3Raw !== null && ja3Raw.length > 0 ? ja3Raw : null;
      const uaTrim = row.user_agent?.trim() ?? '';
      const ua = uaTrim.length > 0 ? uaTrim : null;
      const hasFp = ja3 !== null || ua !== null;
      const isSuspiciousSiem =
        isWafBlocked ||
        isIocHit ||
        isCloudK8sAdmin ||
        row.outcome === 'blocked' ||
        row.outcome === 'denied' ||
        row.outcome === 'failure' ||
        row.severity === 'high' ||
        row.severity === 'critical';

      const receivers = [...matched].map((g) => matchesIn(siemByGroup, g.groupKey, [g]));
      if (shared !== null) receivers.push(shared);
      for (const matches of receivers) {
        matches.rowCount += 1;
        if (isWafBlocked) {
          matches.wafBlockCount += 1;
          matches.firstWafBlock = Math.min(matches.firstWafBlock, position);
        } else if (isWafSuccess) {
          matches.wafSuccesses.push(position);
        }
        if (isIocHit) matches.iocHitCount += 1;
        if (isCloudK8sAdmin) matches.k8sOrCloudAdminCount += 1;
        if (hasFp) {
          matches.fingerprints.push({ ms: row.observed_at.getTime(), seq: position, ja3, ua });
        }
        if (row.host) {
          const hostLower = row.host.trim().toLowerCase();
          if (hostLower) {
            matches.targets.add(hostLower);
            if (isSuspiciousSiem) {
              const seen = siemBySuspiciousHost.get(hostLower);
              if (seen) seen.add(matches);
              else siemBySuspiciousHost.set(hostLower, new Set([matches]));
            }
          }
        }
        if (row.target) {
          const tgtLower = row.target.trim().toLowerCase();
          if (tgtLower) matches.targets.add(tgtLower);
        }
        if (row.http_path) {
          const qIdx = row.http_path.indexOf('?');
          const basePath = (qIdx >= 0 ? row.http_path.slice(0, qIdx) : row.http_path)
            .trim()
            .toLowerCase();
          if (basePath.length > 1) matches.targets.add(basePath);
        }
      }
    }

    const edrByGroup = new Map<string, { alertCount: number; hasPrivOrEscape: boolean }>();

    // Correlate recent open/investigating eBPF EDR detections to subjects.
    for (const det of edrRows) {
      await letOtherWorkRun();
      const matched = new Set<SubjectGroup>();
      const evActor = pickJsonStr(det.runtime_evidence, ['actor', 'user', 'actor_id']);
      if (evActor) {
        for (const g of groupsByActor.get(evActor.toLowerCase()) ?? []) matched.add(g);
      }
      const evIp = pickJsonStr(det.runtime_evidence, ['src_ip', 'dest_ip', 'ip']);
      if (evIp) {
        const normIp = normalizeIpAddress(evIp);
        if (normIp) {
          for (const g of groupsByIp.get(normIp) ?? []) matched.add(g);
          const netPrefix = deriveNetworkPrefix(normIp);
          if (netPrefix) {
            for (const g of groupsByNetworkSubject.get(netPrefix.toLowerCase()) ?? []) {
              matched.add(g);
            }
          }
        }
      }
      const hostLower = det.hostname.trim().toLowerCase();
      if (hostLower) {
        for (const g of groupsByTarget.get(hostLower) ?? []) matched.add(g);
        for (const matches of siemBySuspiciousHost.get(hostLower) ?? []) {
          for (const g of matches.members) matched.add(g);
        }
      }
      if (det.container_id) {
        for (const g of groupsByTarget.get(det.container_id.trim().toLowerCase()) ?? []) {
          matched.add(g);
        }
      }
      if (matched.size === 0) continue;

      const privOrEscape = isEdrPrivOrEscapeDetection(det);
      for (const group of matched) {
        const edr = edrByGroup.get(group.groupKey) ?? { alertCount: 0, hasPrivOrEscape: false };
        edr.alertCount += 1;
        if (privOrEscape) edr.hasPrivOrEscape = true;
        edrByGroup.set(group.groupKey, edr);
      }
    }

    // Build crown-jewel / high-risk target set from open findings.
    const sensitiveFindingTargets = new Set<string>();
    const addSensitiveTarget = (raw: string | null | undefined) => {
      if (!raw) return;
      const clean = raw.trim().toLowerCase();
      if (clean.length === 0) return;
      sensitiveFindingTargets.add(clean);
      const stripped = stripTargetPrefix(clean);
      if (stripped !== clean && stripped.length > 0) {
        sensitiveFindingTargets.add(stripped);
      }
    };
    for (const f of findingRows) {
      const isCrownJewelFinding =
        f.severity === 'critical' ||
        f.severity === 'high' ||
        f.asset_kind === 'database' ||
        f.asset_kind === 'runtime' ||
        f.asset_kind === 'container_image';
      if (!isCrownJewelFinding) continue;
      addSensitiveTarget(f.asset_key);
      addSensitiveTarget(f.asset_name);
      addSensitiveTarget(pickJsonStr(f.location, ['route', 'route_path', 'endpoint', 'http_path']));
      addSensitiveTarget(pickJsonStr(f.location, ['host', 'hostname', 'table', 'bucket']));
      addSensitiveTarget(
        pickJsonStr(f.evidence, [
          'route',
          'route_path',
          'endpoint',
          'http_path',
          'host',
          'hostname',
        ])
      );
      addSensitiveTarget(pickJsonStr(f.asset_attrs, ['host', 'hostname', 'route', 'table']));
    }

    // Compute peer-group median velocity per (source, subject_kind) and per-subject normalized action vectors.
    const peerRatesByCohort = new Map<string, number[]>();
    const normalizedActionByGroup = new Map<string, Map<string, number>>();
    const windowDurationHours = Math.max(0.01, windowMs / 3_600_000);

    for (const group of groups.values()) {
      const cohortKey = `${group.source}\0${group.subject_kind}`;
      const list = peerRatesByCohort.get(cohortKey) ?? [];
      list.push(group.events.length / windowDurationHours);
      peerRatesByCohort.set(cohortKey, list);

      const total = Math.max(1, group.events.length);
      const norm = new Map<string, number>();
      for (const [action, count] of group.actionCounts) {
        norm.set(action, count / total);
      }
      normalizedActionByGroup.set(group.groupKey, norm);
    }

    const peerMedianByCohort = new Map<string, { median: number; count: number }>();
    for (const [cohortKey, rates] of peerRatesByCohort) {
      if (rates.length >= 2) {
        peerMedianByCohort.set(cohortKey, {
          median: medianNumber(rates),
          count: rates.length,
        });
      }
    }

    // What is usual among people and among keys. The actions of administrators are compared with
    // those of other administrators, and their browsers and networks with everybody's.
    const activities = new Map<string, PeerActivity>();
    const habitGroups = new Map<string, PeerActivity[]>();
    const habitKeysOf = (group: SubjectGroup) => {
      const everybody = `${group.source}\0${group.subject_kind}`;
      const isAdmin =
        teamAdminSet.has(`${group.subject_kind}:${group.subject_id}`) ||
        group.events.some((event) => event.actor_kind === 'admin');
      return { everybody, role: `${everybody}\0${isAdmin ? 'admin' : 'member'}` };
    };
    for (const group of groups.values()) {
      if (group.subject_kind !== 'user' && group.subject_kind !== 'api_key') continue;
      const activity: PeerActivity = {
        clients: [
          ...new Map(
            group.events.map((event) => [`${event.user_agent ?? ''}\0${event.asn ?? ''}`, event])
          ).values(),
        ].map(({ user_agent, asn }) => ({ user_agent, asn })),
        action_counts: group.actionCounts,
        baseline: baselinesBySubject.get(`${group.subject_kind}:${group.subject_id}`) ?? null,
      };
      activities.set(group.groupKey, activity);
      for (const key of Object.values(habitKeysOf(group))) {
        const members = habitGroups.get(key);
        if (members) members.push(activity);
        else habitGroups.set(key, [activity]);
      }
    }
    const habitsByKey = new Map(
      [...habitGroups].map(([key, members]) => [key, collectPeerHabits(members)] as const)
    );
    const habitsFor = (group: SubjectGroup): PeerHabits | null => {
      const activity = activities.get(group.groupKey);
      if (!activity) return null;
      const keys = habitKeysOf(group);
      const everybody = habitsByKey.get(keys.everybody)?.without(activity);
      if (!everybody) return null;
      const role = habitsByKey.get(keys.role)?.without(activity);
      return { ...everybody, action_amounts: role?.action_amounts ?? {} };
    };

    const windowInput = (
      group: SubjectGroup,
      baseline: BehavioralBaselineStats | null,
      peer: BehavioralPeerStats
    ): BehavioralWindowInput => ({
      source: group.source,
      subject_kind: group.subject_kind,
      subject_id: group.subject_id,
      window_name: windowName,
      window_start_ms: since.getTime(),
      window_end_ms: now.getTime(),
      events: group.behavioralEvents,
      baseline,
      peer,
    });

    // Build per-subject CrossLayerBehavioralSignals object + summary counters.
    const buildCrossLayerForGroup = (
      group: SubjectGroup,
      baseline: BehavioralBaselineStats | null,
      habits: PeerHabits | null
    ): {
      signals: CrossLayerBehavioralSignals | null;
      enriched: boolean;
      meta: Record<string, number | boolean>;
    } => {
      const edr = edrByGroup.get(group.groupKey);
      const siem: SiemMatches[] = [];
      const own = siemByGroup.get(group.groupKey);
      if (own) siem.push(own);
      for (const ip of group.ips) {
        const shared = siemBySharedIp.get(ip);
        if (shared) siem.push(shared);
      }
      let siemRowCount = 0;
      let wafBlockCount = 0;
      let firstWafBlock = Infinity;
      let wafPostBlockSuccessCount = 0;
      let siemIocHitCount = 0;
      let siemK8sOrCloudAdminCount = 0;
      let findingSensitiveHits = 0;
      const allTargetTokens = new Set<string>(group.targetTokens);
      for (const matches of siem) {
        siemRowCount += matches.rowCount;
        wafBlockCount += matches.wafBlockCount;
        firstWafBlock = Math.min(firstWafBlock, matches.firstWafBlock);
        siemIocHitCount += matches.iocHitCount;
        siemK8sOrCloudAdminCount += matches.k8sOrCloudAdminCount;
        for (const t of matches.targets) allTargetTokens.add(t);
      }
      for (const { wafSuccesses } of siem) {
        for (const position of wafSuccesses) {
          if (position > firstWafBlock) wafPostBlockSuccessCount += 1;
        }
      }
      if (sensitiveFindingTargets.size > 0) {
        for (const tok of allTargetTokens) {
          if (
            sensitiveFindingTargets.has(tok) ||
            sensitiveFindingTargets.has(stripTargetPrefix(tok))
          ) {
            findingSensitiveHits += 1;
          }
        }
      }

      let sessionTransitions: number | undefined;
      let sessionTotal: number | undefined;
      const timeline: Array<ClientFingerprint & { ms: number; seq: number }> = siem.flatMap(
        (matches) => matches.fingerprints
      );
      if (timeline.length > 0) {
        let actSeq = siemRows.length;
        for (const ev of group.events) {
          const ua = ev.user_agent?.trim() ?? '';
          if (ua.length > 0) {
            timeline.push({ ms: ev.at.getTime(), seq: ++actSeq, ja3: null, ua, asn: ev.asn });
          }
        }
        timeline.sort((a, b) => a.ms - b.ms || a.seq - b.seq);
        sessionTransitions = countFingerprintChanges(
          timeline,
          clientsUsualInWindow(windowInput(group, baseline, { habits }))
        );
        sessionTotal = timeline.length;
      }

      const hasSiem = siemRowCount > 0;
      const hasFindings = findingSensitiveHits > 0;
      const enriched = hasSiem || edr !== undefined || hasFindings;

      if (!enriched) return { signals: null, enriched: false, meta: {} };

      const combinedCrownJewelCount = findingSensitiveHits + group.sensitiveTargetKindsCount;
      const combinedTotalTargets = Math.max(
        allTargetTokens.size,
        group.totalEventTargetsCount,
        combinedCrownJewelCount
      );

      const signals: CrossLayerBehavioralSignals = {
        ...(hasSiem
          ? {
              wafBlockCount,
              wafPostBlockSuccessCount,
              siemTotalCount: siemRowCount,
              siemIocHitCount,
              siemK8sOrCloudAdminCount,
            }
          : {}),
        ...(edr ? { edrAlertCount: edr.alertCount, edrHasPrivOrEscape: edr.hasPrivOrEscape } : {}),
        ...(sessionTransitions !== undefined && sessionTotal !== undefined
          ? {
              sessionFingerprintTransitions: sessionTransitions,
              sessionTotalEvents: sessionTotal,
            }
          : {}),
        ...(hasFindings
          ? {
              crownJewelTargetCount: combinedCrownJewelCount,
              totalTargetCount: combinedTotalTargets,
            }
          : {}),
      };

      const meta: Record<string, number | boolean> = {
        waf_blocks: wafBlockCount,
        waf_post_block_successes: wafPostBlockSuccessCount,
        edr_alerts: edr?.alertCount ?? 0,
        edr_priv_or_escape: edr?.hasPrivOrEscape ?? false,
        siem_events: siemRowCount,
        siem_ioc_hits: siemIocHitCount,
        siem_k8s_cloud_admin: siemK8sOrCloudAdminCount,
        crown_jewel_targets: findingSensitiveHits,
      };

      return { signals, enriched, meta };
    };

    // Pass 1: Extract 48-feature vectors with live cross-layer signals, run ML v2 ensemble scorer.
    interface EvaluatedGroup {
      groupKey: string;
      group: SubjectGroup;
      baseline: BehavioralBaselineStats | null;
      peer: {
        peer_median_events_per_hour?: number;
        peer_count?: number;
        peer_action_centroid?: Map<string, number> | null;
        peer_typical_distance?: number;
        habits: PeerHabits | null;
      };
      crossLayer: CrossLayerBehavioralSignals | null;
      crossLayerMeta: Record<string, number | boolean>;
      isTeamAdmin: boolean;
      isBenignPeer: boolean;
    }
    const evaluate = (item: Omit<EvaluatedGroup, 'groupKey' | 'isBenignPeer'>, signal = 0) => {
      const { group, baseline, peer, crossLayer } = item;
      const score = (
        events: readonly BehavioralEventInput[],
        signals: CrossLayerBehavioralSignals | null,
        fromUnknownClient = false
      ) => {
        const extracted = extractBehavioralFeatures({
          ...windowInput(group, baseline, peer),
          events,
          from_unknown_client: fromUnknownClient,
          crossLayer: signals,
          ...(signal > 0 ? { cross_actor: { shared_indicator_signal: signal } } : {}),
          is_team_admin: item.isTeamAdmin,
        });
        return { events, extracted, prediction: scoreBehavioralFeatures(extracted.vector) };
      };
      const all = score(group.behavioralEvents, crossLayer);
      // An intruder who does little hardly changes the score of a busy day, so judge them alone.
      const unknown = eventsOfUnknownClient(group.behavioralEvents, baseline, peer.habits);
      const isWhole = unknown.length === group.behavioralEvents.length;
      // Without a history, a subject that is unknown altogether is a new one.
      if (unknown.length === 0 || (isWhole && !baseline?.enough_history)) return all;
      const centroid = crossLayer?.peerActionCentroid;
      const signals = isWhole ? crossLayer : centroid ? { peerActionCentroid: centroid } : null;
      const alone = score(unknown, signals, true);
      if (!isAnomalous(alone.prediction) || !hasEnoughBehavioralEvidence(alone.extracted)) {
        return all;
      }
      // Of two findings, the one about the intruder says more, unless the whole day looks worse.
      return !isWhole &&
        isAnomalous(all.prediction) &&
        all.prediction.anomaly_score > alone.prediction.anomaly_score
        ? all
        : alone;
    };

    // Keep no features or predictions here. They take about 20 KB for each subject, and one window
    // can hold 50,000 subjects, which is more than the worker's memory.
    const evaluated = new Map<string, EvaluatedGroup>();
    const campaignInputs: ActorBehavioralSummary[] = [];
    let crossLayerEnrichedCount = 0;

    for (const [groupKey, group] of groups) {
      await letOtherWorkRun();
      const subjectRef = `${group.subject_kind}:${group.subject_id}`;
      const baseline = baselinesBySubject.get(subjectRef) ?? null;
      const cohort = peerMedianByCohort.get(`${group.source}\0${group.subject_kind}`);
      const habits = habitsFor(group);
      const peer = cohort
        ? { peer_median_events_per_hour: cohort.median, peer_count: cohort.count, habits }
        : { habits };
      const {
        signals: crossLayer,
        enriched,
        meta: crossLayerMeta,
      } = buildCrossLayerForGroup(group, baseline, habits);
      if (enriched) crossLayerEnrichedCount += 1;
      const isTeamAdmin = teamAdminSet.has(subjectRef);

      const item = { group, baseline, peer, crossLayer, crossLayerMeta, isTeamAdmin };
      // A device-specific lead must not link peers through the subject's other devices.
      const { events: judged, extracted, prediction } = evaluate(item);

      evaluated.set(groupKey, {
        ...item,
        groupKey,
        isBenignPeer:
          prediction.predicted_class === 'benign_routine' && prediction.anomaly_score < 45,
      });

      const networks = [
        ...new Set(
          judged
            .map((e) => e.network)
            .filter((n): n is string => typeof n === 'string' && n.length > 0)
        ),
      ];
      const asns = [
        ...new Set(judged.map((e) => e.asn).filter((a): a is number => typeof a === 'number')),
      ];
      const userAgents = [
        ...new Set(
          judged
            .map((e) => e.user_agent?.trim())
            .filter((u): u is string => typeof u === 'string' && u.length > 0)
        ),
      ];
      const targets = [
        ...new Set(
          judged
            .map((e) =>
              e.target_id ? (e.target_kind ? `${e.target_kind}:${e.target_id}` : e.target_id) : null
            )
            .filter((t): t is string => t !== null)
        ),
      ];
      const countries = [
        ...new Set(
          judged
            .map((e) => e.country)
            .filter((c): c is string => typeof c === 'string' && c.length === 2)
        ),
      ];

      campaignInputs.push({
        source: group.source,
        subject_kind: group.subject_kind,
        subject_id: group.subject_id,
        anomaly_score: prediction.anomaly_score,
        pattern_class: prediction.predicted_class,
        first_seen_at: extracted.firstEventAt ?? since,
        last_seen_at: extracted.lastEventAt ?? now,
        networks,
        asns,
        user_agents: userAgents,
        targets,
        countries,
        event_count: judged.length,
        enough_evidence: hasEnoughBehavioralEvidence(extracted),
      });
    }

    // Correlate cross-actor campaigns within each source and upsert `behavioral_campaigns`.
    const correlation = behavioralCampaignSteps(campaignInputs);
    let correlated = correlation.next();
    while (correlated.done !== true) {
      await letOtherWorkRun();
      correlated = correlation.next();
    }
    const campaigns = correlated.value;
    const actorCampaignSignal = new Map<string, number>();
    const actorCampaignId = new Map<string, string>();
    let campaignsUpserted = 0;
    const touchedCampaigns = new Set<string>();
    const storedKeys = await storedCampaignKeys(tx, campaigns);

    for (const camp of campaigns) {
      const cleanKey = storedKeys.get(camp) ?? stripControlChars(camp.campaign_key, 200);
      const cleanSource = stripControlChars(camp.source, 100);
      const cleanTitle = toAsciiClean(camp.title, 300) || 'Coordinated behavioral campaign';
      const cleanSummary = toAsciiClean(camp.summary, 4000) || cleanTitle;
      const [upserted] = await tx<{ id: string }[]>`
        insert into behavioral_campaigns (
          campaign_key, source, pattern_class, severity, status, title, summary,
          confidence, shared_indicators, actor_keys,
          first_seen_at, last_seen_at, updated_at
        )
        values (
          ${cleanKey}, ${cleanSource}, ${camp.pattern_class}, ${camp.severity}, 'active',
          ${cleanTitle}, ${cleanSummary}, ${camp.confidence},
          ${tx.json({
            networks: [...camp.shared_indicators.networks],
            asn_user_agents: [...camp.shared_indicators.asn_user_agents],
            targets: [...camp.shared_indicators.targets],
            countries: [...camp.shared_indicators.countries],
          })},
          ${[...camp.actor_keys]}::text[],
          ${camp.first_seen_at}, ${camp.last_seen_at}, ${now}
        )
        on conflict (campaign_key) do update set
          pattern_class = excluded.pattern_class,
          severity = excluded.severity,
          title = excluded.title,
          summary = excluded.summary,
          confidence = excluded.confidence,
          shared_indicators = excluded.shared_indicators,
          actor_keys = excluded.actor_keys,
          first_seen_at = least(behavioral_campaigns.first_seen_at, excluded.first_seen_at),
          last_seen_at = greatest(behavioral_campaigns.last_seen_at, excluded.last_seen_at),
          updated_at = excluded.updated_at
        returning id`;
      if (upserted) {
        touchedCampaigns.add(upserted.id);
        campaignsUpserted += 1;
        for (const actorKey of camp.actor_keys) {
          const refKey = `${cleanSource}\0${actorKey}`;
          const signal = camp.per_actor_signal[actorKey] ?? 0;
          const prevSignal = actorCampaignSignal.get(refKey) ?? 0;
          if (signal >= prevSignal) {
            actorCampaignSignal.set(refKey, signal);
            actorCampaignId.set(refKey, upserted.id);
          }
        }
      }
    }

    // Build robust leave-one-out peer action centroids from Pass-1 benign peers so
    // compromised actors never distort a small cohort's normal peer baseline.
    interface PeerActionBucket {
      readonly members: Set<string>;
      readonly weights: Map<string, number>;
    }
    const benignCohortActions = new Map<string, PeerActionBucket>();
    const benignKindActions = new Map<string, PeerActionBucket>();
    const addBenignToBucket = (
      buckets: Map<string, PeerActionBucket>,
      key: string,
      groupKey: string,
      norm: Map<string, number>
    ) => {
      let bucket = buckets.get(key);
      if (!bucket) {
        bucket = { members: new Set<string>(), weights: new Map<string, number>() };
        buckets.set(key, bucket);
      }
      bucket.members.add(groupKey);
      for (const [action, weight] of norm) {
        bucket.weights.set(action, (bucket.weights.get(action) ?? 0) + weight);
      }
    };

    for (const item of evaluated.values()) {
      if (!item.isBenignPeer) continue;
      const norm = normalizedActionByGroup.get(item.groupKey);
      if (!norm) continue;
      const cohortKey = `${item.group.source}\0${item.group.subject_kind}`;
      addBenignToBucket(benignCohortActions, cohortKey, item.groupKey, norm);
      addBenignToBucket(benignKindActions, item.group.subject_kind, item.groupKey, norm);
    }

    /** The average of a bucket without one group, or null when nobody else is in it. */
    const centroidWithout = (
      bucket: PeerActionBucket | undefined,
      groupKey: string
    ): Map<string, number> | null => {
      if (!bucket) return null;
      const own = bucket.members.has(groupKey) ? normalizedActionByGroup.get(groupKey) : undefined;
      const peerCount = bucket.members.size - (bucket.members.has(groupKey) ? 1 : 0);
      if (peerCount <= 0) return null;
      const centroid = new Map<string, number>();
      for (const [action, sumWeight] of bucket.weights) {
        const remainder = sumWeight - (own?.get(action) ?? 0);
        if (remainder > 1e-9) centroid.set(action, remainder / peerCount);
      }
      return centroid.size > 0 ? centroid : null;
    };

    const typicalDistances = new Map<PeerActionBucket, number>();
    const typicalDistanceIn = async (bucket: PeerActionBucket): Promise<number> => {
      let typical = typicalDistances.get(bucket);
      if (typical === undefined) {
        const distances: number[] = [];
        for (const member of bucket.members) {
          await letOtherWorkRun();
          distances.push(
            computePeerGroupCosineDistance(
              normalizedActionByGroup.get(member),
              centroidWithout(bucket, member)
            )
          );
        }
        typical = medianNumber(distances);
        typicalDistances.set(bucket, typical);
      }
      return typical;
    };

    const peersOf = async (
      group: SubjectGroup
    ): Promise<{ centroid: Map<string, number>; typicalDistance: number } | null> => {
      const cohort = benignCohortActions.get(`${group.source}\0${group.subject_kind}`);
      for (const bucket of [cohort, benignKindActions.get(group.subject_kind)]) {
        const centroid = centroidWithout(bucket, group.groupKey);
        if (bucket && centroid) {
          return { centroid, typicalDistance: await typicalDistanceIn(bucket) };
        }
      }
      return null;
    };

    // Pass 2: Re-score actors with robust benign peer centroids and/or campaign signals, then upsert profiles and insights.
    let profilesUpdated = 0;
    let insightsUpserted = 0;

    for (const item of evaluated.values()) {
      ctx.signal?.throwIfAborted();
      ctx.assertActive?.();

      const { group } = item;
      const actorRef = `${group.source}\0${group.subject_kind}:${group.subject_id}`;
      const campaignSignal = actorCampaignSignal.get(actorRef) ?? 0;
      const peers = await peersOf(group);
      const withPeers =
        peers === null
          ? item
          : {
              ...item,
              peer: {
                ...item.peer,
                peer_action_centroid: peers.centroid,
                peer_typical_distance: peers.typicalDistance,
              },
              crossLayer: { ...item.crossLayer, peerActionCentroid: peers.centroid },
            };
      const rescore = (signal: number) => evaluate(withPeers, signal);
      // Whole offices share a browser and an operator, so one suspicious user can link all of them.
      // Someone with routine activity of their own keeps the score of that activity, also when the
      // campaign alone would turn it into an attack. The campaign still lists them.
      const own = rescore(0);
      const routine =
        own.prediction.predicted_class === 'benign_routine' && !isAnomalous(own.prediction);
      const scored = campaignSignal > 0 && !routine ? rescore(campaignSignal) : own;
      const { events: judged, extracted, prediction } = scored;

      const mappedAttributions = mapMlAttributions(
        prediction.top_attributions,
        prediction.predicted_class
      );
      const mappedCounterfactuals = mapCounterfactuals(prediction.counterfactuals);
      const featureVectorObj: Record<string, number> = { ...extracted.features };
      const baselineDeviationsObj = {
        ...extracted.baselineDeviations,
        scored_event_count: judged.length,
        window_event_count: group.events.length,
        novel_countries: [...extracted.baselineDeviations.novel_countries],
        novel_asns: [...extracted.baselineDeviations.novel_asns],
        novel_networks: [...extracted.baselineDeviations.novel_networks],
        uncertainty_band: prediction.uncertainty_band,
        ensemble_agreement: round4(prediction.ensemble_agreement),
      };

      await tx`
        insert into behavioral_profiles (
          source, subject_kind, subject_id, window_name,
          anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error,
          epistemic_uncertainty, mahalanobis_distance, counterfactuals,
          feature_vector, top_attributions, baseline_deviations,
          model_version, event_count, computed_at
        )
        values (
          ${group.source}, ${group.subject_kind}, ${group.subject_id}, ${windowName},
          ${prediction.anomaly_score}, ${prediction.predicted_class},
          ${round4(prediction.confidence)}, ${round4(prediction.autoencoder_error)},
          ${round4(prediction.epistemic_uncertainty)}, ${round4(prediction.mahalanobis_distance)},
          ${tx.json(mappedCounterfactuals)},
          ${tx.json(featureVectorObj)}, ${tx.json(mappedAttributions)},
          ${tx.json(baselineDeviationsObj)}, ${prediction.model_version},
          ${group.events.length}, ${now}
        )
        on conflict (source, subject_kind, subject_id, window_name) do update set
          anomaly_score = excluded.anomaly_score,
          ml_pattern_class = excluded.ml_pattern_class,
          ml_confidence = excluded.ml_confidence,
          autoencoder_error = excluded.autoencoder_error,
          epistemic_uncertainty = excluded.epistemic_uncertainty,
          mahalanobis_distance = excluded.mahalanobis_distance,
          counterfactuals = excluded.counterfactuals,
          feature_vector = excluded.feature_vector,
          top_attributions = excluded.top_attributions,
          baseline_deviations = excluded.baseline_deviations,
          model_version = excluded.model_version,
          event_count = excluded.event_count,
          computed_at = excluded.computed_at`;
      profilesUpdated += 1;

      // The profile keeps the score. An insight asks a person to look, so it needs more to go on.
      if (!isAnomalous(prediction) || !hasEnoughBehavioralEvidence(extracted)) continue;

      const { markov, impossibleTravel, beaconing } = extracted;
      const firstSeenAt = extracted.firstEventAt ?? group.events[0]?.at ?? now;
      const lastSeenAt = extracted.lastEventAt ?? group.events.at(-1)?.at ?? firstSeenAt;
      const orderedLastSeen =
        lastSeenAt.getTime() >= firstSeenAt.getTime() ? lastSeenAt : firstSeenAt;
      const stored = continuedInsight(
        await storedInsights(tx, group, windowName, since),
        prediction.predicted_class,
        orderedLastSeen
      );
      const { severity, reason: severityReason } = deriveInsightSeverity(prediction, extracted);
      // Preserve the more serious label when the class changes. A larger anomaly score
      // does not outweigh stronger evidence of impact. Never extend a review to an unseen label.
      if (
        stored?.status === 'open' &&
        stored.pattern_class !== prediction.predicted_class &&
        (SEVERITIES.indexOf(stored.severity) > SEVERITIES.indexOf(severity) ||
          (stored.severity === severity &&
            stored.pattern_class !== 'benign_routine' &&
            (prediction.predicted_class === 'benign_routine' ||
              prediction.anomaly_score < stored.anomaly_score)))
      ) {
        await tx`
          update behavioral_insights set
            last_seen_at = greatest(last_seen_at, ${orderedLastSeen}),
            updated_at = greatest(${now}, updated_at + interval '1 millisecond')
          where fingerprint = ${stored.fingerprint}`;
        insightsUpserted += 1;
        continue;
      }
      const earlierClasses = (stored?.classes ?? []).filter(
        (patternClass) => patternClass !== prediction.predicted_class
      );
      const fingerprint =
        stored?.fingerprint ??
        insightFingerprint(
          group.source,
          group.subject_kind,
          group.subject_id,
          prediction.predicted_class,
          windowName,
          orderedLastSeen
        );
      const mitreTechniques = [
        ...new Set([...markov.mitreTechniques, ...PATTERN_CLASS_MITRE[prediction.predicted_class]]),
      ].sort();
      const killChainStages = [...markov.matchedStages];

      const classLabel = PATTERN_CLASS_LABELS[prediction.predicted_class];
      const title =
        stripControlChars(
          `${classLabel} detected for ${group.subject_kind} ${group.subject_id}`,
          300
        ) || `${classLabel} detected`;

      const isPart = judged.length < group.events.length;
      const diagSummary = [
        ...(isPart
          ? [
              `These come from a browser and a network operator that are both new for this subject, and were scored without its other ${group.events.length - judged.length} events.`,
            ]
          : []),
        ...(earlierClasses.length > 0
          ? [
              `Earlier runs rated it as: ${earlierClasses.map((patternClass) => PATTERN_CLASS_LABELS[patternClass]).join(', ')}.`,
            ]
          : []),
        severityReason,
        ...extracted.diagnostics.slice(0, 3),
      ].join(' ');
      const confidencePct = Math.round(prediction.confidence * 100);
      const oodNote = prediction.is_ood_anomaly
        ? ' Autoencoder/Mahalanobis OOD anomaly threshold exceeded.'
        : '';
      const rawSummary =
        `${classLabel} observed across ${judged.length} events in ${group.source} ` +
        `(anomaly score ${prediction.anomaly_score}/100, ML confidence ${confidencePct}%, ` +
        `autoencoder error ${round4(prediction.autoencoder_error)}, ` +
        `mahalanobis ${round4(prediction.mahalanobis_distance)}, ` +
        `uncertainty ${prediction.uncertainty_band}).` +
        oodNote +
        (diagSummary.length > 0 ? ` ${diagSummary}` : '');
      const summary = toAsciiClean(rawSummary, 4000) || title;

      const evidencePayload = {
        window: windowName,
        event_count: judged.length,
        pattern_classes: [...earlierClasses, prediction.predicted_class],
        model_version: prediction.model_version,
        is_ood_anomaly: prediction.is_ood_anomaly,
        epistemic_uncertainty: round4(prediction.epistemic_uncertainty),
        uncertainty_band: prediction.uncertainty_band,
        ensemble_agreement: round4(prediction.ensemble_agreement),
        mahalanobis_distance: round4(prediction.mahalanobis_distance),
        mahalanobis_score: round4(prediction.mahalanobis_score),
        classifier_anomaly_score: round4(prediction.classifier_anomaly_score),
        autoencoder_anomaly_score: round4(prediction.autoencoder_anomaly_score),
        baseline_deviations: baselineDeviationsObj,
        spectral: {
          fft_beaconing_power: extracted.spectral.fft_beaconing_power,
          spectral_snr: extracted.spectral.spectral_snr,
          dominant_period_seconds: extracted.spectral.dominant_period_seconds,
          inter_arrival_entropy: extracted.spectral.inter_arrival_entropy,
          is_periodic: extracted.spectral.is_periodic,
          summary: extracted.spectral.summary,
        },
        severity_reason: severityReason,
        cross_layer: isPart ? {} : item.crossLayerMeta,
        diagnostics: [...extracted.diagnostics].slice(0, 10),
        impossible_travel: {
          score: impossibleTravel.score,
          max_speed_kmh: impossibleTravel.maxSpeedKmh,
          vpn_mitigated: impossibleTravel.vpnMitigated,
          summary: impossibleTravel.summary,
        },
        beaconing: {
          is_beaconing: beaconing.isBeaconing,
          regularity: beaconing.beaconingRegularity,
          inter_arrival_cv: beaconing.interArrivalCv,
          dominant_period_ms: beaconing.dominantPeriodMs,
          summary: beaconing.summary,
        },
        markov: {
          surprise: markov.markovTransitionSurprise,
          kill_chain_depth: markov.killChainDepth,
          surprising_transitions: markov.surprisingTransitions.slice(0, 5).map((t) => ({
            from_action: t.fromAction,
            to_action: t.toAction,
            surprise: t.surprise,
          })),
        },
      };

      const eventIds = judged
        .slice(0, INSIGHT_EVENT_IDS_MAX)
        .flatMap((e) => (e.id === undefined ? [] : [e.id]));
      const campaignId = actorCampaignId.get(actorRef) ?? null;
      if (stored?.campaign_id && campaignId && stored.campaign_id !== campaignId) {
        touchedCampaigns.add(stored.campaign_id);
      }

      await tx`
        insert into behavioral_insights (
          fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
          anomaly_score, ml_confidence, autoencoder_error,
          epistemic_uncertainty, mahalanobis_distance, counterfactuals,
          markov_surprise, beaconing_score,
          kill_chain_stages, mitre_techniques, title, summary, feature_attributions,
          evidence, event_ids, model_version, campaign_id,
          first_seen_at, last_seen_at, created_at, updated_at
        )
        values (
          ${fingerprint}, ${group.source}, ${group.subject_kind}, ${group.subject_id},
          ${prediction.predicted_class}, ${severity}, 'open',
          ${prediction.anomaly_score}, ${round4(prediction.confidence)},
          ${round4(prediction.autoencoder_error)},
          ${round4(prediction.epistemic_uncertainty)}, ${round4(prediction.mahalanobis_distance)},
          ${tx.json(mappedCounterfactuals)},
          ${round4(markov.markovTransitionSurprise)},
          ${round4(beaconing.beaconingRegularity)},
          ${killChainStages}::text[], ${mitreTechniques}::text[],
          ${title}, ${summary}, ${tx.json(mappedAttributions)},
          ${tx.json(evidencePayload)}, ${eventIds}::bigint[],
          ${prediction.model_version}, ${campaignId},
          ${firstSeenAt}, ${orderedLastSeen}, ${now}, ${now}
        )
        on conflict (fingerprint) do update set
          pattern_class = excluded.pattern_class,
          severity = excluded.severity,
          -- Severity follows the current evaluation down as well as up, so compare it with what
          -- the operator reviewed, not with the previous evaluation.
          status = case
            when behavioral_insights.status in ('dismissed', 'acknowledged')
              and array_position(array['info','low','medium','high','critical']::text[], excluded.severity)
                > array_position(
                  array['info','low','medium','high','critical']::text[],
                  coalesce(behavioral_insights.reviewed_severity, behavioral_insights.severity)
                )
            then 'open'
            else behavioral_insights.status
          end,
          anomaly_score = excluded.anomaly_score,
          ml_confidence = excluded.ml_confidence,
          autoencoder_error = excluded.autoencoder_error,
          epistemic_uncertainty = excluded.epistemic_uncertainty,
          mahalanobis_distance = excluded.mahalanobis_distance,
          counterfactuals = excluded.counterfactuals,
          markov_surprise = excluded.markov_surprise,
          beaconing_score = excluded.beaconing_score,
          kill_chain_stages = excluded.kill_chain_stages,
          mitre_techniques = excluded.mitre_techniques,
          title = excluded.title,
          summary = excluded.summary,
          feature_attributions = excluded.feature_attributions,
          evidence = excluded.evidence,
          event_ids = excluded.event_ids,
          model_version = excluded.model_version,
          campaign_id = coalesce(excluded.campaign_id, behavioral_insights.campaign_id),
          first_seen_at = least(behavioral_insights.first_seen_at, excluded.first_seen_at),
          last_seen_at = greatest(behavioral_insights.last_seen_at, excluded.last_seen_at),
          updated_at = greatest(excluded.updated_at, behavioral_insights.updated_at + interval '1 millisecond')`;
      insightsUpserted += 1;
    }

    ctx.signal?.throwIfAborted();
    ctx.assertActive?.();

    // Membership is broader than evidence. Count links only after all moves and upserts.
    if (touchedCampaigns.size > 0) {
      await tx`
        update behavioral_campaigns c set insight_count = (
          select count(*)::int from behavioral_insights i where i.campaign_id = c.id
        ) where c.id = any(${[...touchedCampaigns]}::uuid[])`.signal(ctx.signal);
    }
    return {
      window: windowName,
      profiles_updated: profilesUpdated,
      insights_upserted: insightsUpserted,
      campaigns_upserted: campaignsUpserted,
      cross_layer_enriched: crossLayerEnrichedCount,
      model_version: BEHAVIORAL_MODEL_VERSION,
    };
  };

  if ('savepoint' in ctx.db) {
    return execute(ctx.db);
  }
  return ctx.db.begin(execute);
}

async function resolveReviewerAccountId(ctx: HandlerCtx): Promise<string | null> {
  if (ctx.actor.kind === 'account') return ctx.actor.id;
  if (ctx.actor.kind === 'token') {
    const [row] = await ctx.db<{ id: string }[]>`
      select id from accounts where id = ${ctx.actor.ownerAccountId} limit 1`;
    return row?.id ?? null;
  }
  return null;
}

export const feedbackCalibrationClassSchema = z.object({
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  reviewed: z.int().min(0),
  confirmed: z.int().min(0),
  dismissed: z.int().min(0),
  precision: z.number().nullable(),
});
export type FeedbackCalibrationClass = z.output<typeof feedbackCalibrationClassSchema>;

export const feedbackCalibrationSchema = z.object({
  reviewed_count: z.int().min(0),
  promoted_count: z.int().min(0),
  acknowledged_count: z.int().min(0),
  dismissed_count: z.int().min(0),
  empirical_precision: z.number().nullable(),
  by_class: z.array(feedbackCalibrationClassSchema),
});
export type FeedbackCalibration = z.output<typeof feedbackCalibrationSchema>;

export const behaviorModelInfo = defineCapability({
  name: 'behavior.model_info',
  title: 'Inspect behavioral ML model metadata',
  description:
    'Returns version, SHA-256 weight digest, 48-feature count, 16 pattern classes, 3-member ensemble details, local deterministic zero-egress execution status, held-out evaluation metrics (including Mahalanobis OOD AUROC), and live operator feedback calibration statistics.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({}),
  output: z.object({
    model_version: z.string(),
    weights_sha256: z.string(),
    feature_count: z.int(),
    pattern_classes: z.array(z.string()),
    ensemble_members: z.int().min(1),
    inference_mode: z.literal('deterministic_local_zero_egress'),
    cost_micros: z.literal(0),
    metrics: z.object({
      macro_f1: z.number(),
      calibration_ece: z.number(),
      hard_negative_fpr: z.number(),
      ood_auroc: z.number(),
      mahalanobis_auroc: z.number(),
    }),
    feedback_calibration: feedbackCalibrationSchema,
  }),
  async handler({ db }) {
    const meta = getBehavioralModelMetadata();
    const classRows = await db<
      {
        pattern_class: BehavioralPatternClass;
        promoted: number;
        acknowledged: number;
        dismissed: number;
      }[]
    >`
      select
        pattern_class,
        count(*) filter (where status = 'promoted_to_case')::int as promoted,
        count(*) filter (where status = 'acknowledged')::int as acknowledged,
        count(*) filter (where status = 'dismissed')::int as dismissed
      from behavioral_insights
      where status in ('promoted_to_case', 'acknowledged', 'dismissed')
      group by pattern_class
      order by count(*) desc, pattern_class asc`;

    let promotedTotal = 0;
    let acknowledgedTotal = 0;
    let dismissedTotal = 0;
    const byClass: FeedbackCalibrationClass[] = [];

    for (const row of classRows) {
      const confirmed = row.promoted + row.acknowledged;
      const reviewed = confirmed + row.dismissed;
      promotedTotal += row.promoted;
      acknowledgedTotal += row.acknowledged;
      dismissedTotal += row.dismissed;
      byClass.push({
        pattern_class: row.pattern_class,
        reviewed,
        confirmed,
        dismissed: row.dismissed,
        precision: reviewed > 0 ? round4(confirmed / reviewed) : null,
      });
    }

    const reviewedTotal = promotedTotal + acknowledgedTotal + dismissedTotal;
    const confirmedTotal = promotedTotal + acknowledgedTotal;

    return {
      model_version: meta.model_version,
      weights_sha256: meta.weights_sha256,
      feature_count: meta.feature_count,
      pattern_classes: [...BEHAVIORAL_PATTERN_CLASSES],
      ensemble_members: meta.ensemble_members,
      inference_mode: 'deterministic_local_zero_egress' as const,
      cost_micros: 0 as const,
      metrics: {
        macro_f1: meta.evaluation_summary.test_macro_f1,
        calibration_ece: meta.evaluation_summary.test_ece_calibrated,
        hard_negative_fpr: meta.evaluation_summary.hard_negative_fpr,
        ood_auroc: meta.evaluation_summary.ood_composite_auroc,
        mahalanobis_auroc: meta.evaluation_summary.ood_mahalanobis_auroc,
      },
      feedback_calibration: {
        reviewed_count: reviewedTotal,
        promoted_count: promotedTotal,
        acknowledged_count: acknowledgedTotal,
        dismissed_count: dismissedTotal,
        empirical_precision: reviewedTotal > 0 ? round4(confirmedTotal / reviewedTotal) : null,
        by_class: byClass,
      },
    };
  },
});

export const behaviorAnalyze = defineCapability({
  name: 'behavior.analyze',
  title: 'Run behavioral intelligence analysis',
  description:
    'Evaluates recent stored activity events fused with SIEM telemetry, eBPF EDR detections, and open findings across subjects with the local 48-feature v2 behavioral ML ensemble, spectral DFT beaconing, EWMA acceleration, peer-group action centroids, Markov kill-chain analysis, impossible-travel scoring, and multi-actor campaign correlation, updating profiles, campaigns, and anomaly insights.',
  scope: 'run',
  write: true,
  mcp: false,
  input: z.strictObject({
    window: z.enum(BEHAVIORAL_WINDOWS).default('24h'),
    source: storedTextSchema(1, 100).optional(),
  }),
  output: z.object({
    window: z.enum(BEHAVIORAL_WINDOWS),
    profiles_updated: z.int().min(0),
    insights_upserted: z.int().min(0),
    campaigns_upserted: z.int().min(0),
    cross_layer_enriched: z.int().min(0),
    model_version: z.string(),
  }),
  handler(ctx, input) {
    return runBehavioralAnalysis(ctx, {
      window: input.window,
      ...(input.source !== undefined ? { source: input.source } : {}),
    });
  },
});

export const behaviorInsightsList = defineCapability({
  name: 'behavior.insights_list',
  title: 'List behavioral insights',
  description:
    'Lists stored behavioral ML and statistical anomaly insights ordered by anomaly score and recency, including epistemic uncertainty, Mahalanobis OOD distance, counterfactuals, and spectral beaconing metadata, with filters for status, pattern class, severity, subject, linked case, and minimum score.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    status: z.enum(BEHAVIORAL_INSIGHT_STATUSES).optional(),
    pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES).optional(),
    severity: z.enum(SEVERITIES).optional(),
    subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS).optional(),
    subject_id: storedTextSchema(1, 300).optional(),
    case_id: z.guid().optional(),
    min_score: z.int().min(0).max(100).optional(),
    limit: z.int().min(1).max(100).default(50),
  }),
  output: z.object({
    items: z.array(behavioralInsightViewSchema),
    total: z.int().min(0),
    open_count: z.int().min(0),
    high_or_critical_count: z.int().min(0),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select id, fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
             anomaly_score, ml_confidence, autoencoder_error,
             epistemic_uncertainty, mahalanobis_distance, counterfactuals,
             markov_surprise, beaconing_score,
             kill_chain_stages, mitre_techniques, title, summary, feature_attributions,
             evidence->'spectral' as spectral_meta,
             evidence->'baseline_deviations' as baseline_meta,
             evidence->>'uncertainty_band' as stored_uncertainty_band,
             case_id, campaign_id, model_version, first_seen_at, last_seen_at,
             updated_at, reviewed_at, review_note
      from behavioral_insights
      where true
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
        ${input.pattern_class === undefined ? db`` : db`and pattern_class = ${input.pattern_class}`}
        ${input.severity === undefined ? db`` : db`and severity = ${input.severity}`}
        ${input.subject_kind === undefined ? db`` : db`and subject_kind = ${input.subject_kind}`}
        ${input.subject_id === undefined ? db`` : db`and subject_id = ${input.subject_id}`}
        ${input.case_id === undefined ? db`` : db`and case_id = ${input.case_id}`}
        ${input.min_score === undefined ? db`` : db`and anomaly_score >= ${input.min_score}`}
      order by anomaly_score desc, last_seen_at desc, id desc
      limit ${input.limit}`;

    const [filteredTotal] = await db<{ total: number }[]>`
      select count(*)::int as total
      from behavioral_insights
      where true
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
        ${input.pattern_class === undefined ? db`` : db`and pattern_class = ${input.pattern_class}`}
        ${input.severity === undefined ? db`` : db`and severity = ${input.severity}`}
        ${input.subject_kind === undefined ? db`` : db`and subject_kind = ${input.subject_kind}`}
        ${input.subject_id === undefined ? db`` : db`and subject_id = ${input.subject_id}`}
        ${input.case_id === undefined ? db`` : db`and case_id = ${input.case_id}`}
        ${input.min_score === undefined ? db`` : db`and anomaly_score >= ${input.min_score}`}`;

    const [summaryCounts] = await db<{ open_count: number; high_or_critical_count: number }[]>`
      select
        count(*) filter (where status = 'open')::int as open_count,
        count(*) filter (where status = 'open' and severity in ('high', 'critical'))::int as high_or_critical_count
      from behavioral_insights
      where true
        ${input.subject_kind === undefined ? db`` : db`and subject_kind = ${input.subject_kind}`}
        ${input.subject_id === undefined ? db`` : db`and subject_id = ${input.subject_id}`}
        ${input.case_id === undefined ? db`` : db`and case_id = ${input.case_id}`}`;

    return {
      items: rows.map(toInsightView),
      total: filteredTotal?.total ?? 0,
      open_count: summaryCounts?.open_count ?? 0,
      high_or_critical_count: summaryCounts?.high_or_critical_count ?? 0,
    };
  },
});

export const behaviorInsightGet = defineCapability({
  name: 'behavior.insight_get',
  title: 'Get a behavioral insight',
  description:
    'Returns one behavioral insight with its full structured evidence payload, epistemic uncertainty, Mahalanobis OOD distance, counterfactuals, spectral beaconing metadata, feature attributions, kill-chain stages, MITRE ATT&CK techniques, and referenced event identifiers.',
  scope: 'read',
  write: false,
  mcp: true,
  input: z.strictObject({ id: z.guid() }),
  output: behavioralInsightViewSchema.extend({
    evidence: untrustedTextSchema,
    event_ids: z.array(z.string()),
  }),
  async handler(ctx, input) {
    const [row] = await ctx.db`
      select id, fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
             anomaly_score, ml_confidence, autoencoder_error,
             epistemic_uncertainty, mahalanobis_distance, counterfactuals,
             markov_surprise, beaconing_score,
             kill_chain_stages, mitre_techniques, title, summary, feature_attributions,
             evidence, event_ids::text[] as event_ids, case_id, campaign_id, model_version,
             first_seen_at, last_seen_at, updated_at, reviewed_at, review_note
      from behavioral_insights
      where id = ${input.id}`;
    if (!row) throw new PanoptesError('not_found', 'no behavioral insight has this id');
    const parsed = rawInsightDetailRowSchema.parse(row);
    return {
      ...toInsightView(parsed),
      evidence: untrustedJson(parsed.evidence),
      event_ids: parsed.event_ids,
    };
  },
});

const expectedInsightUpdate = z.iso
  .datetime({ offset: true })
  .optional()
  .describe(
    'Send the updated_at value you reviewed. If the insight changed, reload it before deciding again.'
  );

// All writers advance updated_at by at least one JavaScript clock tick, even when a
// long-running analysis and a review share a timestamp. Check under the row lock.
function checkInsightUpdate(expected: string | undefined, current: Date) {
  if (expected !== undefined && Date.parse(expected) !== current.getTime()) {
    throw new PanoptesError('conflict', 'the behavioral insight changed after it was loaded');
  }
}

export const behaviorInsightReview = defineCapability({
  name: 'behavior.insight_review',
  title: 'Review a behavioral insight',
  description:
    'Updates the triage status of a behavioral insight to open, acknowledged, or dismissed, recording an optional operator review note and timestamp. An acknowledged or dismissed insight reopens if it later becomes more severe than when it was reviewed.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    status: z.enum(['open', 'acknowledged', 'dismissed']),
    pattern_class: z
      .enum(BEHAVIORAL_PATTERN_CLASSES)
      .optional()
      .describe(
        'The pattern class that the reviewer saw. The review fails with a conflict when a later analysis has changed it.'
      ),
    expected_updated_at: expectedInsightUpdate,
    note: trimmedNoteSchema().optional(),
  }),
  output: z.object({
    id: z.guid(),
    status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
    reviewed_at: z.date(),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const [existing] = await db<
      { id: string; status: string; pattern_class: string; updated_at: Date }[]
    >`
      select id, status, pattern_class, updated_at from behavioral_insights where id = ${input.id} for update`;
    if (!existing) throw new PanoptesError('not_found', 'no behavioral insight has this id');
    checkInsightUpdate(input.expected_updated_at, existing.updated_at);
    if (existing.status === 'promoted_to_case') {
      throw new PanoptesError('conflict', 'this behavioral insight has already been promoted');
    }
    if (input.pattern_class !== undefined && input.pattern_class !== existing.pattern_class) {
      throw new PanoptesError(
        'conflict',
        'a later analysis has changed the pattern class of this behavioral insight'
      );
    }
    const reviewerId = await resolveReviewerAccountId(ctx);
    const [updated] = await db<
      {
        id: string;
        status: (typeof BEHAVIORAL_INSIGHT_STATUSES)[number];
        reviewed_at: Date;
      }[]
    >`
      update behavioral_insights
      set status = ${input.status},
          reviewed_by_account_id = ${reviewerId},
          reviewed_at = ${now},
          reviewed_severity = severity,
          review_note = ${input.note === undefined ? db`review_note` : db`${input.note}`},
          updated_at = greatest(${now}, updated_at + interval '1 millisecond')
      where id = ${input.id}
      returning id, status, reviewed_at`;
    if (!updated) throw new PanoptesError('not_found', 'no behavioral insight has this id');
    return updated;
  },
});

export const behaviorInsightPromote = defineCapability({
  name: 'behavior.insight_promote',
  title: 'Promote behavioral insight to case',
  description:
    'Creates a Panoptes investigation case from a behavioral insight, attaches an initial case note citing the ML pattern class, anomaly score, top attributions, and MITRE techniques, and marks the insight as promoted.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    expected_updated_at: expectedInsightUpdate,
    note: trimmedNoteSchema().optional(),
  }),
  output: z.object({
    insight_id: z.guid(),
    case_id: z.guid(),
    status: z.literal('promoted_to_case'),
  }),
  async handler(ctx, input) {
    const { db, actor } = ctx;
    const now = ctx.now();
    const [row] = await db`
      select id, fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
             anomaly_score, ml_confidence, autoencoder_error,
             epistemic_uncertainty, mahalanobis_distance, counterfactuals,
             markov_surprise, beaconing_score,
             kill_chain_stages, mitre_techniques, title, summary, feature_attributions,
             case_id, campaign_id, model_version, first_seen_at, last_seen_at,
             updated_at, reviewed_at, review_note
      from behavioral_insights
      where id = ${input.id}
      for update`;
    if (!row) throw new PanoptesError('not_found', 'no behavioral insight has this id');
    const insight = rawInsightRowSchema.parse(row);
    checkInsightUpdate(input.expected_updated_at, insight.updated_at);
    if (insight.case_id !== null || insight.status === 'promoted_to_case') {
      throw new PanoptesError(
        'conflict',
        'this behavioral insight has already been promoted to a case'
      );
    }

    const identityKeys =
      insight.subject_kind === 'user' ||
      insight.subject_kind === 'api_key' ||
      insight.subject_kind === 'share_link'
        ? [`${insight.subject_kind}:${insight.subject_id}`]
        : [];
    const networkKeys = insight.subject_kind === 'network' ? [insight.subject_id] : [];
    const caseTitle = stripControlChars(insight.title, 300) || 'Behavioral anomaly investigation';
    const writerId = actor.kind === 'system' ? null : actor.id;

    const [createdCase] = await db<{ id: string }[]>`
      insert into cases (
        title, severity, status, verdict, written_by_kind, written_by_id,
        identity_keys, network_keys, opened_at, last_alert_at, updated_at
      )
      values (
        ${caseTitle}, ${insight.severity}, 'open', 'undetermined',
        ${actor.kind}, ${writerId},
        ${identityKeys}::text[], ${networkKeys}::text[],
        ${now}, ${insight.last_seen_at}, ${now}
      )
      returning id`;
    if (!createdCase) throw new Error('the case was not written');
    const caseId = createdCase.id;

    const attributions = normalizeStoredAttributions(insight.feature_attributions);
    const counterfactuals = normalizeStoredCounterfactuals(insight.counterfactuals);
    const uncertaintyBand = deriveUncertaintyBand(insight.epistemic_uncertainty);
    const noteLines = [
      `Promoted from behavioral insight ${insight.id} (source: ${insight.source}).`,
      `Pattern class: ${insight.pattern_class} | Anomaly score: ${insight.anomaly_score}/100 | ML confidence: ${Math.round(insight.ml_confidence * 100)}% | Autoencoder error: ${round4(insight.autoencoder_error)} | Mahalanobis: ${round4(insight.mahalanobis_distance)} | Uncertainty: ${uncertaintyBand} (${round4(insight.epistemic_uncertainty)}) | Model: ${insight.model_version}`,
    ];
    if (insight.kill_chain_stages.length > 0) {
      noteLines.push(`Kill-chain stages: ${insight.kill_chain_stages.join(' -> ')}`);
    }
    if (insight.mitre_techniques.length > 0) {
      noteLines.push(`MITRE ATT&CK techniques: ${insight.mitre_techniques.join(', ')}`);
    }
    if (attributions.length > 0) {
      const attrText = attributions
        .slice(0, 5)
        .map(
          (a) =>
            `${a.feature}=${a.value} (${a.direction}, ${a.attribution >= 0 ? '+' : ''}${a.attribution})`
        )
        .join('; ');
      noteLines.push(`Top feature attributions: ${attrText}`);
    }
    if (counterfactuals.length > 0) {
      const cfText = counterfactuals
        .slice(0, 3)
        .map((c) => `${c.feature}: ${c.current_value} -> ${c.target_value} (${c.score_delta})`)
        .join('; ');
      noteLines.push(`Top counterfactuals: ${cfText}`);
    }
    noteLines.push(`Summary: ${insight.summary}`);
    if (input.note !== undefined) {
      noteLines.push(`Operator note: ${input.note}`);
    }
    const noteBody = noteLines.join('\n').slice(0, 20_000);

    await db`
      insert into case_notes (case_id, author_kind, author_id, body, created_at)
      values (${caseId}, ${actor.kind}, ${writerId}, ${noteBody}, ${now})`;

    const reviewerId = await resolveReviewerAccountId(ctx);
    await db`
      update behavioral_insights
      set status = 'promoted_to_case',
          case_id = ${caseId},
          reviewed_by_account_id = ${reviewerId},
          reviewed_at = ${now},
          review_note = ${input.note === undefined ? db`review_note` : db`${input.note}`},
          updated_at = greatest(${now}, updated_at + interval '1 millisecond')
      where id = ${insight.id}`;

    await db`
      insert into analysis_items (kind, subject_id, priority, created_at)
      values ('case', ${caseId}, ${SEVERITIES.indexOf(insight.severity)}, ${now})
      on conflict (kind, subject_id) where state in ('queued', 'claimed') do nothing`;

    return {
      insight_id: insight.id,
      case_id: caseId,
      status: 'promoted_to_case' as const,
    };
  },
});

export const behaviorProfilesList = defineCapability({
  name: 'behavior.profiles_list',
  title: 'List behavioral subject profiles',
  description:
    'Lists computed subject behavioral profiles ordered by anomaly score and computation time, with optional filters for window, subject kind, subject identifier, and minimum score.',
  scope: 'read',
  write: false,
  mcp: true,
  input: z.strictObject({
    window_name: z.enum(BEHAVIORAL_WINDOWS).optional(),
    subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS).optional(),
    subject_id: storedTextSchema(1, 300).optional(),
    min_score: z.int().min(0).max(100).optional(),
    limit: z.int().min(1).max(100).default(50),
  }),
  output: z.object({
    items: z.array(behavioralProfileViewSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select id, source, subject_kind, subject_id, window_name, anomaly_score,
             ml_pattern_class, ml_confidence, autoencoder_error,
             epistemic_uncertainty, mahalanobis_distance, counterfactuals,
             top_attributions, baseline_deviations, model_version, event_count, computed_at
      from behavioral_profiles
      where true
        ${input.window_name === undefined ? db`` : db`and window_name = ${input.window_name}`}
        ${input.subject_kind === undefined ? db`` : db`and subject_kind = ${input.subject_kind}`}
        ${input.subject_id === undefined ? db`` : db`and subject_id = ${input.subject_id}`}
        ${input.min_score === undefined ? db`` : db`and anomaly_score >= ${input.min_score}`}
      order by anomaly_score desc, computed_at desc, id desc
      limit ${input.limit}`;
    return { items: rows.map(toProfileView) };
  },
});

export const behaviorProfileGet = defineCapability({
  name: 'behavior.profile_get',
  title: 'Get a subject behavioral profile',
  description:
    'Returns the latest behavioral ML profile for a subject and window along with recent behavioral insights associated with that subject.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
    subject_id: storedTextSchema(1, 300),
    window_name: z.enum(BEHAVIORAL_WINDOWS).default('24h'),
  }),
  output: z.object({
    profile: behavioralProfileViewSchema.nullable(),
    recent_insights: z.array(behavioralInsightViewSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const [profileRow] = await db`
      select id, source, subject_kind, subject_id, window_name, anomaly_score,
             ml_pattern_class, ml_confidence, autoencoder_error,
             epistemic_uncertainty, mahalanobis_distance, counterfactuals,
             top_attributions, baseline_deviations, model_version, event_count, computed_at
      from behavioral_profiles
      where subject_kind = ${input.subject_kind}
        and subject_id = ${input.subject_id}
        and window_name = ${input.window_name}
      order by computed_at desc, anomaly_score desc, id desc
      limit 1`;
    const insightRows = await db`
      select id, fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
             anomaly_score, ml_confidence, autoencoder_error,
             epistemic_uncertainty, mahalanobis_distance, counterfactuals,
             markov_surprise, beaconing_score,
             kill_chain_stages, mitre_techniques, title, summary, feature_attributions,
             evidence->'spectral' as spectral_meta,
             evidence->'baseline_deviations' as baseline_meta,
             evidence->>'uncertainty_band' as stored_uncertainty_band,
             case_id, campaign_id, model_version, first_seen_at, last_seen_at,
             updated_at, reviewed_at, review_note
      from behavioral_insights
      where subject_kind = ${input.subject_kind}
        and subject_id = ${input.subject_id}
      order by last_seen_at desc, anomaly_score desc, id desc
      limit 20`;
    return {
      profile: profileRow ? toProfileView(profileRow) : null,
      recent_insights: insightRows.map(toInsightView),
    };
  },
});

export const behaviorCampaignsList = defineCapability({
  name: 'behavior.campaigns_list',
  title: 'List behavioral campaigns',
  description:
    'Lists coordinated multi-actor behavioral anomaly campaigns correlated by shared infrastructure, fingerprints, or targets within a source.',
  scope: 'read',
  write: false,
  mcp: true,
  input: z.strictObject({
    status: z.enum(BEHAVIORAL_CAMPAIGN_STATUSES).optional(),
    limit: z.int().min(1).max(50).default(25),
  }),
  output: z.object({
    items: z.array(behavioralCampaignViewSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select id, campaign_key, source, pattern_class, severity, status, title, summary,
             confidence, first_seen_at, last_seen_at,
             -- Older campaigns stored the member count. Read the indexed links for this page.
             (select count(*)::int from behavioral_insights i
               where i.campaign_id = behavioral_campaigns.id) as insight_count,
             cardinality(actor_keys) as actor_count,
             actor_keys[1:${CAMPAIGN_ACTORS_MAX}::int] as actor_keys,
             (select coalesce(jsonb_object_agg(kind, case
                  when jsonb_typeof(found) <> 'array'
                    or jsonb_array_length(found) <= ${CAMPAIGN_INDICATORS_MAX}::int then found
                  else jsonb_path_query_array(found, ${`$[0 to ${CAMPAIGN_INDICATORS_MAX - 1}]`}::jsonpath)
                    || to_jsonb('and ' || jsonb_array_length(found) - ${CAMPAIGN_INDICATORS_MAX}::int
                                || ' more')
                end), '{}')
              from jsonb_each(shared_indicators) as x(kind, found)) as shared_indicators
      from behavioral_campaigns
      where true
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
      order by last_seen_at desc, confidence desc, id desc
      limit ${input.limit}`;
    return { items: rows.map(toCampaignView) };
  },
});

export const behaviorCapabilities = [
  behaviorModelInfo,
  behaviorAnalyze,
  behaviorInsightsList,
  behaviorInsightGet,
  behaviorInsightReview,
  behaviorInsightPromote,
  behaviorProfilesList,
  behaviorProfileGet,
  behaviorCampaignsList,
] as const;
