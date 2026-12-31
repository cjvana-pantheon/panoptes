// Deterministic, zero-dependency pure-TypeScript inference runtime for the
// Panoptes Behavioral Intelligence v2.0.0 Multi-Head Ensemble Model.
//
// Head A: 3-Member Diverse Calibrated Deep Ensemble (48 features -> 16 classes)
//         - Member 0 (se_resmlp): Bottleneck Residual + Squeeze-Excitation gate
//         - Member 1 (gated_resmlp): Gated Residual MLP (value * sigmoid(gate) + skip)
//         - Member 2 (feature_attn_mlp): Learned Feature-Attention Gate + Residual MLP
//         Each member carries out-of-fold temperature calibration. Ensemble outputs
//         include averaged calibrated probabilities, exact normalized Jensen-Shannon
//         Divergence epistemic uncertainty in [0, 1], and member class agreement.
//
// Head B: Benign-Only Denoising Autoencoder + 24-dim Latent Mahalanobis OOD
//         48 -> 64 -> 24 -> 64 -> 48 (LayerNorm + GELU(tanh))
//         Trained exclusively on benign operational windows (ordinary users + 14
//         hard-negative operational archetypes). Computes both calibrated
//         reconstruction MSE and 24-dim regularized latent Mahalanobis distance.
//
// Head C: Exact Analytical Ensemble Attributions + Deterministic Counterfactuals
//         Exact chain-rule Input x Gradient (d log P_ens(c_hat) / d z * z) across
//         all 3 ensemble members plus deterministic counterfactual simulation.
//
// Pure ASCII, zero filesystem/network/database side effects, 100% backward-compatible
// with 36-feature callers, and safe against NaN, Infinity, missing, or extreme inputs.

import rawWeightsBundle from './behavioral-model-weights.json' with { type: 'json' };

export const BEHAVIORAL_FEATURE_NAMES = [
  'event_count_log1p',
  'window_duration_hours',
  'events_per_hour_log1p',
  'baseline_velocity_ratio',
  'baseline_mad_zscore',
  'peer_velocity_ratio',
  'has_baseline_history',
  'failure_ratio',
  'denied_ratio',
  'auth_failure_count_log1p',
  'distinct_actions_ratio',
  'action_entropy',
  'target_entropy',
  'distinct_targets_log1p',
  'distinct_networks_log1p',
  'distinct_countries_log1p',
  'distinct_asns_log1p',
  'distinct_user_agents_log1p',
  'novel_country_ratio',
  'novel_asn_ratio',
  'novel_network_ratio',
  'threat_list_hit_ratio',
  'circadian_anomaly_score',
  'off_hours_ratio',
  'inter_arrival_cv',
  'beaconing_regularity',
  'burstiness_fano',
  'impossible_travel_score',
  'markov_transition_surprise',
  'kill_chain_depth',
  'priv_action_ratio',
  'exfil_action_ratio',
  'persistence_action_ratio',
  'evasion_destructive_ratio',
  'is_privileged_actor',
  'cross_actor_campaign_signal',
  'fft_beaconing_power',
  'inter_arrival_entropy',
  'ewma_velocity_acceleration',
  'session_ja3_ua_drift',
  'waf_block_to_bypass_ratio',
  'edr_runtime_alert_density',
  'edr_priv_or_escape_signal',
  'siem_ioc_hit_ratio',
  'siem_k8s_or_cloud_admin_ratio',
  'target_sensitivity_weighted_ratio',
  'peer_group_cosine_distance',
  'dwell_time_persistence_score',
] as const;

export type BehavioralFeatureName = (typeof BEHAVIORAL_FEATURE_NAMES)[number];

export const BEHAVIORAL_PATTERN_CLASSES = [
  'benign_routine',
  'credential_stuffing_spray',
  'impossible_travel_hijack',
  'privilege_escalation_chain',
  'data_exfiltration_staging',
  'lateral_token_abuse',
  'persistence_backdoor_install',
  'defense_evasion_tamper',
  'automated_scraping_beaconing',
  'supply_chain_deploy_abuse',
  'webhook_replay_flood',
  'insider_slow_burn_drift',
  'waf_evasion_origin_probe',
  'container_runtime_escape',
  'cloud_iam_control_plane_takeover',
  'ai_agent_mcp_abuse',
] as const;

export type BehavioralPatternClass = (typeof BEHAVIORAL_PATTERN_CLASSES)[number];

export type UncertaintyBand = 'low' | 'medium' | 'high';

export type BehavioralFeatureMap = Readonly<Record<BehavioralFeatureName, number>>;

export type BehavioralFeatureVector =
  readonly number[] | Partial<Record<BehavioralFeatureName, number>>;

export interface BehavioralFeatureAttribution {
  readonly feature: BehavioralFeatureName;
  readonly index: number;
  readonly value: number;
  readonly standardized_value: number;
  /** Exact analytical Input x Gradient contribution toward log P_ens(predicted_class). */
  readonly attribution: number;
  readonly abs_attribution: number;
  /** Signed standardized autoencoder residual (z_ae - z_ae_reconstructed). */
  readonly autoencoder_residual: number;
  /** Squared standardized autoencoder residual (z_ae - z_ae_reconstructed)^2. */
  readonly autoencoder_squared_error: number;
  readonly direction: 'elevated' | 'suppressed' | 'neutral';
}

export interface BehavioralCounterfactual {
  readonly feature: BehavioralFeatureName;
  readonly current_value: number;
  readonly target_value: number;
  /** Projected composite anomaly score in [0, 100] after nudging this feature toward baseline. */
  readonly projected_score: number;
  /** Signed change (projected_score - base_score); negative indicates risk reduction. */
  readonly score_delta: number;
  /** Concise human-readable pure-ASCII summary of the counterfactual intervention. */
  readonly summary: string;
}

export interface BehavioralMlPrediction {
  readonly model_version: string;
  readonly predicted_class: BehavioralPatternClass;
  readonly confidence: number;
  readonly benign_probability: number;
  readonly class_probabilities: Readonly<Record<BehavioralPatternClass, number>>;
  /** Integer composite anomaly score in [0, 100]. */
  readonly anomaly_score: number;
  /** Unrounded composite anomaly score in [0, 100]. */
  readonly raw_anomaly_score: number;
  /** Classifier non-benign score 100 * (1 - P_ens(benign_routine)) in [0, 100]. */
  readonly classifier_anomaly_score: number;
  /** Calibrated benign-percentile autoencoder anomaly score in [0, 100]. */
  readonly autoencoder_anomaly_score: number;
  /** Raw mean squared reconstruction error over the 48 standardized benign features. */
  readonly autoencoder_error: number;
  /** 24-dim regularized latent Mahalanobis distance from the benign manifold. */
  readonly mahalanobis_distance: number;
  /** Calibrated benign-percentile Mahalanobis OOD score in [0, 100]. */
  readonly mahalanobis_score: number;
  /** Normalized Jensen-Shannon Divergence across the 3 ensemble members in [0, 1]. */
  readonly epistemic_uncertainty: number;
  /** Qualitative epistemic uncertainty band ('low' | 'medium' | 'high'). */
  readonly uncertainty_band: UncertaintyBand;
  /** Fraction of ensemble members agreeing with the ensemble predicted_class in [0, 1]. */
  readonly ensemble_agreement: number;
  /** True when reconstruction MSE or latent Mahalanobis reaches benign validation p99.9. */
  readonly is_ood_anomaly: boolean;
  /** Top 5 ensemble features by |Input x Gradient| attribution. */
  readonly top_attributions: readonly BehavioralFeatureAttribution[];
  /** Top 5 behavioral dimensions by benign autoencoder squared residual. */
  readonly top_anomaly_residuals: readonly BehavioralFeatureAttribution[];
  /** Per-feature analytical Input x Gradient attributions for all 48 features. */
  readonly feature_attributions: BehavioralFeatureMap;
  /** Per-feature squared autoencoder reconstruction residuals for all 48 features. */
  readonly feature_residuals: BehavioralFeatureMap;
  /** Up to 3 deterministic counterfactual interventions lowering anomaly score. */
  readonly counterfactuals: readonly BehavioralCounterfactual[];
  /** Sanitized and domain-clamped 48-element feature vector used for scoring. */
  readonly sanitized_features: readonly number[];
}

export interface PercentileThresholds {
  readonly p50: number;
  readonly p95: number;
  readonly p99: number;
  readonly p999: number;
}

export interface BehavioralModelMetadata {
  readonly schema_version: number;
  readonly model_version: string;
  readonly weights_sha256: string;
  readonly trained_at: string;
  readonly feature_count: number;
  readonly class_count: number;
  readonly ensemble_members: number;
  readonly latent_dim: number;
  readonly parameter_count: number;
  readonly classifier_parameters: number;
  readonly autoencoder_parameters: number;
  readonly mahalanobis_parameters: number;
  readonly classifier_architecture: string;
  readonly member_architectures: readonly string[];
  readonly autoencoder_architecture: string;
  /** Mean temperature across ensemble members (preserved for v1 metadata compatibility). */
  readonly temperature: number;
  readonly member_temperatures: readonly number[];
  readonly autoencoder_thresholds: PercentileThresholds;
  readonly mahalanobis_thresholds: PercentileThresholds;
  readonly evaluation_summary: {
    readonly test_macro_f1: number;
    readonly test_accuracy: number;
    readonly test_ece_calibrated: number;
    readonly hard_negative_fpr: number;
    readonly ood_autoencoder_auroc: number;
    readonly ood_mahalanobis_auroc: number;
    readonly ood_combined_head_b_auroc: number;
    readonly ood_composite_auroc: number;
    readonly known_attack_autoencoder_auroc: number;
  };
}

interface EncodedTensor {
  readonly shape: readonly number[];
  readonly b64: string;
}

interface RawWeightsBundle {
  readonly schema_version: number;
  readonly model_version: string;
  readonly dtype: string;
  readonly layernorm_eps: number;
  readonly activation: string;
  readonly architecture: {
    readonly classifier: string;
    readonly member_architectures: readonly string[];
    readonly autoencoder: string;
    readonly ensemble_members: number;
    readonly latent_dim: number;
    readonly parameter_count: number;
    readonly classifier_parameters: number;
    readonly member_parameters: readonly number[];
    readonly autoencoder_parameters: number;
    readonly mahalanobis_parameters: number;
  };
  readonly weights_sha256: string;
  readonly trained_at: string;
  readonly feature_names: readonly string[];
  readonly pattern_classes: readonly string[];
  readonly feature_bounds: {
    readonly min: readonly number[];
    readonly max: readonly number[];
    readonly default: readonly number[];
  };
  readonly benign_medians: readonly number[];
  readonly normalization: {
    readonly classifier: {
      readonly mean: readonly number[];
      readonly std: readonly number[];
      readonly z_clip: number;
    };
    readonly autoencoder: {
      readonly mean: readonly number[];
      readonly std: readonly number[];
      readonly z_clip: number;
    };
  };
  readonly calibration: {
    readonly temperature: number;
    readonly member_temperatures: readonly number[];
    readonly uncertainty_medium_threshold: number;
    readonly uncertainty_high_threshold: number;
    readonly autoencoder_p50: number;
    readonly autoencoder_p95: number;
    readonly autoencoder_p99: number;
    readonly autoencoder_p999: number;
    readonly mahalanobis_p50: number;
    readonly mahalanobis_p95: number;
    readonly mahalanobis_p99: number;
    readonly mahalanobis_p999: number;
    readonly composite_noisy_or_ae_weight: number;
    readonly composite_noisy_or_blend: number;
    readonly composite_ae_base_blend: number;
  };
  readonly evaluation_summary: {
    readonly test_macro_f1: number;
    readonly test_accuracy: number;
    readonly test_ece_calibrated: number;
    readonly hard_negative_fpr: number;
    readonly ood_autoencoder_auroc: number;
    readonly ood_mahalanobis_auroc: number;
    readonly ood_combined_head_b_auroc: number;
    readonly ood_composite_auroc: number;
    readonly known_attack_autoencoder_auroc: number;
  };
  readonly weights: {
    readonly ensemble: {
      readonly se_resmlp: {
        readonly fc_in_w: EncodedTensor;
        readonly fc_in_b: EncodedTensor;
        readonly ln_in_w: EncodedTensor;
        readonly ln_in_b: EncodedTensor;
        readonly fc_res1_w: EncodedTensor;
        readonly fc_res1_b: EncodedTensor;
        readonly ln_res1_w: EncodedTensor;
        readonly ln_res1_b: EncodedTensor;
        readonly fc_res2_w: EncodedTensor;
        readonly fc_res2_b: EncodedTensor;
        readonly se_fc1_w: EncodedTensor;
        readonly se_fc1_b: EncodedTensor;
        readonly se_fc2_w: EncodedTensor;
        readonly se_fc2_b: EncodedTensor;
        readonly ln_res2_w: EncodedTensor;
        readonly ln_res2_b: EncodedTensor;
        readonly fc_mid_w: EncodedTensor;
        readonly fc_mid_b: EncodedTensor;
        readonly ln_mid_w: EncodedTensor;
        readonly ln_mid_b: EncodedTensor;
        readonly fc_out_w: EncodedTensor;
        readonly fc_out_b: EncodedTensor;
      };
      readonly gated_resmlp: {
        readonly fc_in_w: EncodedTensor;
        readonly fc_in_b: EncodedTensor;
        readonly ln_in_w: EncodedTensor;
        readonly ln_in_b: EncodedTensor;
        readonly fc_val_w: EncodedTensor;
        readonly fc_val_b: EncodedTensor;
        readonly ln_val_w: EncodedTensor;
        readonly ln_val_b: EncodedTensor;
        readonly fc_gate_w: EncodedTensor;
        readonly fc_gate_b: EncodedTensor;
        readonly ln_res_w: EncodedTensor;
        readonly ln_res_b: EncodedTensor;
        readonly fc_mid_w: EncodedTensor;
        readonly fc_mid_b: EncodedTensor;
        readonly ln_mid_w: EncodedTensor;
        readonly ln_mid_b: EncodedTensor;
        readonly fc_out_w: EncodedTensor;
        readonly fc_out_b: EncodedTensor;
      };
      readonly feature_attn_mlp: {
        readonly fc_attn_w: EncodedTensor;
        readonly fc_attn_b: EncodedTensor;
        readonly fc_in_w: EncodedTensor;
        readonly fc_in_b: EncodedTensor;
        readonly ln_in_w: EncodedTensor;
        readonly ln_in_b: EncodedTensor;
        readonly fc_res_w: EncodedTensor;
        readonly fc_res_b: EncodedTensor;
        readonly ln_res1_w: EncodedTensor;
        readonly ln_res1_b: EncodedTensor;
        readonly ln_res2_w: EncodedTensor;
        readonly ln_res2_b: EncodedTensor;
        readonly fc_mid_w: EncodedTensor;
        readonly fc_mid_b: EncodedTensor;
        readonly ln_mid_w: EncodedTensor;
        readonly ln_mid_b: EncodedTensor;
        readonly fc_out_w: EncodedTensor;
        readonly fc_out_b: EncodedTensor;
      };
    };
    readonly autoencoder: {
      readonly enc1_w: EncodedTensor;
      readonly enc1_b: EncodedTensor;
      readonly enc1_ln_w: EncodedTensor;
      readonly enc1_ln_b: EncodedTensor;
      readonly enc2_w: EncodedTensor;
      readonly enc2_b: EncodedTensor;
      readonly enc2_ln_w: EncodedTensor;
      readonly enc2_ln_b: EncodedTensor;
      readonly dec1_w: EncodedTensor;
      readonly dec1_b: EncodedTensor;
      readonly dec1_ln_w: EncodedTensor;
      readonly dec1_ln_b: EncodedTensor;
      readonly dec2_w: EncodedTensor;
      readonly dec2_b: EncodedTensor;
    };
    readonly mahalanobis: {
      readonly latent_mean: EncodedTensor;
      readonly latent_precision: EncodedTensor;
    };
  };
}

interface DecodedSeResMlp {
  readonly fcInW: Float32Array;
  readonly fcInB: Float32Array;
  readonly lnInW: Float32Array;
  readonly lnInB: Float32Array;
  readonly fcRes1W: Float32Array;
  readonly fcRes1B: Float32Array;
  readonly lnRes1W: Float32Array;
  readonly lnRes1B: Float32Array;
  readonly fcRes2W: Float32Array;
  readonly fcRes2B: Float32Array;
  readonly seFc1W: Float32Array;
  readonly seFc1B: Float32Array;
  readonly seFc2W: Float32Array;
  readonly seFc2B: Float32Array;
  readonly lnRes2W: Float32Array;
  readonly lnRes2B: Float32Array;
  readonly fcMidW: Float32Array;
  readonly fcMidB: Float32Array;
  readonly lnMidW: Float32Array;
  readonly lnMidB: Float32Array;
  readonly fcOutW: Float32Array;
  readonly fcOutB: Float32Array;
}

interface DecodedGatedResMlp {
  readonly fcInW: Float32Array;
  readonly fcInB: Float32Array;
  readonly lnInW: Float32Array;
  readonly lnInB: Float32Array;
  readonly fcValW: Float32Array;
  readonly fcValB: Float32Array;
  readonly lnValW: Float32Array;
  readonly lnValB: Float32Array;
  readonly fcGateW: Float32Array;
  readonly fcGateB: Float32Array;
  readonly lnResW: Float32Array;
  readonly lnResB: Float32Array;
  readonly fcMidW: Float32Array;
  readonly fcMidB: Float32Array;
  readonly lnMidW: Float32Array;
  readonly lnMidB: Float32Array;
  readonly fcOutW: Float32Array;
  readonly fcOutB: Float32Array;
}

interface DecodedFeatureAttnMlp {
  readonly fcAttnW: Float32Array;
  readonly fcAttnB: Float32Array;
  readonly fcInW: Float32Array;
  readonly fcInB: Float32Array;
  readonly lnInW: Float32Array;
  readonly lnInB: Float32Array;
  readonly fcResW: Float32Array;
  readonly fcResB: Float32Array;
  readonly lnRes1W: Float32Array;
  readonly lnRes1B: Float32Array;
  readonly lnRes2W: Float32Array;
  readonly lnRes2B: Float32Array;
  readonly fcMidW: Float32Array;
  readonly fcMidB: Float32Array;
  readonly lnMidW: Float32Array;
  readonly lnMidB: Float32Array;
  readonly fcOutW: Float32Array;
  readonly fcOutB: Float32Array;
}

interface DecodedAutoencoder {
  readonly enc1W: Float32Array;
  readonly enc1B: Float32Array;
  readonly enc1LnW: Float32Array;
  readonly enc1LnB: Float32Array;
  readonly enc2W: Float32Array;
  readonly enc2B: Float32Array;
  readonly enc2LnW: Float32Array;
  readonly enc2LnB: Float32Array;
  readonly dec1W: Float32Array;
  readonly dec1B: Float32Array;
  readonly dec1LnW: Float32Array;
  readonly dec1LnB: Float32Array;
  readonly dec2W: Float32Array;
  readonly dec2B: Float32Array;
}

interface ForwardScratch {
  readonly zCls: Float64Array;
  readonly zAe: Float64Array;
  readonly b128a: Float64Array;
  readonly b128b: Float64Array;
  readonly b128c: Float64Array;
  readonly b112a: Float64Array;
  readonly b112b: Float64Array;
  readonly b112c: Float64Array;
  readonly b96a: Float64Array;
  readonly b96b: Float64Array;
  readonly b64: Float64Array;
  readonly b48a: Float64Array;
  readonly b48b: Float64Array;
  readonly b32: Float64Array;
  readonly b24a: Float64Array;
  readonly b24b: Float64Array;
  readonly b16: Float64Array;
}

interface DecodedRuntime {
  readonly modelVersion: string;
  readonly lnEps: number;
  readonly featureMin: Float64Array;
  readonly featureMax: Float64Array;
  readonly featureDefault: Float64Array;
  readonly benignMedians: Float64Array;
  readonly clsMean: Float64Array;
  readonly clsStd: Float64Array;
  readonly clsZClip: number;
  readonly aeMean: Float64Array;
  readonly aeStd: Float64Array;
  readonly aeZClip: number;
  readonly temp0: number;
  readonly temp1: number;
  readonly temp2: number;
  readonly uncMedThreshold: number;
  readonly uncHighThreshold: number;
  readonly aeP50: number;
  readonly aeP95: number;
  readonly aeP99: number;
  readonly aeP999: number;
  readonly mahalP50: number;
  readonly mahalP95: number;
  readonly mahalP99: number;
  readonly mahalP999: number;
  readonly noisyOrAeWeight: number;
  readonly noisyOrBlend: number;
  readonly aeBaseBlend: number;
  readonly m0: DecodedSeResMlp;
  readonly m1: DecodedGatedResMlp;
  readonly m2: DecodedFeatureAttnMlp;
  readonly ae: DecodedAutoencoder;
  readonly mahalMean: Float32Array;
  readonly mahalPrecision: Float32Array;
  readonly scratch: ForwardScratch;
  readonly metadata: BehavioralModelMetadata;
}

const BUNDLE: RawWeightsBundle = rawWeightsBundle;

export const BEHAVIORAL_MODEL_VERSION: string = BUNDLE.model_version;

const NUM_FEATURES = BEHAVIORAL_FEATURE_NAMES.length;
const NUM_CLASSES = BEHAVIORAL_PATTERN_CLASSES.length;
const LATENT_DIM = 24;
const SQRT_2_OVER_PI = Math.sqrt(2 / Math.PI);
const GELU_COEFF = 0.044715;
const LN3 = Math.log(3);

// RFC 4648 base64 lookup table for zero-dependency cross-runtime decoding.
const BASE64_LOOKUP = new Int16Array(128).fill(-1);
{
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < alphabet.length; i++) {
    BASE64_LOOKUP[alphabet.charCodeAt(i)] = i;
  }
}

function decodeBase64ToBytes(b64: string): Uint8Array {
  const len = b64.length;
  if (len === 0) return new Uint8Array(0);
  if (len % 4 !== 0) {
    throw new Error('Invalid base64 tensor length in behavioral model weights.');
  }
  let pad = 0;
  if (b64.charCodeAt(len - 1) === 61) pad++;
  if (b64.charCodeAt(len - 2) === 61) pad++;
  const outLen = (len / 4) * 3 - pad;
  const out = new Uint8Array(outLen);

  let outIdx = 0;
  for (let i = 0; i < len; i += 4) {
    const c0 = b64.charCodeAt(i);
    const c1 = b64.charCodeAt(i + 1);
    const c2 = b64.charCodeAt(i + 2);
    const c3 = b64.charCodeAt(i + 3);

    const v0 = c0 < 128 ? (BASE64_LOOKUP[c0] ?? -1) : -1;
    const v1 = c1 < 128 ? (BASE64_LOOKUP[c1] ?? -1) : -1;
    const v2 = c2 === 61 ? 0 : c2 < 128 ? (BASE64_LOOKUP[c2] ?? -1) : -1;
    const v3 = c3 === 61 ? 0 : c3 < 128 ? (BASE64_LOOKUP[c3] ?? -1) : -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new Error('Invalid base64 character in behavioral model weights.');
    }

    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 16) & 0xff;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 8) & 0xff;
    if (outIdx < outLen) out[outIdx++] = triple & 0xff;
  }
  return out;
}

function decodeFloat32Tensor(tensor: EncodedTensor, expectedLen: number): Float32Array {
  const bytes = decodeBase64ToBytes(tensor.b64);
  if (bytes.byteLength !== expectedLen * 4) {
    throw new Error(
      `Tensor byte length mismatch: expected ${expectedLen * 4}, got ${bytes.byteLength}.`
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const out = new Float32Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = view.getFloat32(i * 4, true);
  }
  return out;
}

function toFloat64Array(values: readonly number[], expectedLen: number): Float64Array {
  if (values.length !== expectedLen) {
    throw new Error(`Expected vector of length ${expectedLen}, got ${values.length}.`);
  }
  const out = new Float64Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = values[i] ?? 0;
  }
  return out;
}

let cachedRuntime: DecodedRuntime | null = null;

function getRuntime(): DecodedRuntime {
  if (cachedRuntime !== null) return cachedRuntime;

  if (BUNDLE.feature_names.length !== NUM_FEATURES) {
    throw new Error('Behavioral model bundle feature_names length mismatch.');
  }
  for (let i = 0; i < NUM_FEATURES; i++) {
    if (BUNDLE.feature_names[i] !== BEHAVIORAL_FEATURE_NAMES[i]) {
      throw new Error(`Behavioral model feature contract mismatch at index ${i}.`);
    }
  }
  if (BUNDLE.pattern_classes.length !== NUM_CLASSES) {
    throw new Error('Behavioral model bundle pattern_classes length mismatch.');
  }
  for (let i = 0; i < NUM_CLASSES; i++) {
    if (BUNDLE.pattern_classes[i] !== BEHAVIORAL_PATTERN_CLASSES[i]) {
      throw new Error(`Behavioral model pattern class mismatch at index ${i}.`);
    }
  }
  if (BUNDLE.calibration.member_temperatures.length !== 3) {
    throw new Error('Behavioral model bundle must declare exactly 3 member temperatures.');
  }

  const m0Raw = BUNDLE.weights.ensemble.se_resmlp;
  const m1Raw = BUNDLE.weights.ensemble.gated_resmlp;
  const m2Raw = BUNDLE.weights.ensemble.feature_attn_mlp;
  const aeRaw = BUNDLE.weights.autoencoder;
  const mahRaw = BUNDLE.weights.mahalanobis;

  const metadata: BehavioralModelMetadata = Object.freeze({
    schema_version: BUNDLE.schema_version,
    model_version: BUNDLE.model_version,
    weights_sha256: BUNDLE.weights_sha256,
    trained_at: BUNDLE.trained_at,
    feature_count: NUM_FEATURES,
    class_count: NUM_CLASSES,
    ensemble_members: BUNDLE.architecture.ensemble_members,
    latent_dim: BUNDLE.architecture.latent_dim,
    parameter_count: BUNDLE.architecture.parameter_count,
    classifier_parameters: BUNDLE.architecture.classifier_parameters,
    autoencoder_parameters: BUNDLE.architecture.autoencoder_parameters,
    mahalanobis_parameters: BUNDLE.architecture.mahalanobis_parameters,
    classifier_architecture: BUNDLE.architecture.classifier,
    member_architectures: Object.freeze([...BUNDLE.architecture.member_architectures]),
    autoencoder_architecture: BUNDLE.architecture.autoencoder,
    temperature: BUNDLE.calibration.temperature,
    member_temperatures: Object.freeze([...BUNDLE.calibration.member_temperatures]),
    autoencoder_thresholds: Object.freeze({
      p50: BUNDLE.calibration.autoencoder_p50,
      p95: BUNDLE.calibration.autoencoder_p95,
      p99: BUNDLE.calibration.autoencoder_p99,
      p999: BUNDLE.calibration.autoencoder_p999,
    }),
    mahalanobis_thresholds: Object.freeze({
      p50: BUNDLE.calibration.mahalanobis_p50,
      p95: BUNDLE.calibration.mahalanobis_p95,
      p99: BUNDLE.calibration.mahalanobis_p99,
      p999: BUNDLE.calibration.mahalanobis_p999,
    }),
    evaluation_summary: Object.freeze({
      test_macro_f1: BUNDLE.evaluation_summary.test_macro_f1,
      test_accuracy: BUNDLE.evaluation_summary.test_accuracy,
      test_ece_calibrated: BUNDLE.evaluation_summary.test_ece_calibrated,
      hard_negative_fpr: BUNDLE.evaluation_summary.hard_negative_fpr,
      ood_autoencoder_auroc: BUNDLE.evaluation_summary.ood_autoencoder_auroc,
      ood_mahalanobis_auroc: BUNDLE.evaluation_summary.ood_mahalanobis_auroc,
      ood_combined_head_b_auroc: BUNDLE.evaluation_summary.ood_combined_head_b_auroc,
      ood_composite_auroc: BUNDLE.evaluation_summary.ood_composite_auroc,
      known_attack_autoencoder_auroc: BUNDLE.evaluation_summary.known_attack_autoencoder_auroc,
    }),
  });

  cachedRuntime = {
    modelVersion: BUNDLE.model_version,
    lnEps: BUNDLE.layernorm_eps,
    featureMin: toFloat64Array(BUNDLE.feature_bounds.min, NUM_FEATURES),
    featureMax: toFloat64Array(BUNDLE.feature_bounds.max, NUM_FEATURES),
    featureDefault: toFloat64Array(BUNDLE.feature_bounds.default, NUM_FEATURES),
    benignMedians: toFloat64Array(BUNDLE.benign_medians, NUM_FEATURES),
    clsMean: toFloat64Array(BUNDLE.normalization.classifier.mean, NUM_FEATURES),
    clsStd: toFloat64Array(BUNDLE.normalization.classifier.std, NUM_FEATURES),
    clsZClip: BUNDLE.normalization.classifier.z_clip,
    aeMean: toFloat64Array(BUNDLE.normalization.autoencoder.mean, NUM_FEATURES),
    aeStd: toFloat64Array(BUNDLE.normalization.autoencoder.std, NUM_FEATURES),
    aeZClip: BUNDLE.normalization.autoencoder.z_clip,
    temp0: BUNDLE.calibration.member_temperatures[0] ?? 1.0,
    temp1: BUNDLE.calibration.member_temperatures[1] ?? 1.0,
    temp2: BUNDLE.calibration.member_temperatures[2] ?? 1.0,
    uncMedThreshold: BUNDLE.calibration.uncertainty_medium_threshold,
    uncHighThreshold: BUNDLE.calibration.uncertainty_high_threshold,
    aeP50: BUNDLE.calibration.autoencoder_p50,
    aeP95: BUNDLE.calibration.autoencoder_p95,
    aeP99: BUNDLE.calibration.autoencoder_p99,
    aeP999: BUNDLE.calibration.autoencoder_p999,
    mahalP50: BUNDLE.calibration.mahalanobis_p50,
    mahalP95: BUNDLE.calibration.mahalanobis_p95,
    mahalP99: BUNDLE.calibration.mahalanobis_p99,
    mahalP999: BUNDLE.calibration.mahalanobis_p999,
    noisyOrAeWeight: BUNDLE.calibration.composite_noisy_or_ae_weight,
    noisyOrBlend: BUNDLE.calibration.composite_noisy_or_blend,
    aeBaseBlend: BUNDLE.calibration.composite_ae_base_blend,
    m0: {
      fcInW: decodeFloat32Tensor(m0Raw.fc_in_w, 128 * NUM_FEATURES),
      fcInB: decodeFloat32Tensor(m0Raw.fc_in_b, 128),
      lnInW: decodeFloat32Tensor(m0Raw.ln_in_w, 128),
      lnInB: decodeFloat32Tensor(m0Raw.ln_in_b, 128),
      fcRes1W: decodeFloat32Tensor(m0Raw.fc_res1_w, 32 * 128),
      fcRes1B: decodeFloat32Tensor(m0Raw.fc_res1_b, 32),
      lnRes1W: decodeFloat32Tensor(m0Raw.ln_res1_w, 32),
      lnRes1B: decodeFloat32Tensor(m0Raw.ln_res1_b, 32),
      fcRes2W: decodeFloat32Tensor(m0Raw.fc_res2_w, 128 * 32),
      fcRes2B: decodeFloat32Tensor(m0Raw.fc_res2_b, 128),
      seFc1W: decodeFloat32Tensor(m0Raw.se_fc1_w, 32 * 128),
      seFc1B: decodeFloat32Tensor(m0Raw.se_fc1_b, 32),
      seFc2W: decodeFloat32Tensor(m0Raw.se_fc2_w, 128 * 32),
      seFc2B: decodeFloat32Tensor(m0Raw.se_fc2_b, 128),
      lnRes2W: decodeFloat32Tensor(m0Raw.ln_res2_w, 128),
      lnRes2B: decodeFloat32Tensor(m0Raw.ln_res2_b, 128),
      fcMidW: decodeFloat32Tensor(m0Raw.fc_mid_w, 64 * 128),
      fcMidB: decodeFloat32Tensor(m0Raw.fc_mid_b, 64),
      lnMidW: decodeFloat32Tensor(m0Raw.ln_mid_w, 64),
      lnMidB: decodeFloat32Tensor(m0Raw.ln_mid_b, 64),
      fcOutW: decodeFloat32Tensor(m0Raw.fc_out_w, NUM_CLASSES * 64),
      fcOutB: decodeFloat32Tensor(m0Raw.fc_out_b, NUM_CLASSES),
    },
    m1: {
      fcInW: decodeFloat32Tensor(m1Raw.fc_in_w, 112 * NUM_FEATURES),
      fcInB: decodeFloat32Tensor(m1Raw.fc_in_b, 112),
      lnInW: decodeFloat32Tensor(m1Raw.ln_in_w, 112),
      lnInB: decodeFloat32Tensor(m1Raw.ln_in_b, 112),
      fcValW: decodeFloat32Tensor(m1Raw.fc_val_w, 112 * 112),
      fcValB: decodeFloat32Tensor(m1Raw.fc_val_b, 112),
      lnValW: decodeFloat32Tensor(m1Raw.ln_val_w, 112),
      lnValB: decodeFloat32Tensor(m1Raw.ln_val_b, 112),
      fcGateW: decodeFloat32Tensor(m1Raw.fc_gate_w, 112 * 112),
      fcGateB: decodeFloat32Tensor(m1Raw.fc_gate_b, 112),
      lnResW: decodeFloat32Tensor(m1Raw.ln_res_w, 112),
      lnResB: decodeFloat32Tensor(m1Raw.ln_res_b, 112),
      fcMidW: decodeFloat32Tensor(m1Raw.fc_mid_w, 64 * 112),
      fcMidB: decodeFloat32Tensor(m1Raw.fc_mid_b, 64),
      lnMidW: decodeFloat32Tensor(m1Raw.ln_mid_w, 64),
      lnMidB: decodeFloat32Tensor(m1Raw.ln_mid_b, 64),
      fcOutW: decodeFloat32Tensor(m1Raw.fc_out_w, NUM_CLASSES * 64),
      fcOutB: decodeFloat32Tensor(m1Raw.fc_out_b, NUM_CLASSES),
    },
    m2: {
      fcAttnW: decodeFloat32Tensor(m2Raw.fc_attn_w, NUM_FEATURES * NUM_FEATURES),
      fcAttnB: decodeFloat32Tensor(m2Raw.fc_attn_b, NUM_FEATURES),
      fcInW: decodeFloat32Tensor(m2Raw.fc_in_w, 96 * NUM_FEATURES),
      fcInB: decodeFloat32Tensor(m2Raw.fc_in_b, 96),
      lnInW: decodeFloat32Tensor(m2Raw.ln_in_w, 96),
      lnInB: decodeFloat32Tensor(m2Raw.ln_in_b, 96),
      fcResW: decodeFloat32Tensor(m2Raw.fc_res_w, 96 * 96),
      fcResB: decodeFloat32Tensor(m2Raw.fc_res_b, 96),
      lnRes1W: decodeFloat32Tensor(m2Raw.ln_res1_w, 96),
      lnRes1B: decodeFloat32Tensor(m2Raw.ln_res1_b, 96),
      lnRes2W: decodeFloat32Tensor(m2Raw.ln_res2_w, 96),
      lnRes2B: decodeFloat32Tensor(m2Raw.ln_res2_b, 96),
      fcMidW: decodeFloat32Tensor(m2Raw.fc_mid_w, 64 * 96),
      fcMidB: decodeFloat32Tensor(m2Raw.fc_mid_b, 64),
      lnMidW: decodeFloat32Tensor(m2Raw.ln_mid_w, 64),
      lnMidB: decodeFloat32Tensor(m2Raw.ln_mid_b, 64),
      fcOutW: decodeFloat32Tensor(m2Raw.fc_out_w, NUM_CLASSES * 64),
      fcOutB: decodeFloat32Tensor(m2Raw.fc_out_b, NUM_CLASSES),
    },
    ae: {
      enc1W: decodeFloat32Tensor(aeRaw.enc1_w, 64 * NUM_FEATURES),
      enc1B: decodeFloat32Tensor(aeRaw.enc1_b, 64),
      enc1LnW: decodeFloat32Tensor(aeRaw.enc1_ln_w, 64),
      enc1LnB: decodeFloat32Tensor(aeRaw.enc1_ln_b, 64),
      enc2W: decodeFloat32Tensor(aeRaw.enc2_w, LATENT_DIM * 64),
      enc2B: decodeFloat32Tensor(aeRaw.enc2_b, LATENT_DIM),
      enc2LnW: decodeFloat32Tensor(aeRaw.enc2_ln_w, LATENT_DIM),
      enc2LnB: decodeFloat32Tensor(aeRaw.enc2_ln_b, LATENT_DIM),
      dec1W: decodeFloat32Tensor(aeRaw.dec1_w, 64 * LATENT_DIM),
      dec1B: decodeFloat32Tensor(aeRaw.dec1_b, 64),
      dec1LnW: decodeFloat32Tensor(aeRaw.dec1_ln_w, 64),
      dec1LnB: decodeFloat32Tensor(aeRaw.dec1_ln_b, 64),
      dec2W: decodeFloat32Tensor(aeRaw.dec2_w, NUM_FEATURES * 64),
      dec2B: decodeFloat32Tensor(aeRaw.dec2_b, NUM_FEATURES),
    },
    mahalMean: decodeFloat32Tensor(mahRaw.latent_mean, LATENT_DIM),
    mahalPrecision: decodeFloat32Tensor(mahRaw.latent_precision, LATENT_DIM * LATENT_DIM),
    scratch: {
      zCls: new Float64Array(NUM_FEATURES),
      zAe: new Float64Array(NUM_FEATURES),
      b128a: new Float64Array(128),
      b128b: new Float64Array(128),
      b128c: new Float64Array(128),
      b112a: new Float64Array(112),
      b112b: new Float64Array(112),
      b112c: new Float64Array(112),
      b96a: new Float64Array(96),
      b96b: new Float64Array(96),
      b64: new Float64Array(64),
      b48a: new Float64Array(NUM_FEATURES),
      b48b: new Float64Array(NUM_FEATURES),
      b32: new Float64Array(32),
      b24a: new Float64Array(LATENT_DIM),
      b24b: new Float64Array(LATENT_DIM),
      b16: new Float64Array(NUM_CLASSES),
    },
    metadata,
  };

  return cachedRuntime;
}

// ---------------------------------------------------------------------------
// Core Mathematical Primitives (Forward & Exact Analytical Backprop)
// ---------------------------------------------------------------------------

function clamp(v: number, lo: number, hi: number): number {
  if (v < lo) return lo;
  if (v > hi) return hi;
  return v;
}

function sigmoidScalar(x: number): number {
  if (x >= 0) {
    return 1 / (1 + Math.exp(-x));
  }
  const e = Math.exp(x);
  return e / (1 + e);
}

function sigmoidForward(x: Float64Array): Float64Array {
  const dim = x.length;
  const out = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    out[i] = sigmoidScalar(x[i] ?? 0);
  }
  return out;
}

function linearForwardInto(
  x: Float64Array,
  w: Float32Array,
  b: Float32Array,
  outDim: number,
  inDim: number,
  y: Float64Array
): void {
  for (let o = 0; o < outDim; o++) {
    let acc = b[o]!;
    const rowOffset = o * inDim;
    let i = 0;
    for (; i + 3 < inDim; i += 4) {
      acc +=
        w[rowOffset + i]! * x[i]! +
        w[rowOffset + i + 1]! * x[i + 1]! +
        w[rowOffset + i + 2]! * x[i + 2]! +
        w[rowOffset + i + 3]! * x[i + 3]!;
    }
    for (; i < inDim; i++) {
      acc += w[rowOffset + i]! * x[i]!;
    }
    y[o] = acc;
  }
}

function linearForward(
  x: Float64Array,
  w: Float32Array,
  b: Float32Array,
  outDim: number,
  inDim: number
): Float64Array {
  const y = new Float64Array(outDim);
  linearForwardInto(x, w, b, outDim, inDim, y);
  return y;
}

function linearBackwardInput(
  dy: Float64Array,
  w: Float32Array,
  outDim: number,
  inDim: number
): Float64Array {
  const dx = new Float64Array(inDim);
  for (let o = 0; o < outDim; o++) {
    const gradOut = dy[o]!;
    const rowOffset = o * inDim;
    let i = 0;
    for (; i + 3 < inDim; i += 4) {
      dx[i] = dx[i]! + gradOut * w[rowOffset + i]!;
      dx[i + 1] = dx[i + 1]! + gradOut * w[rowOffset + i + 1]!;
      dx[i + 2] = dx[i + 2]! + gradOut * w[rowOffset + i + 2]!;
      dx[i + 3] = dx[i + 3]! + gradOut * w[rowOffset + i + 3]!;
    }
    for (; i < inDim; i++) {
      dx[i] = dx[i]! + gradOut * w[rowOffset + i]!;
    }
  }
  return dx;
}

function layerNormInPlace(
  x: Float64Array,
  gamma: Float32Array,
  beta: Float32Array,
  eps: number
): void {
  const dim = x.length;
  let mean = 0;
  for (let i = 0; i < dim; i++) {
    mean += x[i]!;
  }
  mean /= dim;

  let variance = 0;
  for (let i = 0; i < dim; i++) {
    const diff = x[i]! - mean;
    variance += diff * diff;
  }
  variance /= dim;

  const invStd = 1 / Math.sqrt(variance + eps);
  for (let i = 0; i < dim; i++) {
    x[i] = gamma[i]! * ((x[i]! - mean) * invStd) + beta[i]!;
  }
}

function geluTanhInPlace(x: Float64Array): void {
  const dim = x.length;
  for (let i = 0; i < dim; i++) {
    const xi = x[i]!;
    const u = SQRT_2_OVER_PI * (xi + GELU_COEFF * xi * xi * xi);
    x[i] = 0.5 * xi * (1 + Math.tanh(u));
  }
}

function sigmoidInPlace(x: Float64Array): void {
  const dim = x.length;
  for (let i = 0; i < dim; i++) {
    x[i] = sigmoidScalar(x[i]!);
  }
}

function softmaxBenignProb(logits: Float64Array, temperature: number): number {
  const dim = logits.length;
  const invT = 1 / Math.max(temperature, 1e-6);
  let maxVal = -Infinity;
  for (let i = 0; i < dim; i++) {
    const v = logits[i]! * invT;
    logits[i] = v;
    if (v > maxVal) maxVal = v;
  }
  let sumExp = 0;
  let exp0 = 0;
  for (let i = 0; i < dim; i++) {
    const e = Math.exp(logits[i]! - maxVal);
    if (i === 0) exp0 = e;
    sumExp += e;
  }
  return sumExp > 0 ? exp0 / sumExp : 1 / dim;
}

interface LayerNormCache {
  readonly out: Float64Array;
  readonly xhat: Float64Array;
  readonly invStd: number;
}

function layerNormForward(
  x: Float64Array,
  gamma: Float32Array,
  beta: Float32Array,
  eps: number
): LayerNormCache {
  const dim = x.length;
  let mean = 0;
  for (let i = 0; i < dim; i++) {
    mean += x[i] ?? 0;
  }
  mean /= dim;

  let variance = 0;
  for (let i = 0; i < dim; i++) {
    const diff = (x[i] ?? 0) - mean;
    variance += diff * diff;
  }
  variance /= dim;

  const invStd = 1 / Math.sqrt(variance + eps);
  const xhat = new Float64Array(dim);
  const out = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    const h = ((x[i] ?? 0) - mean) * invStd;
    xhat[i] = h;
    out[i] = (gamma[i] ?? 1) * h + (beta[i] ?? 0);
  }
  return { out, xhat, invStd };
}

function layerNormBackwardInput(
  dy: Float64Array,
  xhat: Float64Array,
  invStd: number,
  gamma: Float32Array
): Float64Array {
  const dim = dy.length;
  let meanG = 0;
  let meanGXhat = 0;
  const g = new Float64Array(dim);

  for (let i = 0; i < dim; i++) {
    const gi = (dy[i] ?? 0) * (gamma[i] ?? 1);
    g[i] = gi;
    meanG += gi;
    meanGXhat += gi * (xhat[i] ?? 0);
  }
  meanG /= dim;
  meanGXhat /= dim;

  const dx = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    dx[i] = invStd * ((g[i] ?? 0) - meanG - (xhat[i] ?? 0) * meanGXhat);
  }
  return dx;
}

function geluTanhForward(x: Float64Array): Float64Array {
  const dim = x.length;
  const out = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    const xi = x[i] ?? 0;
    const u = SQRT_2_OVER_PI * (xi + GELU_COEFF * xi * xi * xi);
    out[i] = 0.5 * xi * (1 + Math.tanh(u));
  }
  return out;
}

function geluTanhBackward(dy: Float64Array, x: Float64Array): Float64Array {
  const dim = dy.length;
  const dx = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    const xi = x[i] ?? 0;
    const x2 = xi * xi;
    const u = SQRT_2_OVER_PI * (xi + GELU_COEFF * x2 * xi);
    const t = Math.tanh(u);
    const duDx = SQRT_2_OVER_PI * (1 + 3 * GELU_COEFF * x2);
    const dGelu = 0.5 * (1 + t) + 0.5 * xi * (1 - t * t) * duDx;
    dx[i] = (dy[i] ?? 0) * dGelu;
  }
  return dx;
}

function softmaxCalibrated(logits: Float64Array, temperature: number): Float64Array {
  const dim = logits.length;
  const invT = 1 / Math.max(temperature, 1e-6);
  let maxVal = -Infinity;
  const scaled = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    const v = (logits[i] ?? 0) * invT;
    scaled[i] = v;
    if (v > maxVal) maxVal = v;
  }

  let sumExp = 0;
  const probs = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    const e = Math.exp((scaled[i] ?? 0) - maxVal);
    probs[i] = e;
    sumExp += e;
  }
  const invSum = sumExp > 0 ? 1 / sumExp : 1 / dim;
  for (let i = 0; i < dim; i++) {
    probs[i] = (probs[i] ?? 0) * invSum;
  }
  return probs;
}

function shannonEntropy(probs: Float64Array): number {
  let h = 0;
  for (let i = 0; i < probs.length; i++) {
    const p = probs[i] ?? 0;
    if (p > 1e-30) {
      h -= p * Math.log(p);
    }
  }
  return h;
}

function calibratePercentileScore(
  val: number,
  p95: number,
  p99: number,
  p999: number,
  minScale: number
): number {
  const m = val > 0 && Number.isFinite(val) ? val : 0;
  const eps = 1e-9;
  if (m <= p95) {
    return 30 * (m / Math.max(p95, eps));
  }
  if (m <= p99) {
    return 30 + 20 * ((m - p95) / Math.max(p99 - p95, eps));
  }
  if (m <= p999) {
    return 50 + 25 * ((m - p99) / Math.max(p999 - p99, eps));
  }
  const scale = Math.max(p999 - p95, minScale);
  return 75 + 25 * (1 - Math.exp(-(m - p999) / scale));
}

function computeMahalanobisDistanceInto(
  latent: Float64Array,
  mean: Float32Array,
  precision: Float32Array,
  diff: Float64Array
): number {
  for (let i = 0; i < LATENT_DIM; i++) {
    diff[i] = latent[i]! - mean[i]!;
  }
  let quad = 0;
  for (let i = 0; i < LATENT_DIM; i++) {
    const di = diff[i]!;
    const rowOffset = i * LATENT_DIM;
    let rowSum = 0;
    for (let j = 0; j < LATENT_DIM; j++) {
      rowSum += precision[rowOffset + j]! * diff[j]!;
    }
    quad += di * rowSum;
  }
  return Math.sqrt(quad > 0 && Number.isFinite(quad) ? quad : 0);
}

function computeMahalanobisDistance(
  latent: Float64Array,
  mean: Float32Array,
  precision: Float32Array
): number {
  const diff = new Float64Array(LATENT_DIM);
  return computeMahalanobisDistanceInto(latent, mean, precision, diff);
}

function computeCompositeScore(
  benignProb: number,
  aeScore: number,
  mahalScore: number,
  rt: DecodedRuntime
): number {
  const pCls = clamp(1 - clamp(benignProb, 0, 1), 0, 1);
  const headBScore = Math.max(clamp(aeScore, 0, 100), clamp(mahalScore, 0, 100));
  const pOodExcess = clamp((headBScore - 50) / 50, 0, 1);
  const noisyOr = 1 - (1 - pCls) * (1 - rt.noisyOrAeWeight * pOodExcess);
  return clamp(100 * (rt.noisyOrBlend * noisyOr + rt.aeBaseBlend * (headBScore / 100)), 0, 100);
}

function sanitizeFeatures(features: BehavioralFeatureVector, rt: DecodedRuntime): Float64Array {
  const out = new Float64Array(NUM_FEATURES);
  const arr: readonly unknown[] | null = Array.isArray(features) ? features : null;
  const record =
    arr === null && features !== null && typeof features === 'object'
      ? (features as Partial<Record<BehavioralFeatureName, unknown>>)
      : null;

  for (let i = 0; i < NUM_FEATURES; i++) {
    const name = BEHAVIORAL_FEATURE_NAMES[i];
    const rawVal: unknown =
      arr !== null ? arr[i] : name !== undefined && record !== null ? record[name] : undefined;
    const finiteVal =
      typeof rawVal === 'number' && Number.isFinite(rawVal) ? rawVal : (rt.featureDefault[i] ?? 0);
    out[i] = clamp(finiteVal, rt.featureMin[i] ?? 0, rt.featureMax[i] ?? 1);
  }
  return out;
}

function resolveBaselineTargets(
  baselineMedians: BehavioralFeatureVector | undefined,
  rt: DecodedRuntime
): Float64Array {
  const out = new Float64Array(rt.benignMedians);
  if (baselineMedians === undefined || baselineMedians === null) {
    return out;
  }
  const arr: readonly unknown[] | null = Array.isArray(baselineMedians) ? baselineMedians : null;
  const record =
    arr === null && typeof baselineMedians === 'object'
      ? (baselineMedians as Partial<Record<BehavioralFeatureName, unknown>>)
      : null;

  for (let i = 0; i < NUM_FEATURES; i++) {
    const name = BEHAVIORAL_FEATURE_NAMES[i];
    const rawVal: unknown =
      arr !== null ? arr[i] : name !== undefined && record !== null ? record[name] : undefined;
    if (typeof rawVal === 'number' && Number.isFinite(rawVal)) {
      out[i] = clamp(rawVal, rt.featureMin[i] ?? 0, rt.featureMax[i] ?? 1);
    }
  }
  return out;
}

function argmax(arr: Float64Array): number {
  let bestIdx = 0;
  let bestVal = arr[0] ?? -Infinity;
  for (let i = 1; i < arr.length; i++) {
    const v = arr[i] ?? -Infinity;
    if (v > bestVal) {
      bestVal = v;
      bestIdx = i;
    }
  }
  return bestIdx;
}

// ---------------------------------------------------------------------------
// Head A: Ensemble Member Forward & Exact Analytical Backprop Passes
// ---------------------------------------------------------------------------

interface SeResCache {
  readonly probs: Float64Array;
  readonly ln0: LayerNormCache;
  readonly lnR1: LayerNormCache;
  readonly uR2: Float64Array;
  readonly se1: Float64Array;
  readonly seGate: Float64Array;
  readonly lnR2: LayerNormCache;
  readonly ln3: LayerNormCache;
}

function forwardSeResMlp(zCls: Float64Array, rt: DecodedRuntime): SeResCache {
  const m = rt.m0;
  const u0 = linearForward(zCls, m.fcInW, m.fcInB, 128, NUM_FEATURES);
  const ln0 = layerNormForward(u0, m.lnInW, m.lnInB, rt.lnEps);
  const h0 = geluTanhForward(ln0.out);

  const uR1 = linearForward(h0, m.fcRes1W, m.fcRes1B, 32, 128);
  const lnR1 = layerNormForward(uR1, m.lnRes1W, m.lnRes1B, rt.lnEps);
  const aR1 = geluTanhForward(lnR1.out);
  const uR2 = linearForward(aR1, m.fcRes2W, m.fcRes2B, 128, 32);

  const se1 = linearForward(uR2, m.seFc1W, m.seFc1B, 32, 128);
  const se1A = geluTanhForward(se1);
  const se2 = linearForward(se1A, m.seFc2W, m.seFc2B, 128, 32);
  const seGate = sigmoidForward(se2);

  const s2 = new Float64Array(128);
  for (let i = 0; i < 128; i++) {
    s2[i] = (h0[i] ?? 0) + (uR2[i] ?? 0) * (seGate[i] ?? 0);
  }
  const lnR2 = layerNormForward(s2, m.lnRes2W, m.lnRes2B, rt.lnEps);

  const u3 = linearForward(lnR2.out, m.fcMidW, m.fcMidB, 64, 128);
  const ln3 = layerNormForward(u3, m.lnMidW, m.lnMidB, rt.lnEps);
  const h2 = geluTanhForward(ln3.out);
  const logits = linearForward(h2, m.fcOutW, m.fcOutB, NUM_CLASSES, 64);
  const probs = softmaxCalibrated(logits, rt.temp0);

  return { probs, ln0, lnR1, uR2, se1, seGate, lnR2, ln3 };
}

function backwardSeResMlp(
  dLogits: Float64Array,
  cache: SeResCache,
  rt: DecodedRuntime
): Float64Array {
  const m = rt.m0;
  const dH2 = linearBackwardInput(dLogits, m.fcOutW, NUM_CLASSES, 64);
  const dLn3Out = geluTanhBackward(dH2, cache.ln3.out);
  const dU3 = layerNormBackwardInput(dLn3Out, cache.ln3.xhat, cache.ln3.invStd, m.lnMidW);
  const dH1 = linearBackwardInput(dU3, m.fcMidW, 64, 128);

  const dS2 = layerNormBackwardInput(dH1, cache.lnR2.xhat, cache.lnR2.invStd, m.lnRes2W);

  const dSe2 = new Float64Array(128);
  for (let i = 0; i < 128; i++) {
    const g = cache.seGate[i] ?? 0;
    dSe2[i] = (dS2[i] ?? 0) * (cache.uR2[i] ?? 0) * g * (1 - g);
  }
  const dSe1A = linearBackwardInput(dSe2, m.seFc2W, 128, 32);
  const dSe1 = geluTanhBackward(dSe1A, cache.se1);
  const dUR2Se = linearBackwardInput(dSe1, m.seFc1W, 32, 128);

  const dUR2 = new Float64Array(128);
  for (let i = 0; i < 128; i++) {
    dUR2[i] = (dS2[i] ?? 0) * (cache.seGate[i] ?? 0) + (dUR2Se[i] ?? 0);
  }

  const dAR1 = linearBackwardInput(dUR2, m.fcRes2W, 128, 32);
  const dLnR1Out = geluTanhBackward(dAR1, cache.lnR1.out);
  const dUR1 = layerNormBackwardInput(dLnR1Out, cache.lnR1.xhat, cache.lnR1.invStd, m.lnRes1W);
  const dH0Branch = linearBackwardInput(dUR1, m.fcRes1W, 32, 128);

  const dH0 = new Float64Array(128);
  for (let i = 0; i < 128; i++) {
    dH0[i] = (dS2[i] ?? 0) + (dH0Branch[i] ?? 0);
  }
  const dLn0Out = geluTanhBackward(dH0, cache.ln0.out);
  const dU0 = layerNormBackwardInput(dLn0Out, cache.ln0.xhat, cache.ln0.invStd, m.lnInW);
  return linearBackwardInput(dU0, m.fcInW, 128, NUM_FEATURES);
}

interface GatedResCache {
  readonly probs: Float64Array;
  readonly ln0: LayerNormCache;
  readonly lnVal: LayerNormCache;
  readonly val: Float64Array;
  readonly gate: Float64Array;
  readonly lnRes: LayerNormCache;
  readonly ln3: LayerNormCache;
}

function forwardGatedResMlp(zCls: Float64Array, rt: DecodedRuntime): GatedResCache {
  const m = rt.m1;
  const u0 = linearForward(zCls, m.fcInW, m.fcInB, 112, NUM_FEATURES);
  const ln0 = layerNormForward(u0, m.lnInW, m.lnInB, rt.lnEps);
  const h0 = geluTanhForward(ln0.out);

  const uVal = linearForward(h0, m.fcValW, m.fcValB, 112, 112);
  const lnVal = layerNormForward(uVal, m.lnValW, m.lnValB, rt.lnEps);
  const val = geluTanhForward(lnVal.out);

  const uGate = linearForward(h0, m.fcGateW, m.fcGateB, 112, 112);
  const gate = sigmoidForward(uGate);

  const s1 = new Float64Array(112);
  for (let i = 0; i < 112; i++) {
    s1[i] = (h0[i] ?? 0) + (val[i] ?? 0) * (gate[i] ?? 0);
  }
  const lnRes = layerNormForward(s1, m.lnResW, m.lnResB, rt.lnEps);

  const u3 = linearForward(lnRes.out, m.fcMidW, m.fcMidB, 64, 112);
  const ln3 = layerNormForward(u3, m.lnMidW, m.lnMidB, rt.lnEps);
  const h2 = geluTanhForward(ln3.out);
  const logits = linearForward(h2, m.fcOutW, m.fcOutB, NUM_CLASSES, 64);
  const probs = softmaxCalibrated(logits, rt.temp1);

  return { probs, ln0, lnVal, val, gate, lnRes, ln3 };
}

function backwardGatedResMlp(
  dLogits: Float64Array,
  cache: GatedResCache,
  rt: DecodedRuntime
): Float64Array {
  const m = rt.m1;
  const dH2 = linearBackwardInput(dLogits, m.fcOutW, NUM_CLASSES, 64);
  const dLn3Out = geluTanhBackward(dH2, cache.ln3.out);
  const dU3 = layerNormBackwardInput(dLn3Out, cache.ln3.xhat, cache.ln3.invStd, m.lnMidW);
  const dH1 = linearBackwardInput(dU3, m.fcMidW, 64, 112);

  const dS1 = layerNormBackwardInput(dH1, cache.lnRes.xhat, cache.lnRes.invStd, m.lnResW);

  const dVal = new Float64Array(112);
  const dUGate = new Float64Array(112);
  for (let i = 0; i < 112; i++) {
    const ds = dS1[i] ?? 0;
    const g = cache.gate[i] ?? 0;
    dVal[i] = ds * g;
    dUGate[i] = ds * (cache.val[i] ?? 0) * g * (1 - g);
  }

  const dH0Gate = linearBackwardInput(dUGate, m.fcGateW, 112, 112);
  const dLnValOut = geluTanhBackward(dVal, cache.lnVal.out);
  const dUVal = layerNormBackwardInput(dLnValOut, cache.lnVal.xhat, cache.lnVal.invStd, m.lnValW);
  const dH0Val = linearBackwardInput(dUVal, m.fcValW, 112, 112);

  const dH0 = new Float64Array(112);
  for (let i = 0; i < 112; i++) {
    dH0[i] = (dS1[i] ?? 0) + (dH0Val[i] ?? 0) + (dH0Gate[i] ?? 0);
  }
  const dLn0Out = geluTanhBackward(dH0, cache.ln0.out);
  const dU0 = layerNormBackwardInput(dLn0Out, cache.ln0.xhat, cache.ln0.invStd, m.lnInW);
  return linearBackwardInput(dU0, m.fcInW, 112, NUM_FEATURES);
}

interface FeatureAttnCache {
  readonly probs: Float64Array;
  readonly sigAttn: Float64Array;
  readonly ln0: LayerNormCache;
  readonly ln1: LayerNormCache;
  readonly ln2: LayerNormCache;
  readonly ln3: LayerNormCache;
}

function forwardFeatureAttnMlp(zCls: Float64Array, rt: DecodedRuntime): FeatureAttnCache {
  const m = rt.m2;
  const uAttn = linearForward(zCls, m.fcAttnW, m.fcAttnB, NUM_FEATURES, NUM_FEATURES);
  const sigAttn = sigmoidForward(uAttn);
  const zAttn = new Float64Array(NUM_FEATURES);
  for (let i = 0; i < NUM_FEATURES; i++) {
    zAttn[i] = (zCls[i] ?? 0) * (0.5 + (sigAttn[i] ?? 0));
  }

  const u0 = linearForward(zAttn, m.fcInW, m.fcInB, 96, NUM_FEATURES);
  const ln0 = layerNormForward(u0, m.lnInW, m.lnInB, rt.lnEps);
  const h0 = geluTanhForward(ln0.out);

  const u1 = linearForward(h0, m.fcResW, m.fcResB, 96, 96);
  const ln1 = layerNormForward(u1, m.lnRes1W, m.lnRes1B, rt.lnEps);
  const a1 = geluTanhForward(ln1.out);

  const s1 = new Float64Array(96);
  for (let i = 0; i < 96; i++) {
    s1[i] = (h0[i] ?? 0) + (a1[i] ?? 0);
  }
  const ln2 = layerNormForward(s1, m.lnRes2W, m.lnRes2B, rt.lnEps);

  const u3 = linearForward(ln2.out, m.fcMidW, m.fcMidB, 64, 96);
  const ln3 = layerNormForward(u3, m.lnMidW, m.lnMidB, rt.lnEps);
  const h2 = geluTanhForward(ln3.out);
  const logits = linearForward(h2, m.fcOutW, m.fcOutB, NUM_CLASSES, 64);
  const probs = softmaxCalibrated(logits, rt.temp2);

  return { probs, sigAttn, ln0, ln1, ln2, ln3 };
}

function backwardFeatureAttnMlp(
  dLogits: Float64Array,
  zCls: Float64Array,
  cache: FeatureAttnCache,
  rt: DecodedRuntime
): Float64Array {
  const m = rt.m2;
  const dH2 = linearBackwardInput(dLogits, m.fcOutW, NUM_CLASSES, 64);
  const dLn3Out = geluTanhBackward(dH2, cache.ln3.out);
  const dU3 = layerNormBackwardInput(dLn3Out, cache.ln3.xhat, cache.ln3.invStd, m.lnMidW);
  const dH1 = linearBackwardInput(dU3, m.fcMidW, 64, 96);

  const dS1 = layerNormBackwardInput(dH1, cache.ln2.xhat, cache.ln2.invStd, m.lnRes2W);
  const dLn1Out = geluTanhBackward(dS1, cache.ln1.out);
  const dU1 = layerNormBackwardInput(dLn1Out, cache.ln1.xhat, cache.ln1.invStd, m.lnRes1W);
  const dH0Branch = linearBackwardInput(dU1, m.fcResW, 96, 96);

  const dH0 = new Float64Array(96);
  for (let i = 0; i < 96; i++) {
    dH0[i] = (dS1[i] ?? 0) + (dH0Branch[i] ?? 0);
  }
  const dLn0Out = geluTanhBackward(dH0, cache.ln0.out);
  const dU0 = layerNormBackwardInput(dLn0Out, cache.ln0.xhat, cache.ln0.invStd, m.lnInW);
  const dZAttn = linearBackwardInput(dU0, m.fcInW, 96, NUM_FEATURES);

  const dUAttn = new Float64Array(NUM_FEATURES);
  for (let i = 0; i < NUM_FEATURES; i++) {
    const s = cache.sigAttn[i] ?? 0;
    dUAttn[i] = (dZAttn[i] ?? 0) * (zCls[i] ?? 0) * s * (1 - s);
  }
  const dZClsAttn = linearBackwardInput(dUAttn, m.fcAttnW, NUM_FEATURES, NUM_FEATURES);

  const dZCls = new Float64Array(NUM_FEATURES);
  for (let i = 0; i < NUM_FEATURES; i++) {
    dZCls[i] = (dZAttn[i] ?? 0) * (0.5 + (cache.sigAttn[i] ?? 0)) + (dZClsAttn[i] ?? 0);
  }
  return dZCls;
}

// ---------------------------------------------------------------------------
// Head B: Benign-Only Autoencoder + 24-dim Latent Mahalanobis Forward Pass
// ---------------------------------------------------------------------------

interface HeadBResult {
  readonly aeMse: number;
  readonly aeScore: number;
  readonly mahalDist: number;
  readonly mahalScore: number;
  readonly signedResiduals: Float64Array;
  readonly sqResiduals: Float64Array;
}

function forwardHeadB(zAe: Float64Array, rt: DecodedRuntime): HeadBResult {
  const a = rt.ae;
  const e1 = geluTanhForward(
    layerNormForward(
      linearForward(zAe, a.enc1W, a.enc1B, 64, NUM_FEATURES),
      a.enc1LnW,
      a.enc1LnB,
      rt.lnEps
    ).out
  );
  const latent = geluTanhForward(
    layerNormForward(
      linearForward(e1, a.enc2W, a.enc2B, LATENT_DIM, 64),
      a.enc2LnW,
      a.enc2LnB,
      rt.lnEps
    ).out
  );
  const d1 = geluTanhForward(
    layerNormForward(
      linearForward(latent, a.dec1W, a.dec1B, 64, LATENT_DIM),
      a.dec1LnW,
      a.dec1LnB,
      rt.lnEps
    ).out
  );
  const recon = linearForward(d1, a.dec2W, a.dec2B, NUM_FEATURES, 64);

  let mseSum = 0;
  const signedResiduals = new Float64Array(NUM_FEATURES);
  const sqResiduals = new Float64Array(NUM_FEATURES);
  for (let i = 0; i < NUM_FEATURES; i++) {
    const diff = (zAe[i] ?? 0) - (recon[i] ?? 0);
    const sq = diff * diff;
    signedResiduals[i] = diff;
    sqResiduals[i] = sq;
    mseSum += sq;
  }
  const aeMse = mseSum / NUM_FEATURES;
  const aeScore = clamp(
    calibratePercentileScore(aeMse, rt.aeP95, rt.aeP99, rt.aeP999, 0.25),
    0,
    100
  );

  const mahalDist = computeMahalanobisDistance(latent, rt.mahalMean, rt.mahalPrecision);
  const mahalScore = clamp(
    calibratePercentileScore(mahalDist, rt.mahalP95, rt.mahalP99, rt.mahalP999, 0.5),
    0,
    100
  );

  return { aeMse, aeScore, mahalDist, mahalScore, signedResiduals, sqResiduals };
}

// Zero-allocation forward-only composite anomaly evaluation for counterfactual simulation.
// Executes identical IEEE-754 float64 arithmetic to evaluateFullState without retaining
// intermediate backpropagation caches or allocating per-layer typed arrays.
function evaluateForwardComposite(sanitized: Float64Array, rt: DecodedRuntime): number {
  const s = rt.scratch;
  const zCls = s.zCls;
  const zAe = s.zAe;
  for (let i = 0; i < NUM_FEATURES; i++) {
    const x = sanitized[i]!;
    zCls[i] = clamp((x - rt.clsMean[i]!) / rt.clsStd[i]!, -rt.clsZClip, rt.clsZClip);
    zAe[i] = clamp((x - rt.aeMean[i]!) / rt.aeStd[i]!, -rt.aeZClip, rt.aeZClip);
  }

  // Member 0 (se_resmlp) -> p0[0]
  const m0 = rt.m0;
  linearForwardInto(zCls, m0.fcInW, m0.fcInB, 128, NUM_FEATURES, s.b128a);
  layerNormInPlace(s.b128a, m0.lnInW, m0.lnInB, rt.lnEps);
  geluTanhInPlace(s.b128a);
  linearForwardInto(s.b128a, m0.fcRes1W, m0.fcRes1B, 32, 128, s.b32);
  layerNormInPlace(s.b32, m0.lnRes1W, m0.lnRes1B, rt.lnEps);
  geluTanhInPlace(s.b32);
  linearForwardInto(s.b32, m0.fcRes2W, m0.fcRes2B, 128, 32, s.b128b);
  linearForwardInto(s.b128b, m0.seFc1W, m0.seFc1B, 32, 128, s.b32);
  geluTanhInPlace(s.b32);
  linearForwardInto(s.b32, m0.seFc2W, m0.seFc2B, 128, 32, s.b128c);
  sigmoidInPlace(s.b128c);
  for (let i = 0; i < 128; i++) {
    s.b128a[i] = s.b128a[i]! + s.b128b[i]! * s.b128c[i]!;
  }
  layerNormInPlace(s.b128a, m0.lnRes2W, m0.lnRes2B, rt.lnEps);
  linearForwardInto(s.b128a, m0.fcMidW, m0.fcMidB, 64, 128, s.b64);
  layerNormInPlace(s.b64, m0.lnMidW, m0.lnMidB, rt.lnEps);
  geluTanhInPlace(s.b64);
  linearForwardInto(s.b64, m0.fcOutW, m0.fcOutB, NUM_CLASSES, 64, s.b16);
  const p0 = softmaxBenignProb(s.b16, rt.temp0);

  // Member 1 (gated_resmlp) -> p1[0]
  const m1 = rt.m1;
  linearForwardInto(zCls, m1.fcInW, m1.fcInB, 112, NUM_FEATURES, s.b112a);
  layerNormInPlace(s.b112a, m1.lnInW, m1.lnInB, rt.lnEps);
  geluTanhInPlace(s.b112a);
  linearForwardInto(s.b112a, m1.fcValW, m1.fcValB, 112, 112, s.b112b);
  layerNormInPlace(s.b112b, m1.lnValW, m1.lnValB, rt.lnEps);
  geluTanhInPlace(s.b112b);
  linearForwardInto(s.b112a, m1.fcGateW, m1.fcGateB, 112, 112, s.b112c);
  sigmoidInPlace(s.b112c);
  for (let i = 0; i < 112; i++) {
    s.b112a[i] = s.b112a[i]! + s.b112b[i]! * s.b112c[i]!;
  }
  layerNormInPlace(s.b112a, m1.lnResW, m1.lnResB, rt.lnEps);
  linearForwardInto(s.b112a, m1.fcMidW, m1.fcMidB, 64, 112, s.b64);
  layerNormInPlace(s.b64, m1.lnMidW, m1.lnMidB, rt.lnEps);
  geluTanhInPlace(s.b64);
  linearForwardInto(s.b64, m1.fcOutW, m1.fcOutB, NUM_CLASSES, 64, s.b16);
  const p1 = softmaxBenignProb(s.b16, rt.temp1);

  // Member 2 (feature_attn_mlp) -> p2[0]
  const m2 = rt.m2;
  linearForwardInto(zCls, m2.fcAttnW, m2.fcAttnB, NUM_FEATURES, NUM_FEATURES, s.b48a);
  sigmoidInPlace(s.b48a);
  for (let i = 0; i < NUM_FEATURES; i++) {
    s.b48b[i] = zCls[i]! * (0.5 + s.b48a[i]!);
  }
  linearForwardInto(s.b48b, m2.fcInW, m2.fcInB, 96, NUM_FEATURES, s.b96a);
  layerNormInPlace(s.b96a, m2.lnInW, m2.lnInB, rt.lnEps);
  geluTanhInPlace(s.b96a);
  linearForwardInto(s.b96a, m2.fcResW, m2.fcResB, 96, 96, s.b96b);
  layerNormInPlace(s.b96b, m2.lnRes1W, m2.lnRes1B, rt.lnEps);
  geluTanhInPlace(s.b96b);
  for (let i = 0; i < 96; i++) {
    s.b96a[i] = s.b96a[i]! + s.b96b[i]!;
  }
  layerNormInPlace(s.b96a, m2.lnRes2W, m2.lnRes2B, rt.lnEps);
  linearForwardInto(s.b96a, m2.fcMidW, m2.fcMidB, 64, 96, s.b64);
  layerNormInPlace(s.b64, m2.lnMidW, m2.lnMidB, rt.lnEps);
  geluTanhInPlace(s.b64);
  linearForwardInto(s.b64, m2.fcOutW, m2.fcOutB, NUM_CLASSES, 64, s.b16);
  const p2 = softmaxBenignProb(s.b16, rt.temp2);

  const benignProb = (p0 + p1 + p2) / 3;

  // Head B: Autoencoder MSE + 24-dim Latent Mahalanobis
  const a = rt.ae;
  linearForwardInto(zAe, a.enc1W, a.enc1B, 64, NUM_FEATURES, s.b64);
  layerNormInPlace(s.b64, a.enc1LnW, a.enc1LnB, rt.lnEps);
  geluTanhInPlace(s.b64);
  linearForwardInto(s.b64, a.enc2W, a.enc2B, LATENT_DIM, 64, s.b24a);
  layerNormInPlace(s.b24a, a.enc2LnW, a.enc2LnB, rt.lnEps);
  geluTanhInPlace(s.b24a);
  linearForwardInto(s.b24a, a.dec1W, a.dec1B, 64, LATENT_DIM, s.b64);
  layerNormInPlace(s.b64, a.dec1LnW, a.dec1LnB, rt.lnEps);
  geluTanhInPlace(s.b64);
  linearForwardInto(s.b64, a.dec2W, a.dec2B, NUM_FEATURES, 64, s.b48a);

  let mseSum = 0;
  for (let i = 0; i < NUM_FEATURES; i++) {
    const diff = zAe[i]! - s.b48a[i]!;
    mseSum += diff * diff;
  }
  const aeMse = mseSum / NUM_FEATURES;
  const aeScore = clamp(
    calibratePercentileScore(aeMse, rt.aeP95, rt.aeP99, rt.aeP999, 0.25),
    0,
    100
  );

  const mahalDist = computeMahalanobisDistanceInto(s.b24a, rt.mahalMean, rt.mahalPrecision, s.b24b);
  const mahalScore = clamp(
    calibratePercentileScore(mahalDist, rt.mahalP95, rt.mahalP99, rt.mahalP999, 0.5),
    0,
    100
  );

  return computeCompositeScore(benignProb, aeScore, mahalScore, rt);
}

// ---------------------------------------------------------------------------
// Head C: Core Scoring State & Deterministic Counterfactual Simulator
// ---------------------------------------------------------------------------

interface InternalScoreState {
  readonly sanitized: Float64Array;
  readonly zCls: Float64Array;
  readonly probs: Float64Array;
  readonly predIdx: number;
  readonly predProb: number;
  readonly benignProb: number;
  readonly epistemicUncertainty: number;
  readonly uncertaintyBand: UncertaintyBand;
  readonly ensembleAgreement: number;
  readonly dZCls: Float64Array;
  readonly headB: HeadBResult;
  readonly rawAnomalyScore: number;
  readonly anomalyScore: number;
}

function evaluateFullState(
  features: BehavioralFeatureVector,
  rt: DecodedRuntime
): InternalScoreState {
  const sanitized = sanitizeFeatures(features, rt);
  const zCls = new Float64Array(NUM_FEATURES);
  const zAe = new Float64Array(NUM_FEATURES);
  for (let i = 0; i < NUM_FEATURES; i++) {
    const x = sanitized[i] ?? 0;
    zCls[i] = clamp((x - (rt.clsMean[i] ?? 0)) / (rt.clsStd[i] ?? 1), -rt.clsZClip, rt.clsZClip);
    zAe[i] = clamp((x - (rt.aeMean[i] ?? 0)) / (rt.aeStd[i] ?? 1), -rt.aeZClip, rt.aeZClip);
  }

  // ---- Head A: Forward pass across all 3 diverse ensemble members ----
  const c0 = forwardSeResMlp(zCls, rt);
  const c1 = forwardGatedResMlp(zCls, rt);
  const c2 = forwardFeatureAttnMlp(zCls, rt);

  const probs = new Float64Array(NUM_CLASSES);
  for (let k = 0; k < NUM_CLASSES; k++) {
    probs[k] = ((c0.probs[k] ?? 0) + (c1.probs[k] ?? 0) + (c2.probs[k] ?? 0)) / 3;
  }

  const predIdx = argmax(probs);
  const predProb = probs[predIdx] ?? 0;
  const benignProb = clamp(probs[0] ?? 0, 0, 1);

  // Exact normalized Jensen-Shannon Divergence across the 3 calibrated member distributions.
  const hEns = shannonEntropy(probs);
  const hMean =
    (shannonEntropy(c0.probs) + shannonEntropy(c1.probs) + shannonEntropy(c2.probs)) / 3;
  const epistemicUncertainty = clamp(Math.max(0, hEns - hMean) / LN3, 0, 1);
  const uncertaintyBand: UncertaintyBand =
    epistemicUncertainty >= rt.uncHighThreshold
      ? 'high'
      : epistemicUncertainty >= rt.uncMedThreshold
        ? 'medium'
        : 'low';

  let agreeCount = 0;
  if (argmax(c0.probs) === predIdx) agreeCount++;
  if (argmax(c1.probs) === predIdx) agreeCount++;
  if (argmax(c2.probs) === predIdx) agreeCount++;
  const ensembleAgreement = agreeCount / 3;

  // ---- Head C: Exact analytical ensemble backprop for d(log P_ens(predIdx)) / dzCls ----
  // d log((p0 + p1 + p2)/3) / d logits_m(k) = (w_m / T_m) * (1_{k=predIdx} - p_m(k))
  // where w_m = p_m(predIdx) / (p0(predIdx) + p1(predIdx) + p2(predIdx)).
  const p0Pred = c0.probs[predIdx] ?? 0;
  const p1Pred = c1.probs[predIdx] ?? 0;
  const p2Pred = c2.probs[predIdx] ?? 0;
  const sumPred = Math.max(p0Pred + p1Pred + p2Pred, 1e-30);
  const w0InvT = p0Pred / sumPred / Math.max(rt.temp0, 1e-6);
  const w1InvT = p1Pred / sumPred / Math.max(rt.temp1, 1e-6);
  const w2InvT = p2Pred / sumPred / Math.max(rt.temp2, 1e-6);

  const dLogits0 = new Float64Array(NUM_CLASSES);
  const dLogits1 = new Float64Array(NUM_CLASSES);
  const dLogits2 = new Float64Array(NUM_CLASSES);
  for (let k = 0; k < NUM_CLASSES; k++) {
    const target = k === predIdx ? 1 : 0;
    dLogits0[k] = (target - (c0.probs[k] ?? 0)) * w0InvT;
    dLogits1[k] = (target - (c1.probs[k] ?? 0)) * w1InvT;
    dLogits2[k] = (target - (c2.probs[k] ?? 0)) * w2InvT;
  }

  const dZ0 = backwardSeResMlp(dLogits0, c0, rt);
  const dZ1 = backwardGatedResMlp(dLogits1, c1, rt);
  const dZ2 = backwardFeatureAttnMlp(dLogits2, zCls, c2, rt);

  const dZCls = new Float64Array(NUM_FEATURES);
  for (let i = 0; i < NUM_FEATURES; i++) {
    dZCls[i] = (dZ0[i] ?? 0) + (dZ1[i] ?? 0) + (dZ2[i] ?? 0);
  }

  // ---- Head B: Autoencoder + 24-dim Latent Mahalanobis ----
  const headB = forwardHeadB(zAe, rt);
  const rawAnomalyScore = computeCompositeScore(benignProb, headB.aeScore, headB.mahalScore, rt);
  const anomalyScore = clamp(Math.floor(rawAnomalyScore + 0.5), 0, 100);

  return {
    sanitized,
    zCls,
    probs,
    predIdx,
    predProb,
    benignProb,
    epistemicUncertainty,
    uncertaintyBand,
    ensembleAgreement,
    dZCls,
    headB,
    rawAnomalyScore,
    anomalyScore,
  };
}

function roundMetric(v: number): number {
  return Math.round(v * 100) / 100;
}

function formatNum(v: number): string {
  const r = Math.round(v * 1000) / 1000;
  return Number.isInteger(r) ? String(r) : r.toFixed(3).replace(/0+$/, '').replace(/\.$/, '');
}

function computeCounterfactualsFromState(
  state: InternalScoreState,
  targets: Float64Array,
  rt: DecodedRuntime
): readonly BehavioralCounterfactual[] {
  const baseRaw = state.rawAnomalyScore;
  if (baseRaw < 15) {
    return [];
  }

  // Rank deviating behavioral features using both Head B reconstruction residuals
  // and Head A analytical attributions, skipping static metadata flags unless needed.
  const deviating: { index: number; sqRes: number; absAttr: number }[] = [];
  for (let i = 0; i < NUM_FEATURES; i++) {
    const cur = state.sanitized[i] ?? 0;
    const tgt = targets[i] ?? 0;
    if (Math.abs(cur - tgt) <= 1e-4) continue;
    // Skip has_baseline_history (6) and is_privileged_actor (34) as non-actionable metadata.
    if (i === 6 || i === 34) continue;
    const absAttr = Math.abs((state.dZCls[i] ?? 0) * (state.zCls[i] ?? 0));
    const sqRes = state.headB.sqResiduals[i] ?? 0;
    deviating.push({ index: i, sqRes, absAttr });
  }
  if (deviating.length === 0) {
    return [];
  }

  const byRes = [...deviating].sort((a, b) => b.sqRes - a.sqRes || a.index - b.index);
  const byAttr = [...deviating].sort((a, b) => b.absAttr - a.absAttr || a.index - b.index);

  const candidateIndices: number[] = [];
  const seen = new Set<number>();
  const addCandidate = (idx: number): void => {
    if (!seen.has(idx) && candidateIndices.length < 5) {
      seen.add(idx);
      candidateIndices.push(idx);
    }
  };
  for (let k = 0; k < 3 && k < byRes.length; k++) {
    const item = byRes[k];
    if (item !== undefined) addCandidate(item.index);
  }
  for (let k = 0; k < 2 && k < byAttr.length; k++) {
    const item = byAttr[k];
    if (item !== undefined) addCandidate(item.index);
  }
  for (const item of byRes) {
    if (candidateIndices.length >= 5) break;
    addCandidate(item.index);
  }

  const baseScoreRounded = roundMetric(baseRaw);
  const singleResults: {
    readonly index: number;
    readonly feature: BehavioralFeatureName;
    readonly cur: number;
    readonly tgt: number;
    readonly projScore: number;
    readonly scoreDelta: number;
  }[] = [];

  const mutated = new Float64Array(state.sanitized);
  for (const idx of candidateIndices) {
    const feature = BEHAVIORAL_FEATURE_NAMES[idx];
    if (feature === undefined) continue;
    const cur = state.sanitized[idx] ?? 0;
    const tgt = targets[idx] ?? 0;
    mutated[idx] = tgt;
    const projRaw = evaluateForwardComposite(mutated, rt);
    mutated[idx] = cur;
    const projScore = roundMetric(projRaw);
    const scoreDelta = roundMetric(projScore - baseScoreRounded);
    if (projRaw < baseRaw && projScore < baseScoreRounded && scoreDelta < 0) {
      singleResults.push({ index: idx, feature, cur, tgt, projScore, scoreDelta });
    }
  }

  if (singleResults.length > 0) {
    singleResults.sort((a, b) => a.scoreDelta - b.scoreDelta || a.index - b.index);
    return singleResults.slice(0, 3).map((item) => ({
      feature: item.feature,
      current_value: roundMetric(item.cur),
      // Preserve full simulation precision in target_value so reapplying it reproduces projected_score.
      target_value: item.tgt,
      projected_score: item.projScore,
      score_delta: item.scoreDelta,
      summary: `Nudging ${item.feature} from ${formatNum(item.cur)} toward benign baseline ${formatNum(item.tgt)} lowers composite anomaly score from ${formatNum(baseScoreRounded)} to ${formatNum(item.projScore)} (${formatNum(item.scoreDelta)}).`,
    }));
  }

  // Fallback for multi-signal saturated anomalies where single-feature edits leave
  // the composite anomaly score saturated near 100: progressively nudge top residual
  // dimensions together toward benign baseline, preserving signed score deltas and
  // returning ONLY interventions that strictly reduce the score (projected_score < base_score).
  if (byRes.length < 2) {
    return [];
  }
  const progressive = new Float64Array(state.sanitized);
  const jointResults: BehavioralCounterfactual[] = [];
  const maxSteps = Math.min(12, byRes.length);
  for (let step = 0; step < maxSteps && jointResults.length < 3; step++) {
    const item = byRes[step];
    if (item === undefined) break;
    const idx = item.index;
    const feature = BEHAVIORAL_FEATURE_NAMES[idx];
    if (feature === undefined) continue;
    const cur = state.sanitized[idx] ?? 0;
    const tgt = targets[idx] ?? 0;
    progressive[idx] = tgt;
    // step === 0 was already evaluated individually in singleResults and did not lower the score.
    if (step === 0 && seen.has(idx)) {
      continue;
    }
    const projRaw = evaluateForwardComposite(progressive, rt);
    const projScore = roundMetric(projRaw);
    const scoreDelta = roundMetric(projScore - baseScoreRounded);
    if (projRaw < baseRaw && projScore < baseScoreRounded && scoreDelta < 0) {
      jointResults.push({
        feature,
        current_value: roundMetric(cur),
        target_value: tgt,
        projected_score: projScore,
        score_delta: scoreDelta,
        summary: `With prior baseline adjustments, nudging ${feature} from ${formatNum(cur)} toward benign baseline ${formatNum(tgt)} lowers projected anomaly score from ${formatNum(baseScoreRounded)} to ${formatNum(projScore)} (${formatNum(scoreDelta)}).`,
      });
    }
  }
  return jointResults;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/** Return immutable metadata, calibration thresholds, and evaluation metrics for the bundled v2.0.0 model. */
export function getBehavioralModelMetadata(): BehavioralModelMetadata {
  return getRuntime().metadata;
}

/**
 * Deterministically simulate up to 3 concrete counterfactual interventions showing
 * how nudging top risk-increasing features toward a benign baseline lowers the
 * composite anomaly score.
 */
export function generateCounterfactuals(
  input: BehavioralFeatureVector,
  baselineMedians?: BehavioralFeatureVector
): readonly BehavioralCounterfactual[] {
  const rt = getRuntime();
  const state = evaluateFullState(input, rt);
  const targets = resolveBaselineTargets(baselineMedians, rt);
  return computeCounterfactualsFromState(state, targets, rt);
}

/**
 * Deterministically score a 48-feature behavioral telemetry vector (100% backward-compatible
 * with partial or legacy 36-feature inputs) using:
 *  - Head A (3-member diverse calibrated deep ensemble + normalized JSD epistemic uncertainty)
 *  - Head B (benign-only denoising autoencoder + 24-dim regularized latent Mahalanobis OOD)
 *  - Head C (exact analytical ensemble Input x Gradient attributions + counterfactual simulator)
 */
export function scoreBehavioralFeatures(features: BehavioralFeatureVector): BehavioralMlPrediction {
  const rt = getRuntime();
  const state = evaluateFullState(features, rt);
  const counterfactuals = computeCounterfactualsFromState(state, rt.benignMedians, rt);

  const allAttributions: BehavioralFeatureAttribution[] = [];
  const featureAttributions = {} as Record<BehavioralFeatureName, number>;
  const featureResiduals = {} as Record<BehavioralFeatureName, number>;
  const sanitizedArr: number[] = [];

  for (let i = 0; i < NUM_FEATURES; i++) {
    const feature = BEHAVIORAL_FEATURE_NAMES[i];
    if (feature === undefined) continue;
    const value = state.sanitized[i] ?? 0;
    const zVal = state.zCls[i] ?? 0;
    const attr = (state.dZCls[i] ?? 0) * zVal;
    const signedRes = state.headB.signedResiduals[i] ?? 0;
    const sqRes = state.headB.sqResiduals[i] ?? 0;
    const direction: 'elevated' | 'suppressed' | 'neutral' =
      zVal > 0.25 ? 'elevated' : zVal < -0.25 ? 'suppressed' : 'neutral';

    sanitizedArr.push(value);
    featureAttributions[feature] = attr;
    featureResiduals[feature] = sqRes;
    allAttributions.push({
      feature,
      index: i,
      value,
      standardized_value: zVal,
      attribution: attr,
      abs_attribution: Math.abs(attr),
      autoencoder_residual: signedRes,
      autoencoder_squared_error: sqRes,
      direction,
    });
  }

  const topAttributions = [...allAttributions]
    .sort((x, y) => y.abs_attribution - x.abs_attribution || x.index - y.index)
    .slice(0, 5);

  const topAnomalyResiduals = [...allAttributions]
    .sort((x, y) => y.autoencoder_squared_error - x.autoencoder_squared_error || x.index - y.index)
    .slice(0, 5);

  const classProbs = {} as Record<BehavioralPatternClass, number>;
  for (let k = 0; k < NUM_CLASSES; k++) {
    const cname = BEHAVIORAL_PATTERN_CLASSES[k];
    if (cname === undefined) continue;
    classProbs[cname] = state.probs[k] ?? 0;
  }

  const predictedClass = BEHAVIORAL_PATTERN_CLASSES[state.predIdx] ?? 'benign_routine';
  const clsScore = 100 * clamp(1 - state.benignProb, 0, 1);

  return {
    model_version: rt.modelVersion,
    predicted_class: predictedClass,
    confidence: state.predProb,
    benign_probability: state.benignProb,
    class_probabilities: classProbs,
    anomaly_score: state.anomalyScore,
    raw_anomaly_score: state.rawAnomalyScore,
    classifier_anomaly_score: clsScore,
    autoencoder_anomaly_score: state.headB.aeScore,
    autoencoder_error: state.headB.aeMse,
    mahalanobis_distance: state.headB.mahalDist,
    mahalanobis_score: state.headB.mahalScore,
    epistemic_uncertainty: state.epistemicUncertainty,
    uncertainty_band: state.uncertaintyBand,
    ensemble_agreement: state.ensembleAgreement,
    is_ood_anomaly: state.headB.aeMse >= rt.aeP999 || state.headB.mahalDist >= rt.mahalP999,
    top_attributions: topAttributions,
    top_anomaly_residuals: topAnomalyResiduals,
    feature_attributions: featureAttributions,
    feature_residuals: featureResiduals,
    counterfactuals,
    sanitized_features: sanitizedArr,
  };
}
