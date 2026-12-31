// Pure, deterministic Behavioral Pattern & Statistical Anomaly Analysis Engine.
// Zero database, filesystem, or network side effects; browser-safe TypeScript.
// All untrusted actor/network/text storage fields are wrapped via UntrustedText
// before leaving storage or API/MCP boundaries.

import { z } from 'zod';
import { SEVERITIES, type Severity } from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

// ---------------------------------------------------------------------------
// 1. Exact Shared 48-Feature Vector & 16-Class Taxonomy Contract
// ---------------------------------------------------------------------------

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
export const BEHAVIORAL_FEATURE_COUNT = BEHAVIORAL_FEATURE_NAMES.length;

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

export const BEHAVIORAL_SUBJECT_KINDS = [
  'user',
  'api_key',
  'share_link',
  'network',
  'target',
] as const;
export type BehavioralSubjectKind = (typeof BEHAVIORAL_SUBJECT_KINDS)[number];

export const BEHAVIORAL_WINDOWS = ['24h', '7d', '30d', '90d'] as const;
export type BehavioralWindow = (typeof BEHAVIORAL_WINDOWS)[number];

export const BEHAVIORAL_CAMPAIGN_STATUSES = ['active', 'monitoring', 'resolved'] as const;
export type BehavioralCampaignStatus = (typeof BEHAVIORAL_CAMPAIGN_STATUSES)[number];

export const BEHAVIORAL_INSIGHT_STATUSES = [
  'open',
  'acknowledged',
  'dismissed',
  'promoted_to_case',
] as const;
export type BehavioralInsightStatus = (typeof BEHAVIORAL_INSIGHT_STATUSES)[number];

export const DEFAULT_OFF_HOURS_UTC: readonly number[] = [0, 1, 2, 3, 4, 5, 22, 23];

// ---------------------------------------------------------------------------
// 2. Numeric & Network Helpers (pure ASCII, zero external deps)
// ---------------------------------------------------------------------------

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  if (value < min) return min;
  if (value > max) return max;
  return value;
}

function safeLog1p(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return 0;
  return Math.log1p(value);
}

function round4(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.round(value * 10_000) / 10_000;
}

function toEpochMs(at: Date | number | string): number {
  if (typeof at === 'number') return Number.isFinite(at) ? at : 0;
  if (at instanceof Date) {
    const ms = at.getTime();
    return Number.isFinite(ms) ? ms : 0;
  }
  const parsed = Date.parse(at);
  return Number.isFinite(parsed) ? parsed : 0;
}

/**
 * Pure browser-safe IPv4 (/24) and IPv6 (/48) network prefix normalizer.
 * Matches `networkOf` in `@panoptes/capabilities` without importing `node:net`.
 */
export function deriveNetworkPrefix(ip: string | null | undefined): string | null {
  if (!ip) return null;
  const trimmed = ip.trim();
  if (!trimmed || trimmed.length > 45 || trimmed.includes('%')) return null;

  // IPv4 check
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(trimmed)) {
    const parts = trimmed.split('.').map((p) => Number(p));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return null;
    }
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }

  // IPv6 check (supports :: compression and optional embedded IPv4 tail)
  if (!trimmed.includes(':')) return null;
  const expandedV4 = trimmed.replace(
    /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/,
    (_match, a: string, b: string, c: string, d: string) => {
      const octets = [Number(a), Number(b), Number(c), Number(d)];
      if (octets.some((n) => n < 0 || n > 255)) return 'INVALID';
      return `${((octets[0]! << 8) | octets[1]!).toString(16)}:${((octets[2]! << 8) | octets[3]!).toString(16)}`;
    }
  );
  if (expandedV4.includes('INVALID')) return null;
  const halves = expandedV4.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && left.length + right.length > 7) return null;
  const missing = 8 - left.length - right.length;
  const groups = [...left, ...Array.from({ length: missing }, () => '0'), ...right];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  const firstThree = groups.slice(0, 3).map((g) => Number.parseInt(g, 16).toString(16));
  while (firstThree.length > 0 && firstThree.at(-1) === '0') firstThree.pop();
  return `${firstThree.join(':')}::/48`;
}

/** Deterministic, pure-TS 128-bit FNV-1a hex digest for stable ASCII keys. */
function stableHashHex(input: string): string {
  const PRIME = 0x100000001b3n;
  const MASK = 0xffffffffffffffffn;
  let h1 = 0xcbf29ce484222325n;
  let h2 = 0x84222325cbf29ce4n;
  for (let i = 0; i < input.length; i += 1) {
    const code = BigInt(input.charCodeAt(i));
    h1 ^= code;
    h1 = (h1 * PRIME) & MASK;
    h2 ^= code ^ BigInt((i + 1) & 0xff);
    h2 = (h2 * PRIME) & MASK;
  }
  return h1.toString(16).padStart(16, '0') + h2.toString(16).padStart(16, '0');
}

function computeMedian(sortedValues: readonly number[]): number {
  const n = sortedValues.length;
  if (n === 0) return 0;
  const mid = Math.floor(n / 2);
  if (n % 2 === 1) return sortedValues[mid] ?? 0;
  return ((sortedValues[mid - 1] ?? 0) + (sortedValues[mid] ?? 0)) / 2;
}

/**
 * Robust modified Z-score using Median Absolute Deviation (Iglewicz-Hoaglin).
 * Consistency factor 1.4826 scales MAD to match normal sigma.
 */
export function computeRobustMadZScore(
  observed: number,
  median: number,
  mad: number,
  fallbackScale = 1
): number {
  if (!Number.isFinite(observed) || !Number.isFinite(median)) return 0;
  const diff = observed - median;
  if (diff === 0) return 0;
  const effectiveMad = Number.isFinite(mad) && mad > 0 ? mad : 0;
  if (effectiveMad > 0) {
    return clamp(diff / (1.4826 * effectiveMad), -5, 25);
  }
  const scale = Math.max(
    1e-6,
    Number.isFinite(fallbackScale) && fallbackScale > 0 ? fallbackScale : 1,
    Math.abs(median) * 0.25
  );
  return clamp(diff / scale, -5, 25);
}

/**
 * Normalized Shannon entropy in [0, 1], divided by log2(totalCount).
 * Equals 0 when all observations fall into one bucket (or <= 1 event),
 * and approaches 1.0 when every observation hits a unique value.
 */
export function computeNormalizedEntropy(counts: ReadonlyMap<string, number>): number {
  let total = 0;
  for (const count of counts.values()) {
    if (count > 0) total += count;
  }
  if (total <= 1 || counts.size <= 1) return 0;
  let entropy = 0;
  for (const count of counts.values()) {
    if (count <= 0) continue;
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  const maxEntropy = Math.log2(total);
  if (maxEntropy <= 0) return 0;
  return clamp(entropy / maxEntropy, 0, 1);
}

// ---------------------------------------------------------------------------
// 3. Circadian Circular Distance (24-hour wrap-around)
// ---------------------------------------------------------------------------

function normalizeHour24(hour: number): number {
  if (!Number.isFinite(hour)) return 0;
  return ((hour % 24) + 24) % 24;
}

/**
 * Circular distance between two UTC hours on a 24-hour clock, normalized to [0, 1].
 * Example: 23:00 and 01:00 are 2 hours apart -> 2 / 12 = 0.1667 (not 22 hours).
 */
export function computeCircularHourDistance(hourA: number, hourB: number): number {
  const a = normalizeHour24(hourA);
  const b = normalizeHour24(hourB);
  const linear = Math.abs(a - b);
  const circularHours = Math.min(linear, 24 - linear);
  return clamp(circularHours / 12, 0, 1);
}

/**
 * Mean normalized circular distance in [0, 1] of observed event UTC hours from
 * an actor's usual active hours. Returns 0 when either list is empty (no history).
 */
export function computeCircadianDistance(
  eventHoursUtc: readonly number[],
  usualHoursUtc: readonly number[]
): number {
  const validEvents = eventHoursUtc.filter((h) => Number.isFinite(h));
  const validUsual = usualHoursUtc.filter((h) => Number.isFinite(h));
  if (validEvents.length === 0 || validUsual.length === 0) return 0;

  let totalDistance = 0;
  for (const h of validEvents) {
    let minDistance = 1;
    for (const u of validUsual) {
      const dist = computeCircularHourDistance(h, u);
      if (dist < minDistance) minDistance = dist;
    }
    totalDistance += minDistance;
  }
  return clamp(totalDistance / validEvents.length, 0, 1);
}

// ---------------------------------------------------------------------------
// 4. Beaconing / Machine Cadence & Burstiness Analyzer
// ---------------------------------------------------------------------------

export interface BeaconingAnalysis {
  readonly sampleCount: number;
  readonly intervalCount: number;
  readonly meanIntervalMs: number;
  readonly medianIntervalMs: number;
  readonly stdIntervalMs: number;
  readonly interArrivalCv: number;
  readonly lag1Autocorrelation: number;
  readonly maxLagAutocorrelation: number;
  readonly dominantPeriodMs: number | null;
  readonly intervalClusteringScore: number;
  readonly beaconingRegularity: number;
  readonly burstinessFano: number;
  readonly isBeaconing: boolean;
  readonly summary: string;
}

function lagAutocorrelation(values: readonly number[], lag: number): number {
  const n = values.length;
  if (lag <= 0 || n <= lag + 1) return 0;
  let sum = 0;
  for (const v of values) sum += v;
  const mean = sum / n;
  let varianceSum = 0;
  for (const v of values) {
    const d = v - mean;
    varianceSum += d * d;
  }
  if (varianceSum <= 1e-9) return 1;
  let covSum = 0;
  for (let i = 0; i < n - lag; i += 1) {
    covSum += ((values[i] ?? 0) - mean) * ((values[i + lag] ?? 0) - mean);
  }
  return clamp(covSum / varianceSum, -1, 1);
}

function computeBurstinessFano(sortedTimestampsMs: readonly number[]): number {
  const n = sortedTimestampsMs.length;
  if (n < 3) return 0;
  const first = sortedTimestampsMs[0] ?? 0;
  const last = sortedTimestampsMs[n - 1] ?? first;
  const spanMs = Math.max(0, last - first);
  if (spanMs < 1_000) {
    // All events packed into under 1 second: strong instantaneous burst.
    return clamp(n - 1, 0, 30);
  }
  const binWidthMs =
    spanMs <= 3_600_000
      ? 60_000
      : spanMs <= 21_600_000
        ? 300_000
        : spanMs <= 86_400_000
          ? 900_000
          : 3_600_000;
  const binCount = Math.max(4, Math.min(60, Math.ceil(spanMs / binWidthMs)));
  const effectiveBinWidth = spanMs / binCount;
  const bins = new Array<number>(binCount).fill(0);
  for (const ts of sortedTimestampsMs) {
    const idx = Math.min(binCount - 1, Math.floor((ts - first) / effectiveBinWidth));
    bins[idx] = (bins[idx] ?? 0) + 1;
  }
  const mean = n / binCount;
  if (mean <= 0) return 0;
  let sqDiff = 0;
  for (const count of bins) {
    const d = count - mean;
    sqDiff += d * d;
  }
  const variance = sqDiff / binCount;
  return clamp(variance / mean, 0, 30);
}

/**
 * Analyzes timestamp cadence for automated beaconing / polling / scraping vs human jitter.
 * Computes inter-arrival CV, lag-1 and lag-k autocorrelation, interval clustering, and Fano burstiness.
 */
export function detectBeaconingCadence(timestampsMs: readonly number[]): BeaconingAnalysis {
  const sorted = timestampsMs.filter((t) => Number.isFinite(t)).sort((a, b) => a - b);
  const sampleCount = sorted.length;
  if (sampleCount < 3) {
    return {
      sampleCount,
      intervalCount: Math.max(0, sampleCount - 1),
      meanIntervalMs: sampleCount === 2 ? Math.max(0, (sorted[1] ?? 0) - (sorted[0] ?? 0)) : 0,
      medianIntervalMs: sampleCount === 2 ? Math.max(0, (sorted[1] ?? 0) - (sorted[0] ?? 0)) : 0,
      stdIntervalMs: 0,
      interArrivalCv: 1,
      lag1Autocorrelation: 0,
      maxLagAutocorrelation: 0,
      dominantPeriodMs: null,
      intervalClusteringScore: 0,
      beaconingRegularity: 0,
      burstinessFano: 0,
      isBeaconing: false,
      summary: 'Insufficient samples for cadence analysis (fewer than 3 events).',
    };
  }

  const intervals: number[] = [];
  for (let i = 1; i < sorted.length; i += 1) {
    intervals.push(Math.max(0, (sorted[i] ?? 0) - (sorted[i - 1] ?? 0)));
  }
  const intervalCount = intervals.length;
  const sum = intervals.reduce((acc, v) => acc + v, 0);
  const meanIntervalMs = sum / intervalCount;
  const sortedIntervals = [...intervals].sort((a, b) => a - b);
  const medianIntervalMs = computeMedian(sortedIntervals);
  let varSum = 0;
  for (const dt of intervals) {
    const d = dt - meanIntervalMs;
    varSum += d * d;
  }
  const stdIntervalMs = Math.sqrt(varSum / intervalCount);
  const burstinessFano = computeBurstinessFano(sorted);

  // Simultaneous sub-500ms burst is bursty automation, not periodic beaconing.
  if (meanIntervalMs < 500) {
    return {
      sampleCount,
      intervalCount,
      meanIntervalMs: round4(meanIntervalMs),
      medianIntervalMs: round4(medianIntervalMs),
      stdIntervalMs: round4(stdIntervalMs),
      interArrivalCv: 0,
      lag1Autocorrelation: 0,
      maxLagAutocorrelation: 0,
      dominantPeriodMs: null,
      intervalClusteringScore: 0,
      beaconingRegularity: 0.1,
      burstinessFano: round4(burstinessFano),
      isBeaconing: false,
      summary: `Rapid sub-second burst (${sampleCount} events, mean interval ${Math.round(meanIntervalMs)}ms).`,
    };
  }

  const interArrivalCv = clamp(stdIntervalMs / meanIntervalMs, 0, 5);

  // Fraction of intervals tightly clustered around median (+/- 15%, min tolerance 1000ms for >=5s cadence).
  const tolerance = Math.max(medianIntervalMs * 0.15, medianIntervalMs >= 5_000 ? 1_000 : 200);
  let clusteredCount = 0;
  for (const dt of intervals) {
    if (Math.abs(dt - medianIntervalMs) <= tolerance) clusteredCount += 1;
  }
  const clusterFraction = clusteredCount / intervalCount;
  const intervalClusteringScore = clamp(clusterFraction * Math.exp(-interArrivalCv * 1.5), 0, 1);

  const isNearConstant = stdIntervalMs <= Math.max(250, meanIntervalMs * 0.03);
  const lag1Autocorrelation = isNearConstant
    ? 1
    : intervalCount >= 4
      ? lagAutocorrelation(intervals, 1)
      : 0;

  let maxLagAutocorrelation = Math.max(0, lag1Autocorrelation);
  if (!isNearConstant && intervalCount >= 4) {
    const maxLag = Math.min(6, Math.floor(intervalCount / 2));
    for (let lag = 2; lag <= maxLag; lag += 1) {
      const acf = lagAutocorrelation(intervals, lag);
      if (acf > maxLagAutocorrelation) maxLagAutocorrelation = acf;
    }
  }

  // Smooth sample confidence ramp so small 3-event samples never saturate regularity.
  const sampleWeight = Math.min(1, intervalCount / 5);
  const cvScore = clamp(1 - interArrivalCv / 0.6, 0, 1);
  // Multi-period polling (e.g. alternating 30s/60s) can have moderate CV (~0.35) yet lag-2 ACF ~ 1.0.
  const periodicAlternatingBoost =
    maxLagAutocorrelation >= 0.75 && interArrivalCv <= 0.65 ? maxLagAutocorrelation * 0.35 : 0;
  const rawRegularity =
    0.45 * cvScore +
    0.35 * intervalClusteringScore +
    0.2 * Math.max(0, maxLagAutocorrelation) +
    periodicAlternatingBoost;
  const beaconingRegularity =
    medianIntervalMs >= 1_000 ? clamp(rawRegularity * sampleWeight, 0, 1) : 0;

  const isBeaconing =
    intervalCount >= 4 &&
    medianIntervalMs >= 1_000 &&
    ((interArrivalCv < 0.25 && beaconingRegularity >= 0.65) || beaconingRegularity >= 0.72);
  const dominantPeriodMs =
    isBeaconing || beaconingRegularity >= 0.55 ? Math.round(medianIntervalMs) : null;

  const summary = isBeaconing
    ? `Regular machine cadence detected (${sampleCount} events, median interval ${Math.round(medianIntervalMs / 1000)}s, CV=${round4(interArrivalCv)}, regularity=${round4(beaconingRegularity)}).`
    : `Non-beaconing cadence (${sampleCount} events, CV=${round4(interArrivalCv)}, Fano=${round4(burstinessFano)}).`;

  return {
    sampleCount,
    intervalCount,
    meanIntervalMs: round4(meanIntervalMs),
    medianIntervalMs: round4(medianIntervalMs),
    stdIntervalMs: round4(stdIntervalMs),
    interArrivalCv: round4(interArrivalCv),
    lag1Autocorrelation: round4(lag1Autocorrelation),
    maxLagAutocorrelation: round4(maxLagAutocorrelation),
    dominantPeriodMs,
    intervalClusteringScore: round4(intervalClusteringScore),
    beaconingRegularity: round4(beaconingRegularity),
    burstinessFano: round4(burstinessFano),
    isBeaconing,
    summary,
  };
}

// ---------------------------------------------------------------------------
// 4B. Spectral DFT/FFT Beaconing, EWMA Velocity Acceleration & Peer Distance
// ---------------------------------------------------------------------------

export interface SpectralBeaconingAnalysis {
  readonly sample_count: number;
  readonly bin_count: number;
  readonly frequency_bin_count: number;
  readonly fft_beaconing_power: number;
  readonly spectral_snr: number;
  readonly dominant_period_seconds: number | null;
  readonly dominant_frequency_hz: number | null;
  readonly inter_arrival_entropy: number;
  readonly is_periodic: boolean;
  readonly summary: string;
}

const LOG_GAP_BIN_COUNT = 16;
const LOG_GAP_BASE_MS = 250;
const SPECTRAL_GRID_SIZE = 256;
const WELCH_SEGMENT_SIZE = 128;

/**
 * Normalized Shannon entropy in [0, 1] over 16 fixed logarithmic (octave)
 * inter-arrival gap bins spanning <= 250ms to >= 8,192s (~2.27h).
 * Returns neutral default 0.5 when fewer than 2 intervals exist.
 */
function computeLogInterArrivalEntropy(intervalsMs: readonly number[]): number {
  const m = intervalsMs.length;
  if (m < 2) return 0.5;
  const counts = new Array<number>(LOG_GAP_BIN_COUNT).fill(0);
  for (const dt of intervalsMs) {
    const safeDt = Number.isFinite(dt) && dt > 0 ? dt : 0;
    const rawBin =
      safeDt < LOG_GAP_BASE_MS ? 0 : Math.floor(Math.log2(safeDt / LOG_GAP_BASE_MS)) + 1;
    const idx = clamp(rawBin, 0, LOG_GAP_BIN_COUNT - 1);
    counts[idx] = (counts[idx] ?? 0) + 1;
  }
  let entropy = 0;
  for (const c of counts) {
    if (c <= 0) continue;
    const p = c / m;
    entropy -= p * Math.log2(p);
  }
  const maxEntropy = Math.log2(Math.min(LOG_GAP_BIN_COUNT, m));
  if (maxEntropy <= 0) return 0;
  return clamp(entropy / maxEntropy, 0, 1);
}

/**
 * In-place iterative radix-2 Cooley-Tukey FFT returning one-sided power
 * spectrum |X[k]|^2 for k = 0 .. N/2 - 1. Requires N to be a power of 2 <= 256.
 */
function computeRadix2PowerSpectrum(segment: Float64Array): Float64Array {
  const n = segment.length;
  const half = n >>> 1;
  const re = new Float64Array(n);
  const im = new Float64Array(n);

  // Subtract DC mean and apply Hann window to suppress spectral leakage.
  let mean = 0;
  for (let i = 0; i < n; i += 1) mean += segment[i] ?? 0;
  mean /= n;
  const denom = Math.max(1, n - 1);
  for (let i = 0; i < n; i += 1) {
    const w = 0.5 * (1 - Math.cos((2 * Math.PI * i) / denom));
    re[i] = ((segment[i] ?? 0) - mean) * w;
  }

  // Bit-reversal permutation.
  for (let i = 1, j = 0; i < n; i += 1) {
    let bit = n >>> 1;
    for (; (j & bit) !== 0; bit >>>= 1) j ^= bit;
    j ^= bit;
    if (i < j) {
      const tmpRe = re[i]!;
      re[i] = re[j]!;
      re[j] = tmpRe;
    }
  }

  // Butterfly stages: O(N log N).
  for (let len = 2; len <= n; len <<= 1) {
    const halfLen = len >>> 1;
    const angle = (-2 * Math.PI) / len;
    const wStepRe = Math.cos(angle);
    const wStepIm = Math.sin(angle);
    for (let i = 0; i < n; i += len) {
      let wRe = 1;
      let wIm = 0;
      for (let j = 0; j < halfLen; j += 1) {
        const uIdx = i + j;
        const vIdx = uIdx + halfLen;
        const uRe = re[uIdx]!;
        const uIm = im[uIdx]!;
        const vRe = re[vIdx]!;
        const vIm = im[vIdx]!;
        const tRe = vRe * wRe - vIm * wIm;
        const tIm = vRe * wIm + vIm * wRe;
        re[uIdx] = uRe + tRe;
        im[uIdx] = uIm + tIm;
        re[vIdx] = uRe - tRe;
        im[vIdx] = uIm - tIm;
        const nextRe = wRe * wStepRe - wIm * wStepIm;
        wIm = wRe * wStepIm + wIm * wStepRe;
        wRe = nextRe;
      }
    }
  }

  const power = new Float64Array(half);
  for (let k = 0; k < half; k += 1) {
    const rk = re[k]!;
    const ik = im[k]!;
    power[k] = rk * rk + ik * ik;
  }
  return power;
}

interface SpectralPeakCandidate {
  readonly binIndex: number;
  readonly interpolatedBin: number;
  readonly periodSeconds: number;
  readonly rawSnr: number;
  readonly effectiveSnr: number;
  readonly cycleCoverage: number;
  readonly occupiedCycles: number;
}

function evaluateSpectrumPeak(
  power: Float64Array,
  gridSize: number,
  binWidthMs: number,
  minBin: number,
  seriesMs: readonly number[],
  firstMs: number,
  spanMs: number
): SpectralPeakCandidate | null {
  const half = power.length;
  if (half <= minBin + 2) return null;

  const usablePowers: number[] = [];
  for (let k = 1; k < half; k += 1) usablePowers.push(power[k] ?? 0);
  const sortedGlobal = [...usablePowers].sort((a, b) => a - b);
  const globalMedian = computeMedian(sortedGlobal);
  const globalMean = usablePowers.reduce((s, v) => s + v, 0) / Math.max(1, usablePowers.length);
  if (globalMean <= 1e-12) return null;

  const neighborRadius = Math.max(6, Math.min(12, Math.floor(half / 6)));
  let best: SpectralPeakCandidate | null = null;

  for (let k = minBin; k <= half - 2; k += 1) {
    const pCurr = power[k] ?? 0;
    const pPrev = power[k - 1] ?? 0;
    const pNext = power[k + 1] ?? 0;
    if (pCurr <= 0 || pCurr < pPrev || pCurr < pNext) continue;

    // Local neighborhood baseline excludes immediate lobe [k-2 .. k+2] to reject 1/f burst lobes.
    const localNeighbors: number[] = [];
    for (
      let j = Math.max(1, k - neighborRadius);
      j <= Math.min(half - 1, k + neighborRadius);
      j += 1
    ) {
      if (Math.abs(j - k) <= 2) continue;
      localNeighbors.push(power[j] ?? 0);
    }
    localNeighbors.sort((a, b) => a - b);
    const localMedian = localNeighbors.length > 0 ? computeMedian(localNeighbors) : globalMedian;
    // Blend a tiny fraction of mean into noise floor so zero-median sparse spectra never blow up.
    const noiseFloor = Math.max(globalMedian, localMedian, globalMean * 0.08, 1e-12);

    // Combine peak bin with immediate sidebands so +/-15% jittered peaks stay coherent.
    const bandPower = pCurr + 0.35 * (pPrev + pNext);
    const rawSnr = bandPower / (1.7 * noiseFloor);

    // Parabolic log-power interpolation for sub-bin period precision.
    const lp = Math.log(Math.max(pPrev, 1e-12));
    const lc = Math.log(Math.max(pCurr, 1e-12));
    const ln = Math.log(Math.max(pNext, 1e-12));
    const curv = lp - 2 * lc + ln;
    const delta = Math.abs(curv) > 1e-9 ? clamp((0.5 * (lp - ln)) / curv, -0.5, 0.5) : 0;
    const interpBin = Math.max(minBin - 0.5, k + delta);
    const periodMs = (gridSize * binWidthMs) / interpBin;
    if (!Number.isFinite(periodMs) || periodMs < 1_000) continue;

    // Cycle occupancy check: true periodic beacons occupy most cycles across the span,
    // while isolated bursts occupy only a tiny fraction and harmonics leave alternating slots empty.
    const totalCycles = Math.max(1, Math.round(spanMs / periodMs));
    const cycleSlots = new Set<number>();
    for (const ts of seriesMs) {
      cycleSlots.add(Math.floor((ts - firstMs) / periodMs));
    }
    const occupiedCycles = cycleSlots.size;
    const cycleCoverage = clamp(occupiedCycles / totalCycles, 0, 1);

    // Weight by cycleCoverage^2 so fundamental frequencies beat 2x/3x harmonics and burst artifacts.
    const effectiveSnr = rawSnr * (0.15 + 0.85 * cycleCoverage * cycleCoverage);

    if (
      best === null ||
      effectiveSnr > best.effectiveSnr ||
      (Math.abs(effectiveSnr - best.effectiveSnr) < 1e-6 && interpBin < best.interpolatedBin)
    ) {
      best = {
        binIndex: k,
        interpolatedBin: interpBin,
        periodSeconds: periodMs / 1000,
        rawSnr,
        effectiveSnr,
        cycleCoverage,
        occupiedCycles,
      };
    }
  }

  return best;
}

/**
 * Pure-TypeScript bounded spectral DFT/FFT + Welch averaged periodogram beaconing analyzer.
 * Bins timestamps onto a fixed 256-bin grid (<= 128 frequency bins, O(1) strictly bounded FFT),
 * computes peak spectral power vs noise-floor median (SNR), normalized `fft_beaconing_power`
 * in [0, 1], sub-bin `dominant_period_seconds`, and logarithmic `inter_arrival_entropy` in [0, 1].
 */
export function analyzeSpectralBeaconing(
  timestampsMs: readonly number[]
): SpectralBeaconingAnalysis {
  const sorted = timestampsMs.filter((t) => Number.isFinite(t)).sort((a, b) => a - b);
  const sampleCount = sorted.length;

  const allIntervals: number[] = [];
  for (let i = 1; i < sampleCount; i += 1) {
    allIntervals.push(Math.max(0, (sorted[i] ?? 0) - (sorted[i - 1] ?? 0)));
  }
  const interArrivalEntropy = round4(computeLogInterArrivalEntropy(allIntervals));

  if (sampleCount < 4) {
    return {
      sample_count: sampleCount,
      bin_count: 0,
      frequency_bin_count: 0,
      fft_beaconing_power: 0,
      spectral_snr: 0,
      dominant_period_seconds: null,
      dominant_frequency_hz: null,
      inter_arrival_entropy: interArrivalEntropy,
      is_periodic: false,
      summary: 'Insufficient samples for spectral beaconing analysis (fewer than 4 events).',
    };
  }

  const sortedIntervals = [...allIntervals].sort((a, b) => a - b);
  const medianIntervalMs = computeMedian(sortedIntervals);
  const fullSpanMs = Math.max(0, (sorted.at(-1) ?? 0) - (sorted[0] ?? 0));

  if (fullSpanMs < 2_000) {
    return {
      sample_count: sampleCount,
      bin_count: 0,
      frequency_bin_count: 0,
      fft_beaconing_power: 0,
      spectral_snr: 0,
      dominant_period_seconds: null,
      dominant_frequency_hz: null,
      inter_arrival_entropy: interArrivalEntropy,
      is_periodic: false,
      summary: `Sub-2s burst (${sampleCount} events over ${Math.round(fullSpanMs)}ms); non-periodic.`,
    };
  }

  // Anti-aliasing guard: if > 80 median periods fit in the window, analyze the latest 64 events
  // so fundamental frequencies remain safely below the 128-bin Nyquist ceiling.
  const series =
    sampleCount > 64 && medianIntervalMs >= 1_000 && fullSpanMs / medianIntervalMs > 80
      ? sorted.slice(-64)
      : sorted;
  const firstMs = series[0]!;
  const lastMs = series.at(-1)!;
  const spanMs = Math.max(0, lastMs - firstMs);
  if (spanMs < 2_000) {
    return {
      sample_count: sampleCount,
      bin_count: 0,
      frequency_bin_count: 0,
      fft_beaconing_power: 0,
      spectral_snr: 0,
      dominant_period_seconds: null,
      dominant_frequency_hz: null,
      inter_arrival_entropy: interArrivalEntropy,
      is_periodic: false,
      summary: `Compressed tail burst (${series.length} events); non-periodic.`,
    };
  }

  const binCount = SPECTRAL_GRID_SIZE;
  const binWidthMs = spanMs / (binCount - 1);
  const grid = new Float64Array(binCount);
  for (const ts of series) {
    const idx = Math.min(binCount - 1, Math.max(0, Math.round((ts - firstMs) / binWidthMs)));
    grid[idx] = (grid[idx] ?? 0) + 1;
  }

  // 1) Full-window 256-bin Hann-windowed radix-2 FFT (128 frequency bins).
  const fullPower = computeRadix2PowerSpectrum(grid);
  const fullPeak = evaluateSpectrumPeak(
    fullPower,
    binCount,
    binWidthMs,
    3,
    series,
    firstMs,
    spanMs
  );

  // 2) Welch 3-segment 50%-overlapping 128-bin averaged periodogram (resilient to cumulative jitter).
  const welchAvg = new Float64Array(WELCH_SEGMENT_SIZE >>> 1);
  const offsets = [0, 64, 128] as const;
  for (const offset of offsets) {
    const segPower = computeRadix2PowerSpectrum(grid.subarray(offset, offset + WELCH_SEGMENT_SIZE));
    for (let m = 0; m < welchAvg.length; m += 1) {
      welchAvg[m] = (welchAvg[m] ?? 0) + (segPower[m] ?? 0) / offsets.length;
    }
  }
  const welchPeak = evaluateSpectrumPeak(
    welchAvg,
    WELCH_SEGMENT_SIZE,
    binWidthMs,
    2,
    series,
    firstMs,
    spanMs
  );

  // Select the stronger coherent spectral candidate (Welch excels under cumulative jitter;
  // full FFT provides sharper resolution for steady or clock-aligned beacons).
  const chosen =
    fullPeak === null
      ? welchPeak
      : welchPeak === null
        ? fullPeak
        : welchPeak.effectiveSnr > fullPeak.effectiveSnr * 1.05
          ? welchPeak
          : fullPeak;

  if (chosen === null) {
    return {
      sample_count: sampleCount,
      bin_count: binCount,
      frequency_bin_count: binCount >>> 1,
      fft_beaconing_power: 0,
      spectral_snr: 0,
      dominant_period_seconds: null,
      dominant_frequency_hz: null,
      inter_arrival_entropy: interArrivalEntropy,
      is_periodic: false,
      summary: `No narrowband periodic peak detected across ${binCount} bins.`,
    };
  }

  // Smooth sample-count ramp (4..8 events) and calibrated SNR->[0,1] mapping.
  // Noise floor for white/Poisson spectra stays around effectiveSnr ~ 1.5..4.5;
  // +/-15% jittered beacons consistently exceed effectiveSnr >= 10..80+.
  const sampleWeight = Math.min(1, (series.length - 3) / 5);
  const excessSnr = Math.max(0, chosen.effectiveSnr - 3.5);
  const rawPower = 1 - Math.exp(-excessSnr / 6.5);
  const fftBeaconingPower = round4(clamp(rawPower * sampleWeight, 0, 1));
  const spectralSnr = round4(clamp(chosen.rawSnr, 0, 1000));
  const isPeriodic =
    fftBeaconingPower >= 0.5 && chosen.occupiedCycles >= 4 && chosen.cycleCoverage >= 0.45;
  const dominantPeriodSeconds = isPeriodic ? round4(chosen.periodSeconds) : null;
  const dominantFrequencyHz =
    dominantPeriodSeconds !== null && dominantPeriodSeconds > 0
      ? round4(1 / dominantPeriodSeconds)
      : null;

  const summary = isPeriodic
    ? `Spectral DFT beaconing detected (fft_beaconing_power=${fftBeaconingPower}, spectral_snr=${spectralSnr}, dominant_period_seconds=${dominantPeriodSeconds}s, inter_arrival_entropy=${interArrivalEntropy}).`
    : `Non-periodic spectral profile (fft_beaconing_power=${fftBeaconingPower}, spectral_snr=${spectralSnr}, inter_arrival_entropy=${interArrivalEntropy}).`;

  return {
    sample_count: sampleCount,
    bin_count: binCount,
    frequency_bin_count: binCount >>> 1,
    fft_beaconing_power: fftBeaconingPower,
    spectral_snr: spectralSnr,
    dominant_period_seconds: dominantPeriodSeconds,
    dominant_frequency_hz: dominantFrequencyHz,
    inter_arrival_entropy: interArrivalEntropy,
    is_periodic: isPeriodic,
    summary,
  };
}

export interface EwmaAccelerationOptions {
  /** Fast EWMA smoothing factor in (0, 1), default 0.45. */
  readonly fastAlpha?: number;
  /** Slow EWMA smoothing factor in (0, 1), default 0.12. */
  readonly slowAlpha?: number;
  /** Optional explicit chronological window start (epoch ms). */
  readonly windowStartMs?: number;
  /** Optional explicit chronological window end (epoch ms). */
  readonly windowEndMs?: number;
  /** Number of chronological buckets in [6, 48], default 12. */
  readonly bucketCount?: number;
}

/**
 * Compares fast EWMA event rate vs slow EWMA event rate across chronological time buckets
 * (Poisson-standardized acceleration clamped to [-5, 20]) to detect ramping exfiltration
 * or slow-burn operational drift.
 */
export function computeEwmaAcceleration(
  timestampsMs: readonly number[],
  options: EwmaAccelerationOptions = {}
): number {
  const sorted = timestampsMs.filter((t) => Number.isFinite(t)).sort((a, b) => a - b);
  if (sorted.length < 4) return 0;

  const { windowStartMs, windowEndMs } = options;
  const hasExplicitBounds =
    typeof windowStartMs === 'number' &&
    typeof windowEndMs === 'number' &&
    Number.isFinite(windowStartMs) &&
    Number.isFinite(windowEndMs) &&
    windowEndMs > windowStartMs;
  const startMs = hasExplicitBounds ? windowStartMs : sorted[0]!;
  const endMs = hasExplicitBounds ? windowEndMs : sorted.at(-1)!;
  const spanMs = endMs - startMs;
  if (spanMs < 1_000) return 0;

  const bucketCount = Math.round(clamp(options.bucketCount ?? 12, 6, 48));
  const counts = new Float64Array(bucketCount);
  for (const ts of sorted) {
    if (ts < startMs || ts > endMs) continue;
    const rawIdx = Math.floor(((ts - startMs) / spanMs) * bucketCount);
    const idx = Math.min(bucketCount - 1, Math.max(0, rawIdx));
    counts[idx] = (counts[idx] ?? 0) + 1;
  }

  const fastAlpha = clamp(options.fastAlpha ?? 0.45, 0.05, 0.95);
  const slowAlpha = clamp(options.slowAlpha ?? 0.12, 0.01, Math.max(0.01, fastAlpha - 0.01));

  let fast = counts[0] ?? 0;
  let slow = counts[0] ?? 0;
  for (let i = 1; i < bucketCount; i += 1) {
    const c = counts[i] ?? 0;
    fast = fastAlpha * c + (1 - fastAlpha) * fast;
    slow = slowAlpha * c + (1 - slowAlpha) * slow;
  }

  const diff = fast - slow;
  if (Math.abs(diff) <= 1e-9) return 0;
  const scale = Math.max(0.5, Math.sqrt(Math.max(0.25, slow)));
  return round4(clamp(diff / scale, -5, 20));
}

export type ActionDistributionInput =
  ReadonlyMap<string, number> | Readonly<Record<string, number>>;

function toPositiveDistributionMap(input: ActionDistributionInput): Map<string, number> {
  const out = new Map<string, number>();
  if (input instanceof Map) {
    for (const [k, v] of input.entries()) {
      if (typeof k === 'string' && typeof v === 'number' && Number.isFinite(v) && v > 0) {
        out.set(k, v);
      }
    }
    return out;
  }
  const record = input as Readonly<Record<string, number>>;
  for (const key of Object.keys(record)) {
    if (!Object.hasOwn(record, key)) continue;
    const v = record[key];
    if (typeof v === 'number' && Number.isFinite(v) && v > 0) out.set(key, v);
  }
  return out;
}

/**
 * Computes peer-group cosine distance `1 - cos_sim(actor_action_dist, peer_centroid_dist)`
 * in [0, 1], with safe fallback `0` when either distribution or peer centroid is absent.
 */
export function computePeerGroupCosineDistance(
  actorActionDist: ActionDistributionInput | null | undefined,
  peerCentroidDist: ActionDistributionInput | null | undefined
): number {
  if (!actorActionDist || !peerCentroidDist) return 0;
  const actorMap = toPositiveDistributionMap(actorActionDist);
  const peerMap = toPositiveDistributionMap(peerCentroidDist);
  if (actorMap.size === 0 || peerMap.size === 0) return 0;

  let dot = 0;
  let normActorSq = 0;
  let normPeerSq = 0;
  for (const [action, val] of actorMap.entries()) {
    normActorSq += val * val;
    const peerVal = peerMap.get(action);
    if (peerVal !== undefined) dot += val * peerVal;
  }
  for (const val of peerMap.values()) {
    normPeerSq += val * val;
  }
  const denom = Math.sqrt(normActorSq) * Math.sqrt(normPeerSq);
  if (!Number.isFinite(denom) || denom <= 0) return 0;
  const cosSim = clamp(dot / denom, 0, 1);
  return round4(clamp(1 - cosSim, 0, 1));
}

// ---------------------------------------------------------------------------
// 5. Markov Sequence & MITRE ATT&CK Kill-Chain Motif Detector
// ---------------------------------------------------------------------------

export const KILL_CHAIN_STAGE_NAMES = [
  'recon_probing',
  'initial_access',
  'privilege_escalation',
  'persistence',
  'defense_evasion',
  'collection_exfiltration_impact',
] as const;

export type KillChainStage = (typeof KILL_CHAIN_STAGE_NAMES)[number];

export interface BehavioralEventInput {
  readonly id?: string;
  readonly at: Date | number | string;
  readonly source?: string;
  readonly action: string;
  readonly outcome?: string;
  readonly actor_kind?: string | null;
  readonly actor_id?: string | null;
  readonly target_kind?: string | null;
  readonly target_id?: string | null;
  readonly ip?: string | null;
  readonly network?: string | null;
  readonly country?: string | null;
  readonly asn?: number | null;
  readonly user_agent?: string | null;
  readonly address_lists?: readonly string[];
}

export interface MarkovTransitionHit {
  readonly fromAction: string;
  readonly toAction: string;
  readonly priorProbability: number;
  readonly surprise: number;
  readonly atMs: number;
}

export interface MarkovKillChainAnalysis {
  readonly markovTransitionSurprise: number;
  readonly killChainDepth: number;
  readonly matchedStageCount: number;
  readonly matchedStages: readonly KillChainStage[];
  readonly mitreTechniques: readonly string[];
  readonly surprisingTransitions: readonly MarkovTransitionHit[];
  readonly explanations: readonly string[];
}

const AUTH_FAILURE_ACTIONS = new Set(['sign_in_failed', 'share_verify_failed', 'share_not_found']);

const PRIV_ACTIONS = new Set([
  'role_change',
  'iam_policy_changed',
  'k8s_rbac_changed',
  'admin_action',
  'member_added',
  'member_expiry_changed',
]);

const EXFIL_ACTIONS = new Set(['bulk_read', 'export', 'share_created']);

const PERSISTENCE_ACTIONS = new Set([
  'key_created',
  'cron_job_changed',
  'provider_change',
  'invite_created',
  'account_created',
  'mfa_changed',
  'password_changed',
  'deployment_published',
]);

const EVASION_DESTRUCTIVE_ACTIONS = new Set([
  'catalog_rls_disabled',
  'catalog_definer_unpinned',
  'idp_mfa_bypassed',
  'cloud_config_changed',
  'delete',
  'member_removed',
  'key_revoked',
  'session_revoked',
]);

const INITIAL_ACCESS_ACTIONS = new Set([
  'sign_in',
  'invite_accepted',
  'share_verify',
  'session_refreshed',
]);

const BENIGN_REPEATABLE_ACTIONS = new Set([
  'read',
  'key_used',
  'session_refreshed',
  'sign_in',
  'sign_out',
  'billing_event',
  'deployment_recorded',
  'verification_requested',
]);

// Built-in defensive transition prior P(next | prev).
// High probability => ordinary workflow; very low probability => rare/suspicious sequence.
const TRANSITION_PRIORS: Readonly<Record<string, number>> = {
  // Routine benign transitions
  'sign_in->read': 0.78,
  'sign_in->session_refreshed': 0.72,
  'sign_in->sign_out': 0.72,
  'sign_in->key_used': 0.62,
  'read->read': 0.85,
  'read->session_refreshed': 0.75,
  'read->sign_out': 0.75,
  'key_used->key_used': 0.82,
  'key_used->read': 0.76,
  'session_refreshed->read': 0.78,
  'session_refreshed->sign_out': 0.7,
  'deployment_recorded->deployment_published': 0.68,
  'deployment_recorded->read': 0.65,
  'invite_created->invite_accepted': 0.6,
  'password_reset_requested->password_changed': 0.62,
  'password_changed->sign_in': 0.6,
  'secret_rotated->key_used': 0.45,
  'webhook_failed->webhook_failed': 0.35,
  'sign_in_failed->sign_in_failed': 0.22,
  'share_not_found->share_not_found': 0.18,

  // High-surprise credential/access-to-escalation/evasion/exfil transitions
  'sign_in_failed->sign_in': 0.035,
  'share_verify_failed->share_verify': 0.03,
  'share_not_found->share_verify': 0.025,
  'share_not_found->bulk_read': 0.01,
  'share_not_found->export': 0.008,
  'sign_in->role_change': 0.018,
  'sign_in->iam_policy_changed': 0.015,
  'sign_in->k8s_rbac_changed': 0.015,
  'sign_in->catalog_rls_disabled': 0.006,
  'sign_in->idp_mfa_bypassed': 0.006,
  'sign_in->key_created': 0.02,
  'sign_in->cron_job_changed': 0.012,
  'sign_in->export': 0.022,
  'sign_in->delete': 0.018,

  // Privilege escalation -> persistence / evasion / exfil / impact
  'role_change->key_created': 0.006,
  'role_change->cron_job_changed': 0.005,
  'role_change->export': 0.007,
  'role_change->bulk_read': 0.009,
  'role_change->share_created': 0.01,
  'role_change->delete': 0.005,
  'role_change->catalog_rls_disabled': 0.005,
  'role_change->idp_mfa_bypassed': 0.005,
  'iam_policy_changed->key_created': 0.006,
  'iam_policy_changed->cron_job_changed': 0.005,
  'iam_policy_changed->export': 0.007,
  'iam_policy_changed->bulk_read': 0.009,
  'iam_policy_changed->delete': 0.005,
  'iam_policy_changed->catalog_rls_disabled': 0.005,
  'iam_policy_changed->cloud_config_changed': 0.012,
  'k8s_rbac_changed->key_created': 0.007,
  'k8s_rbac_changed->cron_job_changed': 0.006,
  'k8s_rbac_changed->deployment_published': 0.008,
  'k8s_rbac_changed->delete': 0.006,
  'admin_action->key_created': 0.012,
  'admin_action->export': 0.012,
  'admin_action->delete': 0.006,
  'admin_action->catalog_rls_disabled': 0.005,
  'admin_action->idp_mfa_bypassed': 0.005,

  // Persistence -> evasion / exfil / deployment
  'key_created->export': 0.009,
  'key_created->bulk_read': 0.012,
  'key_created->delete': 0.007,
  'key_created->catalog_rls_disabled': 0.005,
  'key_created->deployment_published': 0.012,
  'cron_job_changed->export': 0.007,
  'cron_job_changed->bulk_read': 0.01,
  'cron_job_changed->catalog_rls_disabled': 0.005,

  // Defense evasion -> collection / exfil / destruction / persistence
  'catalog_rls_disabled->bulk_read': 0.005,
  'catalog_rls_disabled->export': 0.005,
  'catalog_rls_disabled->delete': 0.005,
  'catalog_rls_disabled->key_created': 0.006,
  'idp_mfa_bypassed->role_change': 0.005,
  'idp_mfa_bypassed->iam_policy_changed': 0.005,
  'idp_mfa_bypassed->key_created': 0.005,
  'idp_mfa_bypassed->export': 0.005,
  'idp_mfa_bypassed->delete': 0.005,
  'cloud_config_changed->export': 0.009,
  'cloud_config_changed->bulk_read': 0.012,
  'cloud_config_changed->catalog_rls_disabled': 0.006,

  // Collection -> exfil / impact
  'bulk_read->export': 0.018,
  'bulk_read->share_created': 0.016,
  'bulk_read->delete': 0.008,
  'export->delete': 0.006,
  'export->session_revoked': 0.012,
  'webhook_failed->webhook_replayed': 0.025,
};

const MAX_SURPRISE_BITS = -Math.log2(0.005);

function transitionPrior(fromAction: string, toAction: string): number {
  const direct = TRANSITION_PRIORS[`${fromAction}->${toAction}`];
  if (direct !== undefined) return direct;
  if (fromAction === toAction) {
    if (BENIGN_REPEATABLE_ACTIONS.has(fromAction)) return 0.75;
    if (EVASION_DESTRUCTIVE_ACTIONS.has(fromAction) || PRIV_ACTIONS.has(fromAction)) return 0.04;
    if (EXFIL_ACTIONS.has(fromAction)) return 0.08;
    return 0.3;
  }
  if (
    (PRIV_ACTIONS.has(fromAction) || EVASION_DESTRUCTIVE_ACTIONS.has(fromAction)) &&
    (EXFIL_ACTIONS.has(toAction) ||
      PERSISTENCE_ACTIONS.has(toAction) ||
      EVASION_DESTRUCTIVE_ACTIONS.has(toAction))
  ) {
    return 0.008;
  }
  return 0.16;
}

function classifyEventStage(event: BehavioralEventInput): KillChainStage | null {
  const action = event.action;
  const outcome = event.outcome ?? 'success';
  if (
    AUTH_FAILURE_ACTIONS.has(action) ||
    ((outcome === 'failure' || outcome === 'denied') &&
      (action === 'read' || action === 'key_used' || action === 'sign_in'))
  ) {
    return 'recon_probing';
  }
  if (PRIV_ACTIONS.has(action) && outcome === 'success') {
    return 'privilege_escalation';
  }
  if (
    (action === 'catalog_rls_disabled' ||
      action === 'catalog_definer_unpinned' ||
      action === 'idp_mfa_bypassed' ||
      action === 'cloud_config_changed') &&
    outcome === 'success'
  ) {
    return 'defense_evasion';
  }
  if (
    (action === 'key_created' ||
      action === 'cron_job_changed' ||
      action === 'provider_change' ||
      action === 'invite_created' ||
      action === 'account_created' ||
      action === 'mfa_changed') &&
    outcome === 'success'
  ) {
    return 'persistence';
  }
  if (
    (EXFIL_ACTIONS.has(action) || action === 'delete' || action === 'member_removed') &&
    outcome === 'success'
  ) {
    return 'collection_exfiltration_impact';
  }
  if (INITIAL_ACCESS_ACTIONS.has(action) && outcome === 'success') {
    return 'initial_access';
  }
  return null;
}

function longestOrderedStages(
  observed: readonly KillChainStage[],
  canonicalOrder: readonly KillChainStage[]
): KillChainStage[] {
  const matched: KillChainStage[] = [];
  let orderIndex = 0;
  for (const stage of observed) {
    const pos = canonicalOrder.indexOf(stage, orderIndex);
    if (pos !== -1) {
      matched.push(stage);
      orderIndex = pos + 1;
    }
  }
  return matched;
}

const CANONICAL_ORDER_PRIMARY: readonly KillChainStage[] = [
  'recon_probing',
  'initial_access',
  'privilege_escalation',
  'persistence',
  'defense_evasion',
  'collection_exfiltration_impact',
];

// Defense evasion frequently precedes persistence installation in real cloud/DB compromises.
const CANONICAL_ORDER_ALT: readonly KillChainStage[] = [
  'recon_probing',
  'initial_access',
  'privilege_escalation',
  'defense_evasion',
  'persistence',
  'collection_exfiltration_impact',
];

/**
 * Evaluates action-bigram Markov transition surprise against a defensive transition prior
 * and detects ordered MITRE ATT&CK kill-chain stage progressions with technique IDs.
 */
export function analyzeMarkovKillChain(
  events: readonly BehavioralEventInput[]
): MarkovKillChainAnalysis {
  if (events.length === 0) {
    return {
      markovTransitionSurprise: 0,
      killChainDepth: 0,
      matchedStageCount: 0,
      matchedStages: [],
      mitreTechniques: [],
      surprisingTransitions: [],
      explanations: [],
    };
  }

  const ordered = [...events].sort((a, b) => toEpochMs(a.at) - toEpochMs(b.at));
  const transitions: MarkovTransitionHit[] = [];

  for (let i = 1; i < ordered.length; i += 1) {
    const prev = ordered[i - 1]!;
    const curr = ordered[i]!;
    const prior = transitionPrior(prev.action, curr.action);
    const surprise = clamp(-Math.log2(prior) / MAX_SURPRISE_BITS, 0, 1);
    transitions.push({
      fromAction: prev.action,
      toAction: curr.action,
      priorProbability: round4(prior),
      surprise: round4(surprise),
      atMs: toEpochMs(curr.at),
    });
  }

  let markovTransitionSurprise = 0;
  if (transitions.length > 0) {
    const meanSurprise = transitions.reduce((acc, t) => acc + t.surprise, 0) / transitions.length;
    const sortedBySurprise = [...transitions].sort((a, b) => b.surprise - a.surprise);
    const topSlice = sortedBySurprise.slice(0, Math.min(3, sortedBySurprise.length));
    const topMean = topSlice.reduce((acc, t) => acc + t.surprise, 0) / topSlice.length;
    markovTransitionSurprise = clamp(0.6 * topMean + 0.4 * meanSurprise, 0, 1);
  }

  const stageStream: KillChainStage[] = [];
  for (const ev of ordered) {
    const stage = classifyEventStage(ev);
    if (stage !== null) stageStream.push(stage);
  }

  // Evaluate ordered subsequence match across both canonical orderings.
  // Also allow skipping earlier stages (e.g. starting at privilege_escalation -> exfil)
  // by picking the longest subsequence matching canonical order.
  const bestSubsequence = (order: readonly KillChainStage[]): KillChainStage[] => {
    let best: KillChainStage[] = [];
    // Dynamic programming over the 6-element canonical order (O(N * 6)).
    const dp: KillChainStage[][] = Array.from({ length: order.length }, () => []);
    for (const stage of stageStream) {
      const idx = order.indexOf(stage);
      if (idx === -1) continue;
      let prefix: KillChainStage[] = [];
      for (let j = 0; j < idx; j += 1) {
        const candidate = dp[j]!;
        if (candidate.length > prefix.length) prefix = candidate;
      }
      const nextSeq = [...prefix, stage];
      if (nextSeq.length > dp[idx]!.length) {
        dp[idx] = nextSeq;
        if (nextSeq.length > best.length) best = nextSeq;
      }
    }
    // Verify greedy order sanity fallback as well.
    const greedy = longestOrderedStages(stageStream, order);
    return greedy.length > best.length ? greedy : best;
  };

  const primarySeq = bestSubsequence(CANONICAL_ORDER_PRIMARY);
  const altSeq = bestSubsequence(CANONICAL_ORDER_ALT);
  let matchedStages = altSeq.length > primarySeq.length ? altSeq : primarySeq;

  // Routine single-stage initial_access alone (e.g. normal sign_in + read) is not a kill chain.
  if (matchedStages.length === 1 && matchedStages[0] === 'initial_access') {
    matchedStages = [];
  }

  const matchedStageCount = matchedStages.length;
  const killChainDepth = clamp(matchedStageCount / 6, 0, 1);

  // Map concrete actions & kill-chain motifs to MITRE ATT&CK Enterprise v16 technique IDs.
  const techniques = new Set<string>();
  const explanations: string[] = [];
  const actionsSeen = new Set(ordered.map((e) => e.action));
  const failCount = ordered.filter(
    (e) => e.action === 'sign_in_failed' || e.outcome === 'failure' || e.outcome === 'denied'
  ).length;

  if (actionsSeen.has('sign_in_failed') && failCount >= 3) {
    techniques.add('T1110.003');
    explanations.push(
      `Repeated sign-in failures (${failCount} failed/denied events) align with password spraying (T1110.003).`
    );
  }
  if (actionsSeen.has('share_not_found') || actionsSeen.has('share_verify_failed')) {
    techniques.add('T1087');
    techniques.add('T1528');
    explanations.push(
      'Repeated missing or rejected share token lookups align with token/account probing (T1087, T1528).'
    );
  }
  if (matchedStages.includes('initial_access') && matchedStageCount >= 2) {
    techniques.add('T1078');
  }
  if (
    actionsSeen.has('role_change') ||
    actionsSeen.has('iam_policy_changed') ||
    actionsSeen.has('k8s_rbac_changed')
  ) {
    techniques.add('T1098');
    explanations.push('Privilege or IAM/RBAC policy mutation observed (T1098).');
  }
  if (actionsSeen.has('key_created')) {
    techniques.add('T1098.001');
    explanations.push('New API key or credential creation observed (T1098.001).');
  }
  if (actionsSeen.has('cron_job_changed')) {
    techniques.add('T1053.003');
    explanations.push('Scheduled job modification observed (T1053.003).');
  }
  if (
    actionsSeen.has('catalog_rls_disabled') ||
    actionsSeen.has('catalog_definer_unpinned') ||
    actionsSeen.has('idp_mfa_bypassed') ||
    actionsSeen.has('cloud_config_changed')
  ) {
    techniques.add('T1562');
    techniques.add('T1562.001');
    explanations.push('Security defense or access control weakening observed (T1562 / T1562.001).');
  }
  if (actionsSeen.has('bulk_read')) {
    techniques.add('T1530');
    explanations.push('Bulk data collection activity observed (T1530).');
  }
  if (actionsSeen.has('export') || actionsSeen.has('share_created')) {
    techniques.add('T1567');
    explanations.push('Data export or external share creation observed (T1567).');
  }
  if (actionsSeen.has('delete') || actionsSeen.has('member_removed')) {
    techniques.add('T1485');
    explanations.push('Destructive deletion or access removal activity observed (T1485).');
  }
  if (actionsSeen.has('webhook_replayed')) {
    techniques.add('T1498');
    explanations.push('Webhook replay activity observed (T1498).');
  }
  if (
    actionsSeen.has('deployment_published') &&
    (actionsSeen.has('key_created') || actionsSeen.has('role_change'))
  ) {
    techniques.add('T1195.002');
    explanations.push(
      'Deployment publication paired with credential or privilege change (T1195.002).'
    );
  }

  const surprisingTransitions = transitions
    .filter((t) => t.surprise >= 0.6)
    .sort((a, b) => b.surprise - a.surprise || a.atMs - b.atMs)
    .slice(0, 10);

  if (matchedStageCount >= 2) {
    explanations.unshift(
      `Ordered ${matchedStageCount}-stage kill-chain motif detected: ${matchedStages.join(' -> ')}.`
    );
  }
  if (surprisingTransitions.length > 0) {
    const top = surprisingTransitions[0]!;
    explanations.push(
      `Highest Markov transition surprise: ${top.fromAction} -> ${top.toAction} (surprise=${top.surprise}).`
    );
  }

  return {
    markovTransitionSurprise: round4(markovTransitionSurprise),
    killChainDepth: round4(killChainDepth),
    matchedStageCount,
    matchedStages,
    mitreTechniques: [...techniques].sort(),
    surprisingTransitions,
    explanations,
  };
}

// ---------------------------------------------------------------------------
// 6. Impossible-Travel Detector
// ---------------------------------------------------------------------------

// Approximate geographic centroids [latitude, longitude] for major ISO-3166 alpha-2 countries.
const COUNTRY_CENTROIDS: Readonly<Record<string, readonly [number, number]>> = {
  AE: [24.0, 54.0],
  AR: [-34.6, -58.4],
  AT: [47.5, 14.5],
  AU: [-25.3, 133.8],
  BE: [50.8, 4.4],
  BG: [42.7, 25.5],
  BR: [-14.2, -51.9],
  CA: [56.1, -106.3],
  CH: [46.8, 8.2],
  CL: [-33.4, -70.6],
  CN: [35.9, 104.2],
  CO: [4.6, -74.1],
  CZ: [49.8, 15.5],
  DE: [51.2, 10.4],
  DK: [56.3, 9.5],
  EG: [26.8, 30.8],
  ES: [40.5, -3.7],
  FI: [61.9, 25.7],
  FR: [46.2, 2.2],
  GB: [55.4, -3.4],
  GR: [39.1, 21.8],
  HK: [22.3, 114.2],
  HR: [45.1, 15.2],
  HU: [47.2, 19.5],
  ID: [-0.8, 113.9],
  IE: [53.4, -8.2],
  IL: [31.0, 34.9],
  IN: [20.6, 78.9],
  IT: [41.9, 12.6],
  JP: [36.2, 138.3],
  KE: [-0.02, 37.9],
  KR: [35.9, 127.8],
  LU: [49.8, 6.1],
  MX: [23.6, -102.6],
  MY: [4.2, 101.9],
  NG: [9.1, 8.7],
  NL: [52.1, 5.3],
  NO: [60.5, 8.5],
  NZ: [-40.9, 174.9],
  PE: [-9.2, -75.0],
  PH: [12.9, 121.8],
  PL: [51.9, 19.1],
  PT: [39.4, -8.2],
  RO: [45.9, 24.9],
  RU: [61.5, 105.3],
  SA: [23.9, 45.1],
  SE: [60.1, 18.6],
  SG: [1.35, 103.8],
  TH: [15.9, 100.9],
  TR: [39.0, 35.2],
  TW: [23.7, 121.0],
  UA: [48.4, 31.2],
  US: [39.8, -98.6],
  VN: [14.1, 108.3],
  ZA: [-30.6, 22.9],
};

function haversineKm(a: readonly [number, number], b: readonly [number, number]): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(b[0] - a[0]);
  const dLon = toRad(b[1] - a[1]);
  const lat1 = toRad(a[0]);
  const lat2 = toRad(b[0]);
  const h =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return 6371 * 2 * Math.atan2(Math.sqrt(h), Math.sqrt(Math.max(0, 1 - h)));
}

function estimateCountryDistanceKm(countryA: string, countryB: string): number {
  const a = COUNTRY_CENTROIDS[countryA.toUpperCase()];
  const b = COUNTRY_CENTROIDS[countryB.toUpperCase()];
  if (a && b) return haversineKm(a, b);
  return 3_500;
}

const SENSITIVE_POST_JUMP_ACTIONS = new Set([
  'role_change',
  'iam_policy_changed',
  'k8s_rbac_changed',
  'admin_action',
  'key_created',
  'cron_job_changed',
  'export',
  'bulk_read',
  'share_created',
  'delete',
  'catalog_rls_disabled',
  'idp_mfa_bypassed',
  'password_changed',
  'mfa_changed',
]);

export interface ImpossibleTravelTransition {
  readonly fromCountry: string;
  readonly toCountry: string;
  readonly deltaMinutes: number;
  readonly estimatedDistanceKm: number;
  readonly impliedSpeedKmh: number;
  readonly asnChanged: boolean;
  readonly userAgentChanged: boolean;
  readonly threatListHit: boolean;
  readonly sensitiveFollowOn: boolean;
  readonly transitionScore: number;
}

export interface ImpossibleTravelAnalysis {
  readonly score: number;
  readonly maxSpeedKmh: number;
  readonly distinctCountries: number;
  readonly distinctAsns: number;
  readonly distinctUserAgents: number;
  readonly sensitiveActionAfterJump: boolean;
  readonly vpnMitigated: boolean;
  readonly transitions: readonly ImpossibleTravelTransition[];
  readonly summary: string;
}

/**
 * Scores rapid cross-country, ASN, and User-Agent session transitions.
 * Dampens benign single-hop VPN/mobile switches when User-Agent stays consistent
 * and no sensitive follow-on actions occur.
 */
export function detectImpossibleTravel(
  events: readonly BehavioralEventInput[]
): ImpossibleTravelAnalysis {
  const ordered = [...events].sort((a, b) => toEpochMs(a.at) - toEpochMs(b.at));
  const countries = new Set<string>();
  const asns = new Set<number>();
  const userAgents = new Set<string>();

  for (const e of ordered) {
    if (e.country) countries.add(e.country.toUpperCase());
    if (typeof e.asn === 'number' && Number.isFinite(e.asn)) asns.add(e.asn);
    if (e.user_agent && e.user_agent.trim().length > 0) userAgents.add(e.user_agent.trim());
  }

  const withCountry = ordered.filter(
    (e): e is BehavioralEventInput & { country: string } =>
      typeof e.country === 'string' && e.country.trim().length === 2
  );

  if (withCountry.length < 2 || countries.size < 2) {
    return {
      score: 0,
      maxSpeedKmh: 0,
      distinctCountries: countries.size,
      distinctAsns: asns.size,
      distinctUserAgents: userAgents.size,
      sensitiveActionAfterJump: false,
      vpnMitigated: false,
      transitions: [],
      summary: 'No cross-country transitions observed.',
    };
  }

  const transitions: ImpossibleTravelTransition[] = [];
  const transitionRawSpeeds: number[] = [];
  let maxSpeedKmh = 0;
  let sensitiveActionAfterJump = false;

  for (let i = 1; i < withCountry.length; i += 1) {
    const prev = withCountry[i - 1]!;
    const curr = withCountry[i]!;
    const c1 = prev.country.toUpperCase();
    const c2 = curr.country.toUpperCase();
    if (c1 === c2) {
      if (transitions.length > 0 && SENSITIVE_POST_JUMP_ACTIONS.has(curr.action)) {
        sensitiveActionAfterJump = true;
        const lastIdx = transitions.length - 1;
        const last = transitions[lastIdx]!;
        if (!last.sensitiveFollowOn && last.toCountry === c2) {
          const rawSpeed = transitionRawSpeeds[lastIdx] ?? last.impliedSpeedKmh;
          const boosted =
            rawSpeed >= 900
              ? round4(clamp(last.transitionScore + 0.15, 0, 1))
              : last.transitionScore;
          transitions[lastIdx] = {
            ...last,
            sensitiveFollowOn: true,
            transitionScore: boosted,
          };
        }
      }
      continue;
    }

    const deltaMs = Math.max(0, toEpochMs(curr.at) - toEpochMs(prev.at));
    const deltaHours = deltaMs / 3_600_000;
    const distanceKm = estimateCountryDistanceKm(c1, c2);
    // Floor elapsed time at 1 minute to prevent division-by-zero on simultaneous packets.
    const impliedSpeedKmh = distanceKm / Math.max(deltaHours, 1 / 60);
    if (impliedSpeedKmh > maxSpeedKmh) maxSpeedKmh = impliedSpeedKmh;

    const asnChanged =
      prev.asn !== null &&
      prev.asn !== undefined &&
      curr.asn !== null &&
      curr.asn !== undefined &&
      prev.asn !== curr.asn;
    const ua1 = prev.user_agent?.trim() ?? '';
    const ua2 = curr.user_agent?.trim() ?? '';
    const userAgentChanged = ua1.length > 0 && ua2.length > 0 && ua1 !== ua2;
    const threatListHit = (curr.address_lists?.length ?? 0) > 0;
    const sensitiveFollowOn = SENSITIVE_POST_JUMP_ACTIONS.has(curr.action);
    if (sensitiveFollowOn) sensitiveActionAfterJump = true;

    // Velocity component: commercial air travel ~900 km/h.
    let velocityScore = 0;
    if (impliedSpeedKmh >= 900) {
      velocityScore = clamp(
        0.35 + Math.min(0.45, Math.log10(impliedSpeedKmh / 900) * 0.35),
        0,
        0.8
      );
    } else if (impliedSpeedKmh >= 500 && deltaHours <= 2) {
      velocityScore = 0.2;
    }

    let transitionScore = velocityScore;
    if (asnChanged && impliedSpeedKmh >= 900) transitionScore += 0.1;
    if (userAgentChanged && impliedSpeedKmh >= 900) transitionScore += 0.18;
    if (threatListHit) transitionScore += 0.22;
    if (sensitiveFollowOn && impliedSpeedKmh >= 900) transitionScore += 0.15;

    transitions.push({
      fromCountry: c1,
      toCountry: c2,
      deltaMinutes: round4(deltaMs / 60_000),
      estimatedDistanceKm: Math.round(distanceKm),
      impliedSpeedKmh: Math.round(impliedSpeedKmh),
      asnChanged,
      userAgentChanged,
      threatListHit,
      sensitiveFollowOn,
      transitionScore: round4(clamp(transitionScore, 0, 1)),
    });
    transitionRawSpeeds.push(impliedSpeedKmh);
  }

  if (transitions.length === 0) {
    return {
      score: 0,
      maxSpeedKmh: 0,
      distinctCountries: countries.size,
      distinctAsns: asns.size,
      distinctUserAgents: userAgents.size,
      sensitiveActionAfterJump: false,
      vpnMitigated: false,
      transitions: [],
      summary: 'No cross-country transitions observed.',
    };
  }

  const maxTransitionScore = Math.max(...transitions.map((t) => t.transitionScore));
  const anyUaChanged = transitions.some((t) => t.userAgentChanged);
  const anyThreatHit = transitions.some((t) => t.threatListHit);

  // Legitimate VPN / mobile single hop mitigation:
  // Single country transition, only 2 countries total, unchanged User-Agent,
  // no threat-list hit, and no sensitive follow-on action -> dampen strongly.
  const isLikelyVpnSingleHop =
    transitions.length === 1 &&
    countries.size === 2 &&
    !anyUaChanged &&
    !anyThreatHit &&
    !sensitiveActionAfterJump;

  let score = maxTransitionScore;
  if (isLikelyVpnSingleHop) {
    score = Math.min(0.28, maxTransitionScore * 0.4);
  } else if (countries.size >= 3) {
    // Rapid multi-country hopping (>= 3 countries) boosts confidence.
    score = clamp(maxTransitionScore + Math.min(0.2, (countries.size - 2) * 0.1), 0, 1);
  }

  const top = [...transitions].sort((a, b) => b.transitionScore - a.transitionScore)[0]!;
  const summary = isLikelyVpnSingleHop
    ? `Single-hop country shift (${top.fromCountry} -> ${top.toCountry}) with consistent User-Agent and no sensitive follow-on; dampened as likely VPN/mobile hop.`
    : `Rapid cross-country transition ${top.fromCountry} -> ${top.toCountry} (${top.estimatedDistanceKm}km in ${Math.max(1, Math.round(top.deltaMinutes))}m, ~${top.impliedSpeedKmh}km/h${top.userAgentChanged ? ', UA changed' : ''}${sensitiveActionAfterJump ? ', sensitive action followed' : ''}).`;

  return {
    score: round4(clamp(score, 0, 1)),
    maxSpeedKmh: Math.round(maxSpeedKmh),
    distinctCountries: countries.size,
    distinctAsns: asns.size,
    distinctUserAgents: userAgents.size,
    sensitiveActionAfterJump,
    vpnMitigated: isLikelyVpnSingleHop,
    transitions,
    summary,
  };
}

// ---------------------------------------------------------------------------
// 7. Cross-Actor Behavioral Campaign Correlator
// ---------------------------------------------------------------------------

export interface ActorBehavioralSummary {
  readonly source: string;
  readonly subject_kind: BehavioralSubjectKind;
  readonly subject_id: string;
  readonly anomaly_score: number;
  readonly pattern_class: BehavioralPatternClass;
  readonly severity?: Severity;
  readonly first_seen_at: Date | number | string;
  readonly last_seen_at: Date | number | string;
  readonly networks?: readonly string[];
  readonly asns?: readonly number[];
  readonly user_agents?: readonly string[];
  readonly targets?: readonly string[];
  readonly countries?: readonly string[];
  readonly event_count?: number;
}

export interface CampaignSharedIndicators {
  readonly networks: readonly string[];
  readonly asn_user_agents: readonly string[];
  readonly targets: readonly string[];
  readonly countries: readonly string[];
}

export interface BehavioralCampaignCandidate {
  readonly campaign_key: string;
  readonly source: string;
  readonly pattern_class: BehavioralPatternClass;
  readonly severity: Severity;
  readonly confidence: number;
  readonly title: string;
  readonly summary: string;
  readonly shared_indicators: CampaignSharedIndicators;
  readonly actor_keys: readonly string[];
  readonly insight_count: number;
  readonly first_seen_at: Date;
  readonly last_seen_at: Date;
  readonly per_actor_signal: Readonly<Record<string, number>>;
}

export interface CorrelateCampaignOptions {
  /** Maximum gap between actor activity windows to consider them synchronized (default 4h). */
  readonly overlapToleranceMs?: number;
  /** Minimum anomaly score for at least one member of a correlated campaign (default 35). */
  readonly minLeadAnomalyScore?: number;
}

function actorKeyOf(item: Pick<ActorBehavioralSummary, 'subject_kind' | 'subject_id'>): string {
  return `${item.subject_kind}:${item.subject_id}`;
}

function windowsOverlap(
  aStart: number,
  aEnd: number,
  bStart: number,
  bEnd: number,
  toleranceMs: number
): boolean {
  return aStart <= bEnd + toleranceMs && bStart <= aEnd + toleranceMs;
}

/** Counts values in both sets and stops at `enough`, because callers only compare with it. */
function countShared<T>(a: ReadonlySet<T>, b: ReadonlySet<T>, enough: number): number {
  const [small, large] = a.size <= b.size ? [a, b] : [b, a];
  let shared = 0;
  for (const val of small) {
    if (large.has(val) && ++shared >= enough) break;
  }
  return shared;
}

/** The values that at least two of the sets hold, sorted. */
function heldByTwo<T>(sets: readonly ReadonlySet<T>[]): T[] {
  const once = new Set<T>();
  const twice = new Set<T>();
  for (const set of sets) {
    for (const val of set) (once.has(val) ? twice : once).add(val);
  }
  return [...twice].sort();
}

/** How many shared pairs of network operator and browser a campaign names. */
const SHARED_ASN_UA_MAX = 10_000;

function deriveCampaignSeverity(
  maxAnomalyScore: number,
  actorCount: number,
  patternClass: BehavioralPatternClass
): Severity {
  const severeClasses = new Set<BehavioralPatternClass>([
    'defense_evasion_tamper',
    'privilege_escalation_chain',
    'data_exfiltration_staging',
    'persistence_backdoor_install',
    'supply_chain_deploy_abuse',
    'waf_evasion_origin_probe',
    'container_runtime_escape',
    'cloud_iam_control_plane_takeover',
    'ai_agent_mcp_abuse',
  ]);
  if (maxAnomalyScore >= 85 || (severeClasses.has(patternClass) && actorCount >= 3)) {
    return 'critical';
  }
  if (maxAnomalyScore >= 65 || actorCount >= 4 || severeClasses.has(patternClass)) {
    return 'high';
  }
  if (maxAnomalyScore >= 40) return 'medium';
  return 'low';
}

/**
 * Correlates synchronized multi-actor behavioral anomalies within the same source
 * sharing network (/24 or /48), ASN + User-Agent fingerprint, or overlapping target probing.
 */
export function correlateBehavioralCampaigns(
  actorWindows: readonly ActorBehavioralSummary[],
  options: CorrelateCampaignOptions = {}
): BehavioralCampaignCandidate[] {
  const steps = behavioralCampaignSteps(actorWindows, options);
  let step = steps.next();
  while (step.done !== true) step = steps.next();
  return step.value;
}

/**
 * The same correlation in steps. It compares every pair of actors in a source, which can take more
 * than a minute for tens of thousands of them, so it yields after each actor. A server can then let
 * other work run between steps.
 */
export function* behavioralCampaignSteps(
  actorWindows: readonly ActorBehavioralSummary[],
  options: CorrelateCampaignOptions = {}
): Generator<void, BehavioralCampaignCandidate[], void> {
  const toleranceMs = options.overlapToleranceMs ?? 4 * 3_600_000;
  const minLeadScore = options.minLeadAnomalyScore ?? 35;

  // Group strictly by source so distinct source boundaries never mix.
  const bySource = new Map<string, ActorBehavioralSummary[]>();
  for (const item of actorWindows) {
    const src = item.source.trim();
    if (!src) continue;
    const list = bySource.get(src) ?? [];
    list.push(item);
    bySource.set(src, list);
  }

  const campaigns: BehavioralCampaignCandidate[] = [];

  for (const [source, entries] of [...bySource.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    // Deduplicate by actor key (keeping highest anomaly score entry if duplicated).
    const dedup = new Map<string, ActorBehavioralSummary>();
    for (const entry of entries) {
      const key = actorKeyOf(entry);
      const prev = dedup.get(key);
      if (!prev || entry.anomaly_score > prev.anomaly_score) dedup.set(key, entry);
    }
    const actors = [...dedup.values()].sort((a, b) => actorKeyOf(a).localeCompare(actorKeyOf(b)));
    if (actors.length < 2) continue;

    const prepared = actors.map((actor) => {
      const networks = new Set(
        (actor.networks ?? []).map((n) => n.trim()).filter((n) => n.length > 0)
      );
      const asns = new Set((actor.asns ?? []).filter((a) => Number.isFinite(a)));
      const userAgents = new Set(
        (actor.user_agents ?? [])
          .map((u) => u.trim())
          .filter((u) => u.length > 0)
          .map((u) => u.slice(0, 120))
      );
      const targets = new Set(
        (actor.targets ?? []).map((t) => t.trim()).filter((t) => t.length > 0)
      );
      const countries = new Set(
        (actor.countries ?? []).map((c) => c.trim().toUpperCase()).filter((c) => c.length === 2)
      );
      const firstMs = toEpochMs(actor.first_seen_at);
      const lastMs = Math.max(firstMs, toEpochMs(actor.last_seen_at));
      return {
        actor,
        key: actorKeyOf(actor),
        networks,
        asns,
        userAgents,
        targets,
        countries,
        firstMs,
        lastMs,
      };
    });

    // Union-Find clustering over correlated actor pairs.
    const parent = prepared.map((_, idx) => idx);
    const find = (i: number): number => {
      let cur = i;
      while (parent[cur] !== cur) cur = parent[cur]!;
      let walk = i;
      while (walk !== cur) {
        const next = parent[walk]!;
        parent[walk] = cur;
        walk = next;
      }
      return cur;
    };
    const unite = (a: number, b: number) => {
      const ra = find(a);
      const rb = find(b);
      if (ra !== rb) parent[Math.max(ra, rb)] = Math.min(ra, rb);
    };

    // Every link joins two members of one cluster, so totals for each actor are enough. Keeping the
    // links themselves would take an entry for every pair of actors.
    const strongestLink = new Float64Array(prepared.length);
    const linkCount = new Uint32Array(prepared.length);
    // Each link is added to one of its two actors only, so that a cluster can sum these.
    const weightSum = new Float64Array(prepared.length);
    const weightCount = new Uint32Array(prepared.length);

    for (let i = 0; i < prepared.length; i += 1) {
      const a = prepared[i]!;
      for (let j = i + 1; j < prepared.length; j += 1) {
        const b = prepared[j]!;
        if (!windowsOverlap(a.firstMs, a.lastMs, b.firstMs, b.lastMs, toleranceMs)) continue;

        const sharedTargets = countShared(a.targets, b.targets, 2);

        let pairWeight = 0;
        if (countShared(a.networks, b.networks, 1) > 0) pairWeight += 0.5;
        if (countShared(a.asns, b.asns, 1) > 0 && countShared(a.userAgents, b.userAgents, 1) > 0) {
          pairWeight += 0.35;
        }
        if (sharedTargets >= 2) pairWeight += 0.35;
        else if (
          sharedTargets === 1 &&
          Math.max(a.actor.anomaly_score, b.actor.anomaly_score) >= 40
        ) {
          pairWeight += 0.25;
        }

        if (pairWeight >= 0.35) {
          unite(i, j);
          const weight = clamp(pairWeight, 0, 1);
          strongestLink[i] = Math.max(strongestLink[i]!, weight);
          strongestLink[j] = Math.max(strongestLink[j]!, weight);
          linkCount[i]! += 1;
          linkCount[j]! += 1;
          weightSum[i]! += weight;
          weightCount[i]! += 1;
        }
      }
      yield;
    }

    const clusters = new Map<number, number[]>();
    for (let i = 0; i < prepared.length; i += 1) {
      const root = find(i);
      const list = clusters.get(root) ?? [];
      list.push(i);
      clusters.set(root, list);
    }

    for (const memberIndices of clusters.values()) {
      if (memberIndices.length < 2) continue;
      const members = memberIndices.map((idx) => prepared[idx]!);
      const maxAnomaly = Math.max(...members.map((m) => m.actor.anomaly_score));
      if (maxAnomaly < minLeadScore) continue;

      // Collect indicators shared by at least 2 actors in this cluster.
      const netFreq = new Map<string, number>();
      const targetFreq = new Map<string, number>();
      const countryFreq = new Map<string, number>();

      for (const m of members) {
        for (const n of m.networks) netFreq.set(n, (netFreq.get(n) ?? 0) + 1);
        for (const t of m.targets) targetFreq.set(t, (targetFreq.get(t) ?? 0) + 1);
        for (const c of m.countries) countryFreq.set(c, (countryFreq.get(c) ?? 0) + 1);
      }

      const sharedNetworks = [...netFreq.entries()]
        .filter(([, count]) => count >= 2)
        .map(([val]) => val)
        .sort();

      // Build pairs only from values that two actors hold. An attacker picks the user agents, so
      // every browser of an actor times every operator could fill the memory.
      const asnsHeldByTwo = heldByTwo(members.map((m) => m.asns));
      const uasHeldByTwo = heldByTwo(members.map((m) => m.userAgents));
      const uasPerAsn = Math.max(1, Math.floor(SHARED_ASN_UA_MAX / asnsHeldByTwo.length));
      const asnsToName = new Set(asnsHeldByTwo);
      const uasToName = new Set(uasHeldByTwo.slice(0, uasPerAsn));
      const asnUaFreq = new Map<string, number>();
      for (const m of members) {
        const uas = [...m.userAgents].filter((ua) => uasToName.has(ua));
        for (const asn of m.asns) {
          if (!asnsToName.has(asn)) continue;
          for (const ua of uas) {
            const pair = `AS${asn}|${ua}`;
            asnUaFreq.set(pair, (asnUaFreq.get(pair) ?? 0) + 1);
          }
        }
        yield;
      }
      const sharedAsnUas = [...asnUaFreq.entries()]
        .filter(([, count]) => count >= 2)
        .map(([val]) => val)
        .sort();
      const sharedTargets = [...targetFreq.entries()]
        .filter(([, count]) => count >= 2)
        .map(([val]) => val)
        .sort();
      const sharedCountries = [...countryFreq.entries()]
        .filter(([, count]) => count >= 2)
        .map(([val]) => val)
        .sort();

      // Dominant non-benign pattern class (deterministic tie-break by class name).
      const classCounts = new Map<BehavioralPatternClass, number>();
      for (const m of members) {
        if (m.actor.pattern_class === 'benign_routine') continue;
        classCounts.set(m.actor.pattern_class, (classCounts.get(m.actor.pattern_class) ?? 0) + 1);
      }
      let dominantClass: BehavioralPatternClass = 'benign_routine';
      let dominantVotes = 0;
      for (const [cls, votes] of [...classCounts.entries()].sort(([a], [b]) =>
        a.localeCompare(b)
      )) {
        if (votes > dominantVotes) {
          dominantVotes = votes;
          dominantClass = cls;
        }
      }

      const firstMs = Math.min(...members.map((m) => m.firstMs));
      const lastMs = Math.max(...members.map((m) => m.lastMs));
      const utcDayBucket = new Date(firstMs).toISOString().slice(0, 10);
      const actorKeys = members.map((m) => m.key).sort();

      // Compute per-actor campaign signal [0, 1].
      const perActorSignal: Record<string, number> = {};
      let sumEdgeWeights = 0;
      let edgeCount = 0;
      for (const idx of memberIndices) {
        sumEdgeWeights += weightSum[idx]!;
        edgeCount += weightCount[idx]!;
        const fanoutBonus = Math.min(0.25, Math.max(0, linkCount[idx]! - 1) * 0.08);
        perActorSignal[prepared[idx]!.key] = round4(clamp(strongestLink[idx]! + fanoutBonus, 0, 1));
      }

      const meanEdge = edgeCount > 0 ? sumEdgeWeights / edgeCount : 0.4;
      const confidence = round4(
        clamp(
          meanEdge * 0.65 +
            Math.min(0.2, (members.length - 1) * 0.06) +
            Math.min(0.15, (maxAnomaly / 100) * 0.15),
          0,
          1
        )
      );

      const severity = deriveCampaignSeverity(maxAnomaly, members.length, dominantClass);
      const primaryIndicator =
        sharedNetworks[0] ?? sharedAsnUas[0] ?? sharedTargets[0] ?? actorKeys[0] ?? 'cluster';
      const digest = stableHashHex(
        `${source}|${dominantClass}|${utcDayBucket}|${sharedNetworks.join(',')}|${sharedAsnUas.join(',')}|${sharedTargets.join(',')}|${actorKeys.join(',')}|${firstMs}`
      ).slice(0, 16);
      const safeSource = source.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 40);
      const campaignKey = `camp_${safeSource}_${utcDayBucket}_${digest}`.slice(0, 200);

      const indicatorParts: string[] = [];
      if (sharedNetworks.length > 0)
        indicatorParts.push(`${sharedNetworks.length} shared network(s)`);
      if (sharedAsnUas.length > 0)
        indicatorParts.push(`${sharedAsnUas.length} shared ASN+UA fingerprint(s)`);
      if (sharedTargets.length > 0) indicatorParts.push(`${sharedTargets.length} shared target(s)`);

      const title = `Coordinated ${dominantClass.replaceAll('_', ' ')} across ${members.length} actors`;
      const summary =
        `${members.length} distinct actors in ${source} showed synchronized behavioral anomalies ` +
        `sharing ${indicatorParts.join(', ') || primaryIndicator} (peak anomaly score ${Math.round(maxAnomaly)}/100).`;

      campaigns.push({
        campaign_key: campaignKey,
        source,
        pattern_class: dominantClass,
        severity,
        confidence,
        title,
        summary,
        shared_indicators: {
          networks: sharedNetworks,
          asn_user_agents: sharedAsnUas,
          targets: sharedTargets,
          countries: sharedCountries,
        },
        // The most unusual members first, because a list shows only the start of a large campaign.
        actor_keys: [...members]
          .sort((a, b) => b.actor.anomaly_score - a.actor.anomaly_score || (a.key < b.key ? -1 : 1))
          .map((m) => m.key),
        insight_count: members.length,
        first_seen_at: new Date(firstMs),
        last_seen_at: new Date(lastMs),
        per_actor_signal: perActorSignal,
      });
    }
  }

  return campaigns.sort((a, b) => a.campaign_key.localeCompare(b.campaign_key));
}

// ---------------------------------------------------------------------------
// 8. 48-Feature Vector Extractor, Cross-Layer Signals & Statistical Diagnostics
// ---------------------------------------------------------------------------

/** Optional cross-layer WAF, EDR, SIEM, asset-sensitivity, peer, and dwell telemetry. */
export interface CrossLayerBehavioralSignals {
  readonly wafBlockCount?: number;
  readonly wafPostBlockSuccessCount?: number;
  readonly edrAlertCount?: number;
  readonly edrHasPrivOrEscape?: boolean | number;
  readonly siemTotalCount?: number;
  readonly siemIocHitCount?: number;
  readonly siemK8sOrCloudAdminCount?: number;
  readonly sessionFingerprintTransitions?: number;
  readonly sessionTotalEvents?: number;
  readonly crownJewelTargetCount?: number;
  readonly totalTargetCount?: number;
  readonly peerActionCentroid?: ActionDistributionInput | null;
  readonly anomalousDaysInWindow?: number;
  readonly windowDays?: number;
}

/** Accepts both legacy `baselineSchema` (90d activity stats) and enriched behavioral baselines. */
export interface BehavioralBaselineStats {
  // Legacy baselineSchema fields from `packages/capabilities/src/detect/baselines.ts`
  readonly active_days?: number;
  readonly events?: number;
  readonly enough_history?: boolean;
  readonly countries?: readonly string[];
  readonly network_numbers?: readonly number[];
  readonly networks?: number;
  readonly usual_hours_utc?: readonly number[];
  readonly busiest_day?: Readonly<Record<string, number>>;

  // Enriched statistical fields
  readonly known_networks?: readonly string[];
  readonly known_asns?: readonly number[];
  readonly usual_user_agents?: readonly string[];
  readonly hourly_counts_utc?: readonly number[];
  readonly median_events_per_window?: number;
  readonly mad_events_per_window?: number;
  readonly mean_events_per_hour?: number;
  readonly mad_events_per_hour?: number;
  readonly std_events_per_hour?: number;
  readonly baseline_window_hours?: number;
  readonly window_counts_history?: readonly number[];
}

export interface BehavioralPeerStats {
  readonly peer_median_events_per_hour?: number;
  readonly peer_mean_events_per_hour?: number;
  readonly peer_mad_events_per_hour?: number;
  readonly peer_count?: number;
  readonly peer_action_centroid?: ActionDistributionInput | null;
}

export interface BehavioralCrossActorContext {
  readonly shared_indicator_signal?: number;
  readonly co_occurring_actors_on_network?: number;
  readonly co_occurring_actors_on_target?: number;
  readonly synchronized_peer_actors?: number;
}

export interface BehavioralWindowInput {
  readonly source?: string;
  readonly subject_kind: BehavioralSubjectKind;
  readonly subject_id: string;
  readonly window_name?: BehavioralWindow;
  readonly window_start_ms?: number;
  readonly window_end_ms?: number;
  readonly events: readonly BehavioralEventInput[];
  readonly baseline?: BehavioralBaselineStats | null;
  readonly peer?: BehavioralPeerStats | null;
  readonly cross_actor?: BehavioralCrossActorContext | null;
  readonly crossLayer?: CrossLayerBehavioralSignals | null;
  readonly is_team_admin?: boolean;
  readonly actor_kind?: string | null;
  readonly off_hours_utc?: readonly number[];
}

export interface BehavioralBaselineDeviations {
  readonly has_baseline_history: boolean;
  readonly events_per_hour: number;
  readonly baseline_events_per_hour: number | null;
  readonly baseline_velocity_ratio: number;
  readonly baseline_mad_zscore: number;
  readonly peer_velocity_ratio: number;
  readonly novel_countries: readonly string[];
  readonly novel_asns: readonly number[];
  readonly novel_networks: readonly string[];
  readonly circadian_anomaly_score: number;
  readonly off_hours_ratio: number;
  readonly ewma_velocity_acceleration: number;
  readonly peer_group_cosine_distance: number;
  readonly dominant_period_seconds: number | null;
  readonly spectral_snr: number;
}

export interface ExtractedBehavioralFeatures {
  readonly vector: readonly number[];
  readonly features: Readonly<Record<BehavioralFeatureName, number>>;
  readonly beaconing: BeaconingAnalysis;
  readonly spectral: SpectralBeaconingAnalysis;
  readonly ewmaAcceleration: number;
  readonly peerGroupCosineDistance: number;
  readonly markov: MarkovKillChainAnalysis;
  readonly impossibleTravel: ImpossibleTravelAnalysis;
  readonly circadianDistance: number;
  readonly baselineDeviations: BehavioralBaselineDeviations;
  readonly diagnostics: readonly string[];
  readonly eventCount: number;
  readonly windowDurationHours: number;
  readonly firstEventAt: Date | null;
  readonly lastEventAt: Date | null;
}

const CLOUD_OR_K8S_ADMIN_ACTIONS = new Set([
  'iam_policy_changed',
  'k8s_rbac_changed',
  'cloud_config_changed',
  'idp_mfa_bypassed',
]);

const SENSITIVE_TARGET_KINDS = new Set([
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

function nonNegativeFinite(value: number | undefined): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) return 0;
  return value;
}

function resolveCrossActorSignal(ctx: BehavioralCrossActorContext | null | undefined): number {
  if (!ctx) return 0;
  if (
    typeof ctx.shared_indicator_signal === 'number' &&
    Number.isFinite(ctx.shared_indicator_signal)
  ) {
    return clamp(ctx.shared_indicator_signal, 0, 1);
  }
  const netActors = Math.max(0, ctx.co_occurring_actors_on_network ?? 0);
  const tgtActors = Math.max(0, ctx.co_occurring_actors_on_target ?? 0);
  const syncActors = Math.max(0, ctx.synchronized_peer_actors ?? 0);
  const netScore = netActors >= 2 ? Math.min(0.6, 0.25 + (netActors - 2) * 0.12) : 0;
  const tgtScore = tgtActors >= 2 ? Math.min(0.5, 0.2 + (tgtActors - 2) * 0.1) : 0;
  const syncScore = syncActors >= 2 ? Math.min(0.5, 0.2 + (syncActors - 2) * 0.1) : 0;
  return clamp(
    Math.max(netScore, tgtScore, syncScore) + (netScore > 0 && tgtScore > 0 ? 0.2 : 0),
    0,
    1
  );
}

function resolvePrivilegedActorScore(input: BehavioralWindowInput): number {
  if (input.is_team_admin) return 1;
  const effectiveKind =
    input.actor_kind ??
    input.events.find((e) => e.actor_kind === 'admin')?.actor_kind ??
    input.events.find((e) => e.actor_kind)?.actor_kind ??
    input.subject_kind;
  if (effectiveKind === 'admin') return 1;
  if (effectiveKind === 'api_key' || input.subject_kind === 'api_key') return 0.5;
  return 0;
}

/**
 * Extracts the exact 48-element behavioral feature vector (matching `BEHAVIORAL_FEATURE_NAMES`
 * bit-for-bit) along with named features, spectral DFT beaconing, EWMA acceleration,
 * peer-group cosine distance, cross-layer telemetry features, baseline deviations, and diagnostics.
 */
export function extractBehavioralFeatures(
  input: BehavioralWindowInput
): ExtractedBehavioralFeatures {
  const ordered = [...input.events].sort((a, b) => toEpochMs(a.at) - toEpochMs(b.at));
  const eventCount = ordered.length;
  const timestamps = ordered.map((e) => toEpochMs(e.at));
  const firstMs = timestamps[0] ?? null;
  const lastMs = timestamps.at(-1) ?? null;

  let rawDurationHours = 1;
  if (
    typeof input.window_start_ms === 'number' &&
    typeof input.window_end_ms === 'number' &&
    input.window_end_ms > input.window_start_ms
  ) {
    rawDurationHours = (input.window_end_ms - input.window_start_ms) / 3_600_000;
  } else if (firstMs !== null && lastMs !== null && lastMs > firstMs) {
    rawDurationHours = (lastMs - firstMs) / 3_600_000;
  } else if (input.window_name) {
    rawDurationHours =
      input.window_name === '24h'
        ? 24
        : input.window_name === '7d'
          ? 168
          : input.window_name === '30d'
            ? 720
            : 2160;
  }
  const actualDurationHours = Math.max(
    0.01,
    Number.isFinite(rawDurationHours) ? rawDurationHours : 1
  );
  const mlWindowDurationHours = clamp(actualDurationHours, 0.01, 168);
  const eventsPerHour = eventCount / actualDurationHours;

  // Baseline history assessment (supports legacy baselineSchema + enriched stats).
  const baseline = input.baseline ?? null;
  const hasBaselineHistory = Boolean(
    baseline &&
    (baseline.enough_history === true ||
      (baseline.enough_history !== false &&
        ((baseline.active_days ?? 0) >= 3 ||
          (baseline.window_counts_history?.length ?? 0) >= 3 ||
          (baseline.mean_events_per_hour !== undefined && baseline.mean_events_per_hour > 0) ||
          (baseline.median_events_per_window !== undefined &&
            baseline.median_events_per_window > 0))))
  );

  let baselineEventsPerHour: number | null = null;
  let baselineVelocityRatio = 1.0;
  let baselineMadZscore = 0;

  if (hasBaselineHistory && baseline) {
    const rawHistoryHours = baseline.baseline_window_hours ?? actualDurationHours;
    const historyWindowHours = Math.max(
      0.01,
      Number.isFinite(rawHistoryHours) && rawHistoryHours > 0
        ? rawHistoryHours
        : actualDurationHours
    );
    if (baseline.window_counts_history && baseline.window_counts_history.length >= 2) {
      const sortedHist = [...baseline.window_counts_history]
        .filter((n) => Number.isFinite(n) && n >= 0)
        .sort((a, b) => a - b);
      const medianCount = computeMedian(sortedHist);
      const absDevs = sortedHist.map((v) => Math.abs(v - medianCount)).sort((a, b) => a - b);
      const madCount = computeMedian(absDevs);
      baselineEventsPerHour = medianCount / historyWindowHours;
      const expectedCountForWindow = baselineEventsPerHour * actualDurationHours;
      baselineVelocityRatio =
        baselineEventsPerHour > 0
          ? clamp(eventsPerHour / baselineEventsPerHour, 0, 50)
          : eventCount > 0
            ? clamp(eventCount, 0, 50)
            : 1.0;
      const scaledMad = (madCount / historyWindowHours) * actualDurationHours;
      baselineMadZscore = computeRobustMadZScore(
        eventCount,
        expectedCountForWindow,
        scaledMad,
        Math.max(1, expectedCountForWindow * 0.25)
      );
    } else if (
      baseline.median_events_per_window !== undefined &&
      Number.isFinite(baseline.median_events_per_window)
    ) {
      baselineEventsPerHour = baseline.median_events_per_window / historyWindowHours;
      baselineVelocityRatio =
        baselineEventsPerHour > 0
          ? clamp(eventsPerHour / baselineEventsPerHour, 0, 50)
          : eventCount > 0
            ? clamp(eventCount, 0, 50)
            : 1.0;
      baselineMadZscore = computeRobustMadZScore(
        eventsPerHour,
        baselineEventsPerHour,
        (baseline.mad_events_per_window ?? 0) / historyWindowHours,
        Math.max(0.5, baselineEventsPerHour * 0.25)
      );
    } else if (
      baseline.mean_events_per_hour !== undefined &&
      Number.isFinite(baseline.mean_events_per_hour) &&
      baseline.mean_events_per_hour > 0
    ) {
      baselineEventsPerHour = baseline.mean_events_per_hour;
      baselineVelocityRatio = clamp(eventsPerHour / baselineEventsPerHour, 0, 50);
      baselineMadZscore = computeRobustMadZScore(
        eventsPerHour,
        baselineEventsPerHour,
        baseline.mad_events_per_hour ?? 0,
        baseline.std_events_per_hour ?? Math.max(0.5, baselineEventsPerHour * 0.3)
      );
    } else if ((baseline.events ?? 0) > 0 && (baseline.active_days ?? 0) > 0) {
      baselineEventsPerHour =
        (baseline.events ?? 0) / (Math.max(1, baseline.active_days ?? 1) * 24);
      baselineVelocityRatio = clamp(eventsPerHour / Math.max(1e-6, baselineEventsPerHour), 0, 50);
      const peakDailyTotal = baseline.busiest_day
        ? Object.values(baseline.busiest_day).reduce((s, v) => s + (Number.isFinite(v) ? v : 0), 0)
        : 0;
      const peakPerHour = peakDailyTotal > 0 ? peakDailyTotal / 24 : baselineEventsPerHour * 1.5;
      const proxySpread = Math.max(
        0.25,
        Math.abs(peakPerHour - baselineEventsPerHour) * 0.5,
        baselineEventsPerHour * 0.35
      );
      baselineMadZscore = computeRobustMadZScore(
        eventsPerHour,
        baselineEventsPerHour,
        0,
        proxySpread
      );
    }
  }

  // Peer velocity ratio (1.0 when no peer baseline exists).
  const peerRate =
    input.peer?.peer_median_events_per_hour ?? input.peer?.peer_mean_events_per_hour ?? null;
  const peerVelocityRatio =
    peerRate !== null && Number.isFinite(peerRate) && peerRate > 0
      ? clamp(eventsPerHour / peerRate, 0, 50)
      : 1.0;

  // Outcome, action, target, network, geo, and threat-list distributions.
  let failureCount = 0;
  let deniedCount = 0;
  let authFailureCount = 0;
  let threatListHitCount = 0;
  let offHoursCount = 0;
  let privCount = 0;
  let exfilCount = 0;
  let persistenceCount = 0;
  let evasionDestructiveCount = 0;

  const actionCounts = new Map<string, number>();
  const targetCounts = new Map<string, number>();
  const distinctNetworks = new Set<string>();
  const distinctCountries = new Set<string>();
  const distinctAsns = new Set<number>();
  const distinctUserAgents = new Set<string>();
  const eventHoursUtc: number[] = [];

  const offHoursSet = new Set(input.off_hours_utc ?? DEFAULT_OFF_HOURS_UTC);

  const knownCountries = new Set((baseline?.countries ?? []).map((c) => c.toUpperCase()));
  const knownAsns = new Set([
    ...(baseline?.network_numbers ?? []),
    ...(baseline?.known_asns ?? []),
  ]);
  const knownNetworks = new Set(baseline?.known_networks ?? []);

  let countryEvents = 0;
  let novelCountryEvents = 0;
  let asnEvents = 0;
  let novelAsnEvents = 0;
  let networkEvents = 0;
  let novelNetworkEvents = 0;
  const novelCountriesSet = new Set<string>();
  const novelAsnsSet = new Set<number>();
  const novelNetworksSet = new Set<string>();

  for (const ev of ordered) {
    const outcome = ev.outcome ?? 'success';
    if (outcome === 'failure') failureCount += 1;
    if (outcome === 'denied') deniedCount += 1;
    if (
      AUTH_FAILURE_ACTIONS.has(ev.action) ||
      (ev.action === 'sign_in' && (outcome === 'failure' || outcome === 'denied'))
    ) {
      authFailureCount += 1;
    }

    actionCounts.set(ev.action, (actionCounts.get(ev.action) ?? 0) + 1);

    const targetKey =
      ev.target_id && ev.target_id.trim().length > 0
        ? ev.target_kind
          ? `${ev.target_kind}:${ev.target_id.trim()}`
          : ev.target_id.trim()
        : null;
    if (targetKey) {
      targetCounts.set(targetKey, (targetCounts.get(targetKey) ?? 0) + 1);
    }

    const net = ev.network?.trim() || deriveNetworkPrefix(ev.ip);
    if (net) {
      distinctNetworks.add(net);
      networkEvents += 1;
      if (hasBaselineHistory && knownNetworks.size > 0 && !knownNetworks.has(net)) {
        novelNetworkEvents += 1;
        novelNetworksSet.add(net);
      }
    }

    if (ev.country && ev.country.trim().length === 2) {
      const code = ev.country.trim().toUpperCase();
      distinctCountries.add(code);
      countryEvents += 1;
      if (hasBaselineHistory && knownCountries.size > 0 && !knownCountries.has(code)) {
        novelCountryEvents += 1;
        novelCountriesSet.add(code);
      }
    }

    if (typeof ev.asn === 'number' && Number.isFinite(ev.asn)) {
      distinctAsns.add(ev.asn);
      asnEvents += 1;
      if (hasBaselineHistory && knownAsns.size > 0 && !knownAsns.has(ev.asn)) {
        novelAsnEvents += 1;
        novelAsnsSet.add(ev.asn);
      }
    }

    if (ev.user_agent && ev.user_agent.trim().length > 0) {
      distinctUserAgents.add(ev.user_agent.trim());
    }

    if ((ev.address_lists?.length ?? 0) > 0) {
      threatListHitCount += 1;
    }

    const hourUtc = new Date(toEpochMs(ev.at)).getUTCHours();
    eventHoursUtc.push(hourUtc);
    if (offHoursSet.has(hourUtc)) offHoursCount += 1;

    if (PRIV_ACTIONS.has(ev.action)) privCount += 1;
    if (EXFIL_ACTIONS.has(ev.action)) exfilCount += 1;
    if (PERSISTENCE_ACTIONS.has(ev.action)) persistenceCount += 1;
    if (EVASION_DESTRUCTIVE_ACTIONS.has(ev.action)) evasionDestructiveCount += 1;
  }

  const denom = Math.max(1, eventCount);
  const failureRatio = eventCount > 0 ? clamp(failureCount / denom, 0, 1) : 0;
  const deniedRatio = eventCount > 0 ? clamp(deniedCount / denom, 0, 1) : 0;
  const distinctActionsRatio = eventCount > 0 ? clamp(actionCounts.size / denom, 0, 1) : 0;
  const actionEntropy = computeNormalizedEntropy(actionCounts);
  const targetEntropy = computeNormalizedEntropy(targetCounts);

  const novelCountryRatio =
    hasBaselineHistory && countryEvents > 0 && knownCountries.size > 0
      ? clamp(novelCountryEvents / countryEvents, 0, 1)
      : 0;
  const novelAsnRatio =
    hasBaselineHistory && asnEvents > 0 && knownAsns.size > 0
      ? clamp(novelAsnEvents / asnEvents, 0, 1)
      : 0;
  let novelNetworkRatio =
    hasBaselineHistory && networkEvents > 0 && knownNetworks.size > 0
      ? clamp(novelNetworkEvents / networkEvents, 0, 1)
      : 0;
  // Legacy baselineSchema stores integer `networks` count rather than network CIDRs.
  // If known_networks wasn't provided, approximate novelty conservatively when distinct networks exceed baseline count.
  if (
    hasBaselineHistory &&
    knownNetworks.size === 0 &&
    typeof baseline?.networks === 'number' &&
    baseline.networks > 0 &&
    distinctNetworks.size > baseline.networks
  ) {
    novelNetworkRatio = clamp(
      (distinctNetworks.size - baseline.networks) / distinctNetworks.size,
      0,
      1
    );
  }

  const threatListHitRatio = eventCount > 0 ? clamp(threatListHitCount / denom, 0, 1) : 0;

  // Derive usual hours from explicit usual_hours_utc or non-zero bins in hourly_counts_utc.
  const usualHours: number[] =
    baseline?.usual_hours_utc && baseline.usual_hours_utc.length > 0
      ? [...baseline.usual_hours_utc]
      : baseline?.hourly_counts_utc && baseline.hourly_counts_utc.length === 24
        ? baseline.hourly_counts_utc
            .map((count, hour) => (count > 0 ? hour : -1))
            .filter((hour) => hour >= 0)
        : [];
  const circadianDistance = hasBaselineHistory
    ? computeCircadianDistance(eventHoursUtc, usualHours)
    : 0;
  const offHoursRatio = eventCount > 0 ? clamp(offHoursCount / denom, 0, 1) : 0;

  const beaconing = detectBeaconingCadence(timestamps);
  const spectral = analyzeSpectralBeaconing(timestamps);
  const ewmaAcceleration = computeEwmaAcceleration(timestamps, {
    ...(input.window_start_ms !== undefined ? { windowStartMs: input.window_start_ms } : {}),
    ...(input.window_end_ms !== undefined ? { windowEndMs: input.window_end_ms } : {}),
  });
  const markov = analyzeMarkovKillChain(ordered);
  const impossibleTravel = detectImpossibleTravel(ordered);

  const privActionRatio = eventCount > 0 ? clamp(privCount / denom, 0, 1) : 0;
  const exfilActionRatio = eventCount > 0 ? clamp(exfilCount / denom, 0, 1) : 0;
  const persistenceActionRatio = eventCount > 0 ? clamp(persistenceCount / denom, 0, 1) : 0;
  const evasionDestructiveRatio = eventCount > 0 ? clamp(evasionDestructiveCount / denom, 0, 1) : 0;
  const isPrivilegedActor = resolvePrivilegedActorScore(input);
  const crossActorCampaignSignal = resolveCrossActorSignal(input.cross_actor);

  // V2 Features 36..47 (Spectral, EWMA, Session Drift, Cross-Layer WAF/EDR/SIEM, Target Sensitivity, Peer Cosine, Dwell).
  const cross = input.crossLayer ?? null;

  // 39: session_ja3_ua_drift [0, 1]
  let sessionJa3UaDrift: number;
  if (cross?.sessionFingerprintTransitions !== undefined) {
    const transitions = nonNegativeFinite(cross.sessionFingerprintTransitions);
    const total = Math.max(
      1,
      cross.sessionTotalEvents !== undefined
        ? nonNegativeFinite(cross.sessionTotalEvents)
        : eventCount
    );
    sessionJa3UaDrift = transitions > 0 ? clamp(transitions / Math.max(1, total - 1), 0, 1) : 0;
  } else {
    let prevUa: string | null = null;
    let uaEvents = 0;
    let uaTransitions = 0;
    for (const ev of ordered) {
      const ua = ev.user_agent?.trim() ?? '';
      if (!ua) continue;
      uaEvents += 1;
      if (prevUa !== null && ua !== prevUa) uaTransitions += 1;
      prevUa = ua;
    }
    sessionJa3UaDrift = uaEvents >= 2 ? clamp(uaTransitions / (uaEvents - 1), 0, 1) : 0;
  }

  // 40: waf_block_to_bypass_ratio [0, 1]
  const wafBlocks = nonNegativeFinite(cross?.wafBlockCount);
  const wafPostBlockSuccesses = nonNegativeFinite(cross?.wafPostBlockSuccessCount);
  const wafBlockToBypassRatio =
    wafBlocks > 0
      ? clamp(wafPostBlockSuccesses / wafBlocks, 0, 1)
      : wafPostBlockSuccesses > 0
        ? clamp(wafPostBlockSuccesses / (wafPostBlockSuccesses + 5), 0, 1)
        : 0;

  // 41: edr_runtime_alert_density [0, 10]
  const edrAlertCount = nonNegativeFinite(cross?.edrAlertCount);
  const activeSpanHours =
    firstMs !== null && lastMs !== null && lastMs > firstMs
      ? clamp((lastMs - firstMs) / 3_600_000, 1, 24)
      : clamp(actualDurationHours, 1, 24);
  const edrRuntimeAlertDensity =
    edrAlertCount > 0 ? clamp(edrAlertCount / Math.sqrt(activeSpanHours), 0, 10) : 0;

  // 42: edr_priv_or_escape_signal [0, 1]
  let edrPrivOrEscapeSignal = 0;
  if (typeof cross?.edrHasPrivOrEscape === 'boolean') {
    edrPrivOrEscapeSignal = cross.edrHasPrivOrEscape ? 1 : 0;
  } else if (typeof cross?.edrHasPrivOrEscape === 'number') {
    edrPrivOrEscapeSignal = clamp(cross.edrHasPrivOrEscape, 0, 1);
  }

  // 43: siem_ioc_hit_ratio [0, 1]
  const siemTotalCount = nonNegativeFinite(cross?.siemTotalCount);
  const siemIocHitCount = nonNegativeFinite(cross?.siemIocHitCount);
  const siemIocHitRatio =
    siemIocHitCount > 0
      ? clamp(siemIocHitCount / Math.max(siemTotalCount, siemIocHitCount, 1), 0, 1)
      : 0;

  // 44: siem_k8s_or_cloud_admin_ratio [0, 1]
  let siemK8sOrCloudAdminRatio = 0;
  if (cross?.siemK8sOrCloudAdminCount !== undefined) {
    const adminCount = nonNegativeFinite(cross.siemK8sOrCloudAdminCount);
    siemK8sOrCloudAdminRatio =
      adminCount > 0 ? clamp(adminCount / Math.max(siemTotalCount, adminCount, 1), 0, 1) : 0;
  } else if (eventCount > 0) {
    let cloudK8sEvents = 0;
    for (const ev of ordered) {
      if (CLOUD_OR_K8S_ADMIN_ACTIONS.has(ev.action)) cloudK8sEvents += 1;
    }
    siemK8sOrCloudAdminRatio = clamp(cloudK8sEvents / denom, 0, 1);
  }

  // 45: target_sensitivity_weighted_ratio [0, 1]
  let targetSensitivityWeightedRatio: number;
  if (cross?.crownJewelTargetCount !== undefined) {
    const cjCount = nonNegativeFinite(cross.crownJewelTargetCount);
    const totalTargets =
      cross.totalTargetCount !== undefined
        ? nonNegativeFinite(cross.totalTargetCount)
        : targetCounts.size;
    targetSensitivityWeightedRatio =
      cjCount > 0 ? clamp(cjCount / Math.max(totalTargets, cjCount, 1), 0, 1) : 0;
  } else {
    let targetsWithKind = 0;
    let sensitiveTargets = 0;
    for (const ev of ordered) {
      const kind = ev.target_kind?.trim().toLowerCase() ?? '';
      if (!kind) continue;
      targetsWithKind += 1;
      if (SENSITIVE_TARGET_KINDS.has(kind)) sensitiveTargets += 1;
    }
    targetSensitivityWeightedRatio =
      targetsWithKind > 0 ? clamp(sensitiveTargets / targetsWithKind, 0, 1) : 0;
  }

  // 46: peer_group_cosine_distance [0, 1]
  const peerCentroid = cross?.peerActionCentroid ?? input.peer?.peer_action_centroid ?? null;
  const peerGroupCosineDistance = computePeerGroupCosineDistance(actionCounts, peerCentroid);

  // 47: dwell_time_persistence_score [0, 1]
  let dwellTimePersistenceScore = 0;
  if (cross?.anomalousDaysInWindow !== undefined) {
    const anomalousDays = nonNegativeFinite(cross.anomalousDaysInWindow);
    const windowDays = Math.max(
      1,
      cross.windowDays !== undefined
        ? nonNegativeFinite(cross.windowDays)
        : Math.max(1, actualDurationHours / 24)
    );
    dwellTimePersistenceScore = anomalousDays > 0 ? clamp(anomalousDays / windowDays, 0, 1) : 0;
  } else if (eventCount > 0) {
    const suspiciousDays = new Set<string>();
    for (const ev of ordered) {
      const outcome = ev.outcome ?? 'success';
      const isSuspicious =
        outcome === 'failure' ||
        outcome === 'denied' ||
        PRIV_ACTIONS.has(ev.action) ||
        EXFIL_ACTIONS.has(ev.action) ||
        PERSISTENCE_ACTIONS.has(ev.action) ||
        EVASION_DESTRUCTIVE_ACTIONS.has(ev.action) ||
        (ev.address_lists?.length ?? 0) > 0;
      if (isSuspicious) {
        suspiciousDays.add(new Date(toEpochMs(ev.at)).toISOString().slice(0, 10));
      }
    }
    if (suspiciousDays.size >= 2) {
      const windowDays = Math.max(2, Math.ceil(actualDurationHours / 24));
      dwellTimePersistenceScore = clamp(suspiciousDays.size / windowDays, 0, 1);
    }
  }

  const features: Record<BehavioralFeatureName, number> = {
    event_count_log1p: round4(safeLog1p(eventCount)),
    window_duration_hours: round4(mlWindowDurationHours),
    events_per_hour_log1p: round4(safeLog1p(eventsPerHour)),
    baseline_velocity_ratio: round4(clamp(baselineVelocityRatio, 0, 50)),
    baseline_mad_zscore: round4(clamp(baselineMadZscore, -5, 25)),
    peer_velocity_ratio: round4(clamp(peerVelocityRatio, 0, 50)),
    has_baseline_history: hasBaselineHistory ? 1 : 0,
    failure_ratio: round4(failureRatio),
    denied_ratio: round4(deniedRatio),
    auth_failure_count_log1p: round4(safeLog1p(authFailureCount)),
    distinct_actions_ratio: round4(distinctActionsRatio),
    action_entropy: round4(actionEntropy),
    target_entropy: round4(targetEntropy),
    distinct_targets_log1p: round4(safeLog1p(targetCounts.size)),
    distinct_networks_log1p: round4(safeLog1p(distinctNetworks.size)),
    distinct_countries_log1p: round4(safeLog1p(distinctCountries.size)),
    distinct_asns_log1p: round4(safeLog1p(distinctAsns.size)),
    distinct_user_agents_log1p: round4(safeLog1p(distinctUserAgents.size)),
    novel_country_ratio: round4(novelCountryRatio),
    novel_asn_ratio: round4(novelAsnRatio),
    novel_network_ratio: round4(novelNetworkRatio),
    threat_list_hit_ratio: round4(threatListHitRatio),
    circadian_anomaly_score: round4(circadianDistance),
    off_hours_ratio: round4(offHoursRatio),
    inter_arrival_cv: round4(clamp(beaconing.interArrivalCv, 0, 5)),
    beaconing_regularity: round4(clamp(beaconing.beaconingRegularity, 0, 1)),
    burstiness_fano: round4(clamp(beaconing.burstinessFano, 0, 30)),
    impossible_travel_score: round4(clamp(impossibleTravel.score, 0, 1)),
    markov_transition_surprise: round4(clamp(markov.markovTransitionSurprise, 0, 1)),
    kill_chain_depth: round4(clamp(markov.killChainDepth, 0, 1)),
    priv_action_ratio: round4(privActionRatio),
    exfil_action_ratio: round4(exfilActionRatio),
    persistence_action_ratio: round4(persistenceActionRatio),
    evasion_destructive_ratio: round4(evasionDestructiveRatio),
    is_privileged_actor: isPrivilegedActor,
    cross_actor_campaign_signal: round4(crossActorCampaignSignal),
    fft_beaconing_power: round4(clamp(spectral.fft_beaconing_power, 0, 1)),
    inter_arrival_entropy: round4(clamp(spectral.inter_arrival_entropy, 0, 1)),
    ewma_velocity_acceleration: round4(clamp(ewmaAcceleration, -5, 20)),
    session_ja3_ua_drift: round4(clamp(sessionJa3UaDrift, 0, 1)),
    waf_block_to_bypass_ratio: round4(clamp(wafBlockToBypassRatio, 0, 1)),
    edr_runtime_alert_density: round4(clamp(edrRuntimeAlertDensity, 0, 10)),
    edr_priv_or_escape_signal: round4(clamp(edrPrivOrEscapeSignal, 0, 1)),
    siem_ioc_hit_ratio: round4(clamp(siemIocHitRatio, 0, 1)),
    siem_k8s_or_cloud_admin_ratio: round4(clamp(siemK8sOrCloudAdminRatio, 0, 1)),
    target_sensitivity_weighted_ratio: round4(clamp(targetSensitivityWeightedRatio, 0, 1)),
    peer_group_cosine_distance: round4(clamp(peerGroupCosineDistance, 0, 1)),
    dwell_time_persistence_score: round4(clamp(dwellTimePersistenceScore, 0, 1)),
  };

  const vector = BEHAVIORAL_FEATURE_NAMES.map((name) => features[name]);

  const diagnostics: string[] = [];
  if (hasBaselineHistory && features.baseline_velocity_ratio >= 3) {
    diagnostics.push(
      `Activity rate is ${features.baseline_velocity_ratio}x above historical baseline (MAD z-score ${features.baseline_mad_zscore}).`
    );
  }
  if (features.peer_velocity_ratio >= 3) {
    diagnostics.push(`Activity rate is ${features.peer_velocity_ratio}x above peer cohort median.`);
  }
  if (features.circadian_anomaly_score >= 0.4) {
    diagnostics.push(
      `Events occurred outside usual active hours (circular distance ${features.circadian_anomaly_score}).`
    );
  }
  if (features.novel_country_ratio > 0) {
    diagnostics.push(
      `Observed ${novelCountriesSet.size} novel country code(s) absent from baseline history.`
    );
  }
  if (features.threat_list_hit_ratio > 0) {
    diagnostics.push(
      `${threatListHitCount}/${eventCount} events originated from known threat-list infrastructure.`
    );
  }
  if (beaconing.isBeaconing) diagnostics.push(beaconing.summary);
  if (spectral.is_periodic) diagnostics.push(spectral.summary);
  if (features.ewma_velocity_acceleration >= 2.5) {
    diagnostics.push(
      `EWMA velocity acceleration surged (${features.ewma_velocity_acceleration}), indicating ramping activity.`
    );
  }
  if (features.peer_group_cosine_distance >= 0.45) {
    diagnostics.push(
      `Actor action distribution diverged from peer cohort centroid (peer_group_cosine_distance=${features.peer_group_cosine_distance}).`
    );
  }
  if (features.session_ja3_ua_drift >= 0.4) {
    diagnostics.push(
      `Session client fingerprint drift detected (session_ja3_ua_drift=${features.session_ja3_ua_drift}).`
    );
  }
  if (features.waf_block_to_bypass_ratio >= 0.25) {
    diagnostics.push(
      `WAF block-to-origin-bypass pattern observed (waf_block_to_bypass_ratio=${features.waf_block_to_bypass_ratio}).`
    );
  }
  if (features.edr_priv_or_escape_signal >= 0.5 || features.edr_runtime_alert_density >= 1) {
    diagnostics.push(
      `Kernel EDR runtime alerts correlated (edr_runtime_alert_density=${features.edr_runtime_alert_density}, edr_priv_or_escape_signal=${features.edr_priv_or_escape_signal}).`
    );
  }
  if (features.siem_ioc_hit_ratio >= 0.1 || features.siem_k8s_or_cloud_admin_ratio >= 0.25) {
    diagnostics.push(
      `SIEM telemetry enriched with IOC/admin signals (siem_ioc_hit_ratio=${features.siem_ioc_hit_ratio}, siem_k8s_or_cloud_admin_ratio=${features.siem_k8s_or_cloud_admin_ratio}).`
    );
  }
  if (features.dwell_time_persistence_score >= 0.35) {
    diagnostics.push(
      `Multi-day dwell persistence observed (dwell_time_persistence_score=${features.dwell_time_persistence_score}).`
    );
  }
  if (impossibleTravel.score >= 0.4) diagnostics.push(impossibleTravel.summary);
  for (const exp of markov.explanations) diagnostics.push(exp);
  if (features.cross_actor_campaign_signal >= 0.35) {
    diagnostics.push(
      `Cross-actor synchronized campaign correlation signal=${features.cross_actor_campaign_signal}.`
    );
  }

  return {
    vector,
    features,
    beaconing,
    spectral,
    ewmaAcceleration: features.ewma_velocity_acceleration,
    peerGroupCosineDistance: features.peer_group_cosine_distance,
    markov,
    impossibleTravel,
    circadianDistance: round4(circadianDistance),
    baselineDeviations: {
      has_baseline_history: hasBaselineHistory,
      events_per_hour: round4(eventsPerHour),
      baseline_events_per_hour:
        baselineEventsPerHour !== null ? round4(baselineEventsPerHour) : null,
      baseline_velocity_ratio: features.baseline_velocity_ratio,
      baseline_mad_zscore: features.baseline_mad_zscore,
      peer_velocity_ratio: features.peer_velocity_ratio,
      novel_countries: [...novelCountriesSet].sort(),
      novel_asns: [...novelAsnsSet].sort((a, b) => a - b),
      novel_networks: [...novelNetworksSet].sort(),
      circadian_anomaly_score: features.circadian_anomaly_score,
      off_hours_ratio: features.off_hours_ratio,
      ewma_velocity_acceleration: features.ewma_velocity_acceleration,
      peer_group_cosine_distance: features.peer_group_cosine_distance,
      dominant_period_seconds: spectral.dominant_period_seconds,
      spectral_snr: spectral.spectral_snr,
    },
    diagnostics,
    eventCount,
    windowDurationHours: round4(actualDurationHours),
    firstEventAt: firstMs !== null ? new Date(firstMs) : null,
    lastEventAt: lastMs !== null ? new Date(lastMs) : null,
  };
}

// ---------------------------------------------------------------------------
// 9. Deterministic Statistical Fallback Scorer (zero-ML baseline guarantee)
// ---------------------------------------------------------------------------

export interface DeterministicBehavioralAssessment {
  readonly anomaly_score: number;
  readonly pattern_class: BehavioralPatternClass;
  readonly severity: Severity;
  readonly confidence: number;
  readonly reasons: readonly string[];
}

export interface SubjectBehaviorAnalysis {
  readonly extracted: ExtractedBehavioralFeatures;
  readonly assessment: DeterministicBehavioralAssessment;
  readonly spectral: SpectralBeaconingAnalysis;
  readonly peer_group_cosine_distance: number;
  readonly ewma_velocity_acceleration: number;
  readonly summary: string;
}

/**
 * 100% deterministic statistical scorer that operates even with ML disabled or unavailable.
 * Maps statistical anomalies, spectral DFT beaconing, EWMA acceleration, peer-group distance,
 * cross-layer WAF/EDR/SIEM signals, kill-chain motifs, and impossible-travel scores to
 * a bounded [0, 100] anomaly score and 16-class taxonomy.
 */
export function assessBehavioralAnomalyDeterministic(
  extracted: ExtractedBehavioralFeatures
): DeterministicBehavioralAssessment {
  const f = extracted.features;
  let score = 0;

  if (f.has_baseline_history === 1) {
    if (f.baseline_mad_zscore >= 3) score += Math.min(25, (f.baseline_mad_zscore - 2) * 3.5);
    if (f.baseline_velocity_ratio >= 3) score += Math.min(18, (f.baseline_velocity_ratio - 2) * 3);
    if (f.circadian_anomaly_score >= 0.4) score += f.circadian_anomaly_score * 16;
  }
  score += f.impossible_travel_score * 38;
  score += f.kill_chain_depth * 36;
  score += f.markov_transition_surprise * 24;
  score += Math.max(f.beaconing_regularity, f.fft_beaconing_power) * 24;
  score += f.threat_list_hit_ratio * 24;
  score += f.novel_country_ratio * 12 + f.novel_asn_ratio * 8;
  score += f.cross_actor_campaign_signal * 20;
  if (f.ewma_velocity_acceleration >= 2.5) {
    score += Math.min(20, (f.ewma_velocity_acceleration - 1.5) * 3);
  }
  if (f.peer_group_cosine_distance >= 0.5) {
    score += f.peer_group_cosine_distance * 24;
  }
  if (f.session_ja3_ua_drift >= 0.4) score += f.session_ja3_ua_drift * 16;
  if (f.waf_block_to_bypass_ratio >= 0.2) score += 20 + f.waf_block_to_bypass_ratio * 35;
  if (f.edr_priv_or_escape_signal >= 0.5) score += 45 * f.edr_priv_or_escape_signal;
  if (f.edr_runtime_alert_density >= 1) score += Math.min(30, f.edr_runtime_alert_density * 7);
  if (f.siem_ioc_hit_ratio >= 0.1) score += f.siem_ioc_hit_ratio * 30;
  if (
    f.siem_k8s_or_cloud_admin_ratio >= 0.25 &&
    (f.evasion_destructive_ratio > 0 || f.priv_action_ratio > 0)
  ) {
    score += 22 + f.siem_k8s_or_cloud_admin_ratio * 25;
  }
  if (f.dwell_time_persistence_score >= 0.35) score += f.dwell_time_persistence_score * 18;
  if (f.auth_failure_count_log1p >= Math.log1p(5) && f.failure_ratio >= 0.5) score += 28;
  if (f.evasion_destructive_ratio >= 0.25) score += 24;
  if (f.priv_action_ratio >= 0.2 && (f.exfil_action_ratio > 0 || f.persistence_action_ratio > 0)) {
    score += 24;
  }
  if (f.exfil_action_ratio >= 0.3 && f.off_hours_ratio >= 0.5) score += 22;
  if (f.is_privileged_actor > 0 && score >= 25) score += f.is_privileged_actor * 8;

  const anomalyScore = Math.round(clamp(score, 0, 100));

  let patternClass: BehavioralPatternClass = 'benign_routine';
  if (anomalyScore >= 30) {
    if (f.edr_priv_or_escape_signal >= 0.5 || f.edr_runtime_alert_density >= 2.5) {
      patternClass = 'container_runtime_escape';
    } else if (f.waf_block_to_bypass_ratio >= 0.25) {
      patternClass = 'waf_evasion_origin_probe';
    } else if (
      f.siem_k8s_or_cloud_admin_ratio >= 0.3 &&
      f.priv_action_ratio > 0 &&
      (f.evasion_destructive_ratio > 0 || f.persistence_action_ratio > 0)
    ) {
      patternClass = 'cloud_iam_control_plane_takeover';
    } else if (f.impossible_travel_score >= 0.55) {
      patternClass = 'impossible_travel_hijack';
    } else if (f.evasion_destructive_ratio >= 0.3) {
      patternClass = 'defense_evasion_tamper';
    } else if (f.auth_failure_count_log1p >= Math.log1p(5) && f.failure_ratio >= 0.5) {
      patternClass = 'credential_stuffing_spray';
    } else if (
      f.is_privileged_actor === 0.5 &&
      ((f.target_entropy >= 0.7 && f.distinct_targets_log1p >= Math.log1p(8)) ||
        f.peer_group_cosine_distance >= 0.65)
    ) {
      patternClass = 'ai_agent_mcp_abuse';
    } else if (f.priv_action_ratio > 0 && f.persistence_action_ratio > 0) {
      patternClass = 'persistence_backdoor_install';
    } else if (f.priv_action_ratio >= 0.25) {
      patternClass = 'privilege_escalation_chain';
    } else if (f.exfil_action_ratio >= 0.25) {
      patternClass = 'data_exfiltration_staging';
    } else if (f.is_privileged_actor === 0.5 && f.distinct_networks_log1p >= Math.log1p(3)) {
      patternClass = 'lateral_token_abuse';
    } else if (
      extracted.beaconing.isBeaconing ||
      extracted.spectral.is_periodic ||
      (f.target_entropy >= 0.75 && f.distinct_targets_log1p >= Math.log1p(10))
    ) {
      patternClass = 'automated_scraping_beaconing';
    } else if (f.persistence_action_ratio >= 0.25) {
      patternClass = 'supply_chain_deploy_abuse';
    } else if (
      (f.has_baseline_history === 1 && f.baseline_mad_zscore >= 3) ||
      f.dwell_time_persistence_score >= 0.4 ||
      f.peer_group_cosine_distance >= 0.6
    ) {
      patternClass = 'insider_slow_burn_drift';
    }
  }

  const severity: Severity =
    anomalyScore >= 85
      ? 'critical'
      : anomalyScore >= 65
        ? 'high'
        : anomalyScore >= 40
          ? 'medium'
          : anomalyScore >= 20
            ? 'low'
            : 'info';

  const confidence = round4(clamp(0.4 + (anomalyScore / 100) * 0.5, 0, 0.95));

  return {
    anomaly_score: anomalyScore,
    pattern_class: patternClass,
    severity,
    confidence,
    reasons: extracted.diagnostics,
  };
}

/**
 * End-to-end deterministic subject behavior analysis combining 48-feature extraction,
 * cross-layer enrichment, spectral DFT beaconing, EWMA velocity acceleration,
 * peer-group cosine distance, and deterministic fallback classification.
 */
export function analyzeSubjectBehavior(input: BehavioralWindowInput): SubjectBehaviorAnalysis {
  const extracted = extractBehavioralFeatures(input);
  const assessment = assessBehavioralAnomalyDeterministic(extracted);
  const parts: string[] = [
    `${assessment.pattern_class} (score ${assessment.anomaly_score}/100, severity ${assessment.severity})`,
  ];
  if (extracted.spectral.dominant_period_seconds !== null) {
    parts.push(
      `spectral period=${extracted.spectral.dominant_period_seconds}s (snr=${extracted.spectral.spectral_snr})`
    );
  }
  if (extracted.peerGroupCosineDistance > 0) {
    parts.push(`peer_distance=${extracted.peerGroupCosineDistance}`);
  }
  if (extracted.ewmaAcceleration !== 0) {
    parts.push(`ewma_accel=${extracted.ewmaAcceleration}`);
  }
  return {
    extracted,
    assessment,
    spectral: extracted.spectral,
    peer_group_cosine_distance: extracted.peerGroupCosineDistance,
    ewma_velocity_acceleration: extracted.ewmaAcceleration,
    summary: parts.join('; '),
  };
}

// ---------------------------------------------------------------------------
// 10. Database TableRecord Schemas (matching 0087_behavioral_intelligence.sql)
// ---------------------------------------------------------------------------

const uuid = z.guid();
const time = z.date();
const text = z.string();
const intVal = z.int();
const sequence = text.regex(/^[0-9]+$/);
const jsonObject = z.record(text, z.unknown());
const jsonArray = z.array(z.unknown());
const patternClassEnum = z.enum(BEHAVIORAL_PATTERN_CLASSES);
const subjectKindEnum = z.enum(BEHAVIORAL_SUBJECT_KINDS);
const severityEnum = z.enum(SEVERITIES);

// 10.1 behavioral_profiles
const behavioralProfileRow = z.object({
  id: uuid,
  source: text,
  subject_kind: subjectKindEnum,
  subject_id: text,
  window_name: z.enum(BEHAVIORAL_WINDOWS),
  anomaly_score: intVal.min(0).max(100),
  ml_pattern_class: patternClassEnum,
  ml_confidence: z.number().min(0).max(1),
  autoencoder_error: z.number().min(0),
  epistemic_uncertainty: z.number().min(0).max(1).default(0),
  mahalanobis_distance: z.number().min(0).default(0),
  counterfactuals: jsonArray.default([]),
  feature_vector: jsonObject,
  top_attributions: jsonArray,
  baseline_deviations: jsonObject,
  model_version: text,
  event_count: intVal.min(0),
  computed_at: time,
});

export const behavioralProfileSchema = behavioralProfileRow.extend({
  subject_id: untrustedTextSchema,
});
export type BehavioralProfile = z.output<typeof behavioralProfileSchema>;

export function behavioralProfileFromRow(input: unknown): BehavioralProfile {
  const row = behavioralProfileRow.parse(input);
  return behavioralProfileSchema.parse({
    ...row,
    subject_id: untrusted(row.subject_id),
  });
}

// 10.2 behavioral_campaigns
const behavioralCampaignRow = z.object({
  id: uuid,
  campaign_key: text,
  source: text,
  pattern_class: patternClassEnum,
  severity: severityEnum,
  status: z.enum(BEHAVIORAL_CAMPAIGN_STATUSES),
  title: text,
  summary: text,
  confidence: z.number().min(0).max(1),
  shared_indicators: jsonObject,
  actor_keys: z.array(text),
  insight_count: intVal.min(0),
  first_seen_at: time,
  last_seen_at: time,
  updated_at: time,
});

export const behavioralCampaignSchema = behavioralCampaignRow.extend({
  title: untrustedTextSchema,
  summary: untrustedTextSchema,
  shared_indicators: untrustedTextSchema,
  actor_keys: untrustedTextSchema,
});
export type BehavioralCampaign = z.output<typeof behavioralCampaignSchema>;

export function behavioralCampaignFromRow(input: unknown): BehavioralCampaign {
  const row = behavioralCampaignRow.parse(input);
  return behavioralCampaignSchema.parse({
    ...row,
    title: untrusted(row.title),
    summary: untrusted(row.summary),
    shared_indicators: untrustedJson(row.shared_indicators),
    actor_keys: untrustedJson(row.actor_keys),
  });
}

// 10.3 behavioral_insights
const behavioralInsightRow = z.object({
  id: uuid,
  fingerprint: text,
  source: text,
  subject_kind: subjectKindEnum,
  subject_id: text,
  pattern_class: patternClassEnum,
  severity: severityEnum,
  status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
  anomaly_score: intVal.min(0).max(100),
  ml_confidence: z.number().min(0).max(1),
  autoencoder_error: z.number().min(0),
  epistemic_uncertainty: z.number().min(0).max(1).default(0),
  mahalanobis_distance: z.number().min(0).default(0),
  counterfactuals: jsonArray.default([]),
  markov_surprise: z.number().min(0).max(1),
  beaconing_score: z.number().min(0).max(1),
  kill_chain_stages: z.array(text),
  mitre_techniques: z.array(text),
  title: text,
  summary: text,
  feature_attributions: jsonArray,
  evidence: jsonObject,
  event_ids: z.array(sequence),
  model_version: text,
  case_id: uuid.nullable(),
  campaign_id: uuid.nullable(),
  first_seen_at: time,
  last_seen_at: time,
  reviewed_by_account_id: uuid.nullable(),
  reviewed_at: time.nullable(),
  review_note: text.nullable(),
  created_at: time,
  updated_at: time,
  reviewed_severity: severityEnum.nullable(),
});

export const behavioralInsightSchema = behavioralInsightRow.extend({
  subject_id: untrustedTextSchema,
  title: untrustedTextSchema,
  summary: untrustedTextSchema,
  evidence: untrustedTextSchema,
  review_note: untrustedTextSchema.nullable(),
});
export type BehavioralInsight = z.output<typeof behavioralInsightSchema>;

export function behavioralInsightFromRow(input: unknown): BehavioralInsight {
  const row = behavioralInsightRow.parse(input);
  return behavioralInsightSchema.parse({
    ...row,
    subject_id: untrusted(row.subject_id),
    title: untrusted(row.title),
    summary: untrusted(row.summary),
    evidence: untrustedJson(row.evidence),
    review_note: row.review_note === null ? null : untrusted(row.review_note),
  });
}

export const behavioralRecords = {
  behavioral_profiles: {
    row: behavioralProfileRow,
    schema: behavioralProfileSchema,
    fromRow: behavioralProfileFromRow,
    untrusted: ['subject_id'],
  },
  behavioral_campaigns: {
    row: behavioralCampaignRow,
    schema: behavioralCampaignSchema,
    fromRow: behavioralCampaignFromRow,
    untrusted: ['title', 'summary', 'shared_indicators', 'actor_keys'],
  },
  behavioral_insights: {
    row: behavioralInsightRow,
    schema: behavioralInsightSchema,
    fromRow: behavioralInsightFromRow,
    untrusted: ['subject_id', 'title', 'summary', 'evidence', 'review_note'],
  },
} as const;
