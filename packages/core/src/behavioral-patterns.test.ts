import { randomUUID } from 'node:crypto';
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  BEHAVIORAL_FEATURE_COUNT,
  BEHAVIORAL_FEATURE_NAMES,
  BEHAVIORAL_PATTERN_CLASSES,
  analyzeMarkovKillChain,
  analyzeSpectralBeaconing,
  analyzeSubjectBehavior,
  assessBehavioralAnomalyDeterministic,
  behavioralCampaignFromRow,
  behavioralCampaignSteps,
  behavioralInsightFromRow,
  behavioralProfileFromRow,
  behavioralRecords,
  computeCircadianDistance,
  computeCircularHourDistance,
  computeEwmaAcceleration,
  computeNormalizedEntropy,
  computePeerGroupCosineDistance,
  computeRobustMadZScore,
  correlateBehavioralCampaigns,
  deriveNetworkPrefix,
  detectBeaconingCadence,
  detectImpossibleTravel,
  extractBehavioralFeatures,
  type BehavioralEventInput,
} from './behavioral-patterns.js';

const BASE_TS = Date.UTC(2026, 4, 15, 14, 0, 0); // 14:00 UTC

/** Deterministic mulberry32 PRNG for reproducible Monte Carlo signal tests. */
function makeRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

describe('behavioral-patterns shared contract', () => {
  it('locks the exact 48 feature names in exact order and 16 pattern classes', () => {
    expect(BEHAVIORAL_FEATURE_COUNT).toBe(48);
    expect(BEHAVIORAL_FEATURE_NAMES).toEqual([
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
    ]);

    expect(BEHAVIORAL_PATTERN_CLASSES).toEqual([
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
    ]);
  });

  it('normalizes IPv4 /24 and IPv6 /48 prefixes cleanly without Node net dependency', () => {
    expect(deriveNetworkPrefix('192.0.2.7')).toBe('192.0.2.0/24');
    expect(deriveNetworkPrefix('198.51.100.254')).toBe('198.51.100.0/24');
    expect(deriveNetworkPrefix('2001:db8::1')).toBe('2001:db8::/48');
    expect(deriveNetworkPrefix('2001:0db8:0000:abcd::42')).toBe('2001:db8::/48');
    expect(deriveNetworkPrefix('2001:db8:abcd:1::1')).toBe('2001:db8:abcd::/48');
    expect(deriveNetworkPrefix('2001:db8::1%eth0')).toBeNull();
    expect(deriveNetworkPrefix('999.0.0.1')).toBeNull();
    expect(deriveNetworkPrefix('not-an-ip')).toBeNull();
    expect(deriveNetworkPrefix(null)).toBeNull();
  });
});

describe('circadian circular distance', () => {
  it('wraps around midnight properly so 23:00 and 01:00 are 2 hours apart, not 22', () => {
    expect(computeCircularHourDistance(23, 1)).toBeCloseTo(2 / 12, 6);
    expect(computeCircularHourDistance(1, 23)).toBeCloseTo(2 / 12, 6);
    expect(computeCircularHourDistance(0, 23)).toBeCloseTo(1 / 12, 6);
    expect(computeCircularHourDistance(12, 0)).toBeCloseTo(1, 6);
    expect(computeCircularHourDistance(14, 14)).toBe(0);

    // Night-shift actor active 22..02 UTC working at 01:00 -> 0 distance, at 23:00 -> 0, at 03:00 -> 1/12
    expect(computeCircadianDistance([23, 0, 1], [22, 23, 0, 1, 2])).toBe(0);
    expect(computeCircadianDistance([3], [22, 23, 0, 1, 2])).toBeCloseTo(1 / 12, 6);

    // Day-shift actor (09..17 UTC) suddenly active at 03:00 UTC -> 6h away = 0.5
    expect(computeCircadianDistance([3], [9, 10, 11, 12, 13, 14, 15, 16, 17])).toBeCloseTo(
      6 / 12,
      6
    );
    expect(computeCircadianDistance([15], [])).toBe(0);
    expect(computeCircadianDistance([], [9, 10])).toBe(0);
  });
});

describe('statistical MAD z-score and normalized Shannon entropy', () => {
  it('computes Iglewicz-Hoaglin MAD z-scores with safe zero-MAD fallback and clamping', () => {
    // 100 vs median 10, MAD 5 => (90) / (1.4826 * 5) = 12.1408
    expect(computeRobustMadZScore(100, 10, 5)).toBeCloseTo(90 / (1.4826 * 5), 4);
    // Clamped to [-5, 25]
    expect(computeRobustMadZScore(10_000, 10, 1)).toBe(25);
    expect(computeRobustMadZScore(0, 1000, 1)).toBe(-5);
    // Zero-MAD constant baseline still catches huge surge safely without NaN/Infinity
    expect(computeRobustMadZScore(5, 5, 0)).toBe(0);
    expect(computeRobustMadZScore(100, 5, 0)).toBeGreaterThan(5);
    expect(computeRobustMadZScore(Number.NaN, 5, 1)).toBe(0);
  });

  it('computes normalized Shannon entropy strictly in [0, 1]', () => {
    expect(computeNormalizedEntropy(new Map())).toBe(0);
    expect(computeNormalizedEntropy(new Map([['read', 50]]))).toBe(0);
    // 16 distinct targets hit once each -> maximum spray entropy = 1.0
    const spray = new Map(Array.from({ length: 16 }, (_, i) => [`t-${i}`, 1]));
    expect(computeNormalizedEntropy(spray)).toBeCloseTo(1, 6);
    // 100 events split across just 2 targets -> low entropy (~0.15)
    const concentrated = new Map([
      ['t-1', 50],
      ['t-2', 50],
    ]);
    expect(computeNormalizedEntropy(concentrated)).toBeLessThan(0.2);
  });
});

describe('beaconing and cadence analyzer', () => {
  it('detects regular machine beaconing and alternating periodic polling while rejecting human jitter', () => {
    // Steady 60-second machine beacon with tiny +/- 1s network jitter (12 beacons)
    const steadyBeacon = Array.from(
      { length: 12 },
      (_, i) => BASE_TS + i * 60_000 + (i % 2 === 0 ? 500 : -500)
    );
    const beaconResult = detectBeaconingCadence(steadyBeacon);
    expect(beaconResult.isBeaconing).toBe(true);
    expect(beaconResult.interArrivalCv).toBeLessThan(0.1);
    expect(beaconResult.beaconingRegularity).toBeGreaterThan(0.8);
    expect(beaconResult.dominantPeriodMs).toBeGreaterThanOrEqual(58_000);
    expect(beaconResult.dominantPeriodMs).toBeLessThanOrEqual(62_000);

    // Alternating 30s / 60s periodic poller -> high lag-2 autocorrelation!
    const alternating: number[] = [BASE_TS];
    for (let i = 0; i < 12; i += 1) {
      alternating.push(alternating.at(-1)! + (i % 2 === 0 ? 30_000 : 60_000));
    }
    const altResult = detectBeaconingCadence(alternating);
    expect(altResult.maxLagAutocorrelation).toBeGreaterThan(0.75);
    expect(altResult.beaconingRegularity).toBeGreaterThan(0.5);

    // Irregular human clicks with bursty gaps
    const humanDeltas = [2_000, 5_000, 180_000, 4_000, 420_000, 9_000, 1_500, 900_000, 12_000];
    const humanTimestamps: number[] = [BASE_TS];
    for (const dt of humanDeltas) humanTimestamps.push(humanTimestamps.at(-1)! + dt);
    const humanResult = detectBeaconingCadence(humanTimestamps);
    expect(humanResult.isBeaconing).toBe(false);
    expect(humanResult.interArrivalCv).toBeGreaterThan(1.0);
    expect(humanResult.beaconingRegularity).toBeLessThan(0.25);

    // Sub-second simultaneous burst: high Fano burstiness, NOT periodic beaconing
    const burst = Array.from({ length: 15 }, (_, i) => BASE_TS + i * 20);
    const burstResult = detectBeaconingCadence(burst);
    expect(burstResult.isBeaconing).toBe(false);
    expect(burstResult.burstinessFano).toBeGreaterThan(5);

    // Fewer than 3 samples returns safe neutral defaults
    const tiny = detectBeaconingCadence([BASE_TS, BASE_TS + 10_000]);
    expect(tiny.isBeaconing).toBe(false);
    expect(tiny.interArrivalCv).toBe(1);
    expect(tiny.beaconingRegularity).toBe(0);
  });
});

describe('spectral DFT/FFT beaconing analyzer', () => {
  it('scores periodic C2 beacons with +/-15% random jitter > 0.6 and recovers the approximate period', () => {
    // 1) Clock-aligned 60-second C2 beacon with +/-15% random jitter across 5 deterministic seeds.
    for (const seed of [101, 202, 303, 404, 505]) {
      const rand = makeRng(seed);
      const periodSec = 60;
      const timestamps = Array.from({ length: 28 }, (_, i) => {
        const jitterMs = (rand() * 2 - 1) * 0.15 * periodSec * 1000;
        return BASE_TS + i * periodSec * 1000 + jitterMs;
      });
      const res = analyzeSpectralBeaconing(timestamps);
      expect(res.fft_beaconing_power, `clock-jitter seed ${seed}`).toBeGreaterThan(0.6);
      expect(res.is_periodic, `clock-jitter seed ${seed}`).toBe(true);
      expect(res.spectral_snr).toBeGreaterThan(5);
      expect(res.dominant_period_seconds).not.toBeNull();
      expect(res.dominant_period_seconds!).toBeGreaterThanOrEqual(periodSec * 0.85);
      expect(res.dominant_period_seconds!).toBeLessThanOrEqual(periodSec * 1.15);
      expect(res.inter_arrival_entropy).toBeLessThan(0.35);
      expect(res.bin_count).toBeLessThanOrEqual(256);
      expect(res.frequency_bin_count).toBeLessThanOrEqual(128);
    }

    // 2) Cumulative sleep-jitter 300-second C2 beacon (+/-15% per-sleep jitter).
    for (const seed of [701, 802, 903]) {
      const rand = makeRng(seed);
      const periodSec = 300;
      const timestamps: number[] = [BASE_TS];
      for (let i = 1; i < 32; i += 1) {
        const deltaMs = periodSec * 1000 * (1 + (rand() * 2 - 1) * 0.15);
        timestamps.push(timestamps.at(-1)! + deltaMs);
      }
      const res = analyzeSpectralBeaconing(timestamps);
      expect(res.fft_beaconing_power, `sleep-jitter seed ${seed}`).toBeGreaterThan(0.6);
      expect(res.is_periodic, `sleep-jitter seed ${seed}`).toBe(true);
      expect(res.dominant_period_seconds).not.toBeNull();
      expect(res.dominant_period_seconds!).toBeGreaterThanOrEqual(periodSec * 0.8);
      expect(res.dominant_period_seconds!).toBeLessThanOrEqual(periodSec * 1.2);
    }

    // 3) High-count beacon trace (200 beacons at 30s +/-15% jitter) respects Nyquist anti-aliasing.
    const randHigh = makeRng(1337);
    const longBeacon = Array.from(
      { length: 200 },
      (_, i) => BASE_TS + i * 30_000 + (randHigh() * 2 - 1) * 4_500
    );
    const longRes = analyzeSpectralBeaconing(longBeacon);
    expect(longRes.fft_beaconing_power).toBeGreaterThan(0.6);
    expect(longRes.dominant_period_seconds).not.toBeNull();
    expect(longRes.dominant_period_seconds!).toBeGreaterThanOrEqual(25);
    expect(longRes.dominant_period_seconds!).toBeLessThanOrEqual(35);
  });

  it('scores human Poisson and bursty click traffic low (< 0.35) with higher gap entropy', () => {
    // 1) Homogeneous Poisson arrivals (exponentially distributed inter-arrival gaps).
    for (const seed of [11, 22, 33, 44, 55]) {
      const rand = makeRng(seed);
      const timestamps: number[] = [BASE_TS];
      const meanGapMs = 75_000;
      for (let i = 1; i < 36; i += 1) {
        const u = Math.max(1e-6, rand());
        const dt = -Math.log(u) * meanGapMs;
        timestamps.push(timestamps.at(-1)! + dt);
      }
      const res = analyzeSpectralBeaconing(timestamps);
      expect(res.fft_beaconing_power, `poisson seed ${seed}`).toBeLessThan(0.35);
      expect(res.is_periodic, `poisson seed ${seed}`).toBe(false);
      expect(res.dominant_period_seconds).toBeNull();
      expect(res.inter_arrival_entropy).toBeGreaterThan(0.4);
    }

    // 2) Bursty human session (clusters of fast clicks separated by irregular idle gaps).
    const burstGaps = [
      1_200, 3_400, 1_800, 4_100, 2_500, 1_600, 480_000, 2_100, 5_600, 1_900, 3_200, 960_000, 1_400,
      2_900, 4_700, 1_100, 3_800, 180_000, 6_200, 2_300,
    ];
    const burstTs: number[] = [BASE_TS];
    for (const dt of burstGaps) burstTs.push(burstTs.at(-1)! + dt);
    const burstRes = analyzeSpectralBeaconing(burstTs);
    expect(burstRes.fft_beaconing_power).toBeLessThan(0.35);
    expect(burstRes.is_periodic).toBe(false);
    expect(burstRes.dominant_period_seconds).toBeNull();

    // 3) Insufficient samples return exact neutral defaults (inter_arrival_entropy = 0.5).
    const tiny = analyzeSpectralBeaconing([BASE_TS, BASE_TS + 15_000]);
    expect(tiny.fft_beaconing_power).toBe(0);
    expect(tiny.inter_arrival_entropy).toBe(0.5);
    expect(tiny.dominant_period_seconds).toBeNull();
    expect(tiny.is_periodic).toBe(false);
  });
});

describe('EWMA velocity acceleration and peer-group cosine distance', () => {
  it('detects ramping exfiltration acceleration vs steady cadence and cooldown deceleration', () => {
    const windowStartMs = BASE_TS;
    const windowEndMs = BASE_TS + 12 * 300_000; // 12 five-minute buckets (1 hour)

    // Constant steady rate (3 events per 5-minute bucket) -> 0 acceleration
    const steady: number[] = [];
    for (let b = 0; b < 12; b += 1) {
      for (let k = 0; k < 3; k += 1) {
        steady.push(windowStartMs + b * 300_000 + k * 60_000 + 10_000);
      }
    }
    expect(computeEwmaAcceleration(steady, { windowStartMs, windowEndMs })).toBeCloseTo(0, 4);

    // Ramping exfiltration (1,1,1,2,2,3,5,8,12,18,25,35 per bucket) -> strong positive acceleration
    const rampCounts = [1, 1, 1, 2, 2, 3, 5, 8, 12, 18, 25, 35];
    const ramp: number[] = [];
    for (let b = 0; b < rampCounts.length; b += 1) {
      const count = rampCounts[b]!;
      for (let k = 0; k < count; k += 1) {
        ramp.push(windowStartMs + b * 300_000 + Math.floor((k / count) * 280_000) + 1_000);
      }
    }
    const rampAccel = computeEwmaAcceleration(ramp, { windowStartMs, windowEndMs });
    expect(rampAccel).toBeGreaterThan(3);
    expect(rampAccel).toBeLessThanOrEqual(20);

    // Decelerating / cooldown activity -> negative acceleration clamped >= -5
    const coolCounts = [20, 18, 14, 10, 6, 3, 1, 1, 0, 0, 0, 0];
    const cool: number[] = [];
    for (let b = 0; b < coolCounts.length; b += 1) {
      const count = coolCounts[b]!;
      for (let k = 0; k < count; k += 1) {
        cool.push(windowStartMs + b * 300_000 + Math.floor((k / count) * 280_000) + 1_000);
      }
    }
    const coolAccel = computeEwmaAcceleration(cool, { windowStartMs, windowEndMs });
    expect(coolAccel).toBeLessThan(-1);
    expect(coolAccel).toBeGreaterThanOrEqual(-5);

    // Insufficient samples return 0 safely
    expect(computeEwmaAcceleration([BASE_TS, BASE_TS + 60_000])).toBe(0);
  });

  it('computes peer-group cosine distance in [0, 1] with safe fallback 0 when centroid is absent', () => {
    const peerCentroid = { read: 0.85, sign_in: 0.1, session_refreshed: 0.05 };

    // Identical proportional distribution -> 0 distance
    expect(
      computePeerGroupCosineDistance(
        new Map([
          ['read', 85],
          ['sign_in', 10],
          ['session_refreshed', 5],
        ]),
        peerCentroid
      )
    ).toBeCloseTo(0, 6);

    // Low-volume compromised user executing completely foreign actions -> distance 1.0
    expect(
      computePeerGroupCosineDistance(
        { iam_policy_changed: 2, catalog_rls_disabled: 1 },
        peerCentroid
      )
    ).toBe(1);

    // Partially overlapping distribution -> strictly in (0, 1)
    const partial = computePeerGroupCosineDistance({ read: 3, export: 3 }, peerCentroid);
    expect(partial).toBeGreaterThan(0.2);
    expect(partial).toBeLessThan(0.8);

    // Absent / empty peer centroid -> safe fallback 0
    expect(computePeerGroupCosineDistance({ export: 5 }, null)).toBe(0);
    expect(computePeerGroupCosineDistance({ export: 5 }, undefined)).toBe(0);
    expect(computePeerGroupCosineDistance({ export: 5 }, {})).toBe(0);
    expect(computePeerGroupCosineDistance({}, peerCentroid)).toBe(0);
  });
});

describe('Markov transition surprise and MITRE ATT&CK kill-chain detector', () => {
  it('keeps benign routine sessions near zero kill-chain depth and low transition surprise', () => {
    const benign: BehavioralEventInput[] = [
      { at: BASE_TS, action: 'sign_in', outcome: 'success' },
      { at: BASE_TS + 10_000, action: 'read', outcome: 'success' },
      { at: BASE_TS + 30_000, action: 'read', outcome: 'success' },
      { at: BASE_TS + 60_000, action: 'session_refreshed', outcome: 'success' },
      { at: BASE_TS + 90_000, action: 'sign_out', outcome: 'success' },
    ];
    const res = analyzeMarkovKillChain(benign);
    expect(res.killChainDepth).toBe(0);
    expect(res.matchedStages).toEqual([]);
    expect(res.markovTransitionSurprise).toBeLessThan(0.2);
    expect(res.mitreTechniques).toEqual([]);
  });

  it('detects full 6-stage ordered kill chains with MITRE technique mappings and high surprise', () => {
    const attack: BehavioralEventInput[] = [
      { at: BASE_TS, action: 'sign_in_failed', outcome: 'failure' },
      { at: BASE_TS + 5_000, action: 'sign_in_failed', outcome: 'failure' },
      { at: BASE_TS + 10_000, action: 'sign_in_failed', outcome: 'failure' },
      { at: BASE_TS + 20_000, action: 'sign_in', outcome: 'success' },
      { at: BASE_TS + 60_000, action: 'role_change', outcome: 'success' },
      { at: BASE_TS + 120_000, action: 'key_created', outcome: 'success' },
      { at: BASE_TS + 180_000, action: 'catalog_rls_disabled', outcome: 'success' },
      { at: BASE_TS + 240_000, action: 'export', outcome: 'success' },
    ];
    const res = analyzeMarkovKillChain(attack);
    expect(res.matchedStageCount).toBe(6);
    expect(res.killChainDepth).toBe(1);
    expect(res.matchedStages).toEqual([
      'recon_probing',
      'initial_access',
      'privilege_escalation',
      'persistence',
      'defense_evasion',
      'collection_exfiltration_impact',
    ]);
    expect(res.markovTransitionSurprise).toBeGreaterThan(0.75);
    expect(res.mitreTechniques).toEqual(
      expect.arrayContaining(['T1110.003', 'T1078', 'T1098', 'T1098.001', 'T1562', 'T1567'])
    );
    expect(res.explanations.length).toBeGreaterThan(0);
  });

  it('also recognizes defense evasion preceding persistence installation', () => {
    const chain: BehavioralEventInput[] = [
      { at: BASE_TS, action: 'sign_in', outcome: 'success' },
      { at: BASE_TS + 30_000, action: 'iam_policy_changed', outcome: 'success' },
      { at: BASE_TS + 60_000, action: 'idp_mfa_bypassed', outcome: 'success' },
      { at: BASE_TS + 90_000, action: 'cron_job_changed', outcome: 'success' },
      { at: BASE_TS + 120_000, action: 'bulk_read', outcome: 'success' },
    ];
    const res = analyzeMarkovKillChain(chain);
    expect(res.matchedStageCount).toBe(5);
    expect(res.killChainDepth).toBeCloseTo(5 / 6, 4);
    expect(res.mitreTechniques).toEqual(
      expect.arrayContaining(['T1098', 'T1562', 'T1053.003', 'T1530'])
    );
  });
});

describe('impossible travel detector', () => {
  it('dampens benign single-hop VPN transition with identical User-Agent and no sensitive action', () => {
    const vpnHop: BehavioralEventInput[] = [
      {
        at: BASE_TS,
        action: 'sign_in',
        country: 'US',
        asn: 15169,
        user_agent: 'NorthwindBrowser/12.0',
      },
      {
        at: BASE_TS + 10 * 60_000,
        action: 'read',
        country: 'CA',
        asn: 15169,
        user_agent: 'NorthwindBrowser/12.0',
      },
    ];
    const res = detectImpossibleTravel(vpnHop);
    expect(res.vpnMitigated).toBe(true);
    expect(res.score).toBeLessThan(0.3);
  });

  it('scores high-velocity intercontinental jump with UA/ASN shift and sensitive action high', () => {
    const hijack: BehavioralEventInput[] = [
      {
        at: BASE_TS,
        action: 'sign_in',
        country: 'US',
        asn: 7018,
        user_agent: 'Mozilla/5.0 Mac',
      },
      {
        at: BASE_TS + 5 * 60_000,
        action: 'export',
        country: 'JP',
        asn: 45102,
        user_agent: 'python-requests/2.31',
        address_lists: ['tor_exit'],
      },
      {
        at: BASE_TS + 12 * 60_000,
        action: 'role_change',
        country: 'DE',
        asn: 24940,
        user_agent: 'curl/8.4.0',
      },
    ];
    const res = detectImpossibleTravel(hijack);
    expect(res.vpnMitigated).toBe(false);
    expect(res.sensitiveActionAfterJump).toBe(true);
    expect(res.distinctCountries).toBe(3);
    expect(res.maxSpeedKmh).toBeGreaterThan(50_000);
    expect(res.score).toBeGreaterThan(0.85);
  });

  it('detects destination-side follow-on sensitive actions after arrival and disables VPN dampening', () => {
    // Arrival in CA is a benign read with identical UA/ASN, followed by a sensitive
    // action in CA (same country as arrival). Must set sensitiveActionAfterJump and
    // disable single-hop VPN dampening.
    const followOnExport: BehavioralEventInput[] = [
      {
        at: BASE_TS,
        action: 'sign_in',
        country: 'US',
        asn: 15169,
        user_agent: 'NorthwindBrowser/12.0',
      },
      {
        at: BASE_TS + 10 * 60_000,
        action: 'read',
        country: 'CA',
        asn: 15169,
        user_agent: 'NorthwindBrowser/12.0',
      },
      {
        at: BASE_TS + 12 * 60_000,
        action: 'export',
        country: 'CA',
        asn: 15169,
        user_agent: 'NorthwindBrowser/12.0',
      },
    ];
    const res = detectImpossibleTravel(followOnExport);
    expect(res.sensitiveActionAfterJump).toBe(true);
    expect(res.vpnMitigated).toBe(false);
    expect(res.transitions).toHaveLength(1);
    expect(res.transitions[0]?.sensitiveFollowOn).toBe(true);
    expect(res.score).toBeGreaterThan(0.5);

    // Pre-jump sensitive action in the origin country MUST NOT trigger post-jump sensitivity.
    const preJumpOnly: BehavioralEventInput[] = [
      {
        at: BASE_TS,
        action: 'export',
        country: 'US',
        asn: 15169,
        user_agent: 'NorthwindBrowser/12.0',
      },
      {
        at: BASE_TS + 2 * 60_000,
        action: 'read',
        country: 'US',
        asn: 15169,
        user_agent: 'NorthwindBrowser/12.0',
      },
      {
        at: BASE_TS + 10 * 60_000,
        action: 'read',
        country: 'CA',
        asn: 15169,
        user_agent: 'NorthwindBrowser/12.0',
      },
    ];
    const preRes = detectImpossibleTravel(preJumpOnly);
    expect(preRes.sensitiveActionAfterJump).toBe(false);
    expect(preRes.vpnMitigated).toBe(true);
    expect(preRes.score).toBeLessThan(0.3);
  });
});

describe('cross-actor behavioral campaign correlator', () => {
  it('clusters synchronized multi-actor anomalies sharing network or ASN+UA inside one source only', () => {
    const campaigns = correlateBehavioralCampaigns([
      {
        source: 'northwind-app',
        subject_kind: 'user',
        subject_id: 'alice',
        anomaly_score: 82,
        pattern_class: 'credential_stuffing_spray',
        first_seen_at: new Date(BASE_TS),
        last_seen_at: new Date(BASE_TS + 10 * 60_000),
        networks: ['198.51.100.0/24'],
        asns: [64512],
        user_agents: ['spray-cli/1.0'],
        targets: ['vault:ledger-1', 'vault:ledger-2'],
        countries: ['DE'],
      },
      {
        source: 'northwind-app',
        subject_kind: 'user',
        subject_id: 'bob',
        anomaly_score: 76,
        pattern_class: 'credential_stuffing_spray',
        first_seen_at: new Date(BASE_TS + 5 * 60_000),
        last_seen_at: new Date(BASE_TS + 20 * 60_000),
        networks: ['198.51.100.0/24'],
        asns: [64512],
        user_agents: ['spray-cli/1.0'],
        targets: ['vault:ledger-1', 'vault:ledger-2'],
        countries: ['DE'],
      },
      // Separate source sharing same network MUST NEVER mix with northwind-app
      {
        source: 'acme-staging',
        subject_kind: 'user',
        subject_id: 'carol',
        anomaly_score: 90,
        pattern_class: 'credential_stuffing_spray',
        first_seen_at: new Date(BASE_TS),
        last_seen_at: new Date(BASE_TS + 15 * 60_000),
        networks: ['198.51.100.0/24'],
        asns: [64512],
        user_agents: ['spray-cli/1.0'],
      },
      // Unrelated actor far outside overlap window
      {
        source: 'northwind-app',
        subject_kind: 'user',
        subject_id: 'dave',
        anomaly_score: 70,
        pattern_class: 'credential_stuffing_spray',
        first_seen_at: new Date(BASE_TS + 48 * 3_600_000),
        last_seen_at: new Date(BASE_TS + 49 * 3_600_000),
        networks: ['198.51.100.0/24'],
      },
    ]);

    expect(campaigns).toHaveLength(1);
    const camp = campaigns[0]!;
    expect(camp.source).toBe('northwind-app');
    expect(camp.pattern_class).toBe('credential_stuffing_spray');
    expect(camp.actor_keys).toEqual(['user:alice', 'user:bob']);
    expect(camp.shared_indicators.networks).toEqual(['198.51.100.0/24']);
    expect(camp.shared_indicators.asn_user_agents).toEqual(['AS64512|spray-cli/1.0']);
    expect(camp.shared_indicators.targets).toEqual(['vault:ledger-1', 'vault:ledger-2']);
    expect(camp.severity).toBe('high');
    expect(camp.confidence).toBeGreaterThan(0.6);
    expect(camp.per_actor_signal['user:alice']).toBeGreaterThan(0.7);
    expect(camp.per_actor_signal['user:bob']).toBeGreaterThan(0.7);
    expect(camp.campaign_key).toMatch(/^camp_northwind-app_2026-05-15_[0-9a-f]{16}$/);

    // Deterministic repeatability
    const again = correlateBehavioralCampaigns([
      {
        source: 'northwind-app',
        subject_kind: 'user',
        subject_id: 'bob',
        anomaly_score: 76,
        pattern_class: 'credential_stuffing_spray',
        first_seen_at: new Date(BASE_TS + 5 * 60_000),
        last_seen_at: new Date(BASE_TS + 20 * 60_000),
        networks: ['198.51.100.0/24'],
        asns: [64512],
        user_agents: ['spray-cli/1.0'],
        targets: ['vault:ledger-1', 'vault:ledger-2'],
        countries: ['DE'],
      },
      {
        source: 'northwind-app',
        subject_kind: 'user',
        subject_id: 'alice',
        anomaly_score: 82,
        pattern_class: 'credential_stuffing_spray',
        first_seen_at: new Date(BASE_TS),
        last_seen_at: new Date(BASE_TS + 10 * 60_000),
        networks: ['198.51.100.0/24'],
        asns: [64512],
        user_agents: ['spray-cli/1.0'],
        targets: ['vault:ledger-1', 'vault:ledger-2'],
        countries: ['DE'],
      },
    ]);
    expect(again[0]?.campaign_key).toBe(camp.campaign_key);
  });

  it('enforces minLeadAnomalyScore strictly even for non-benign pattern classes', () => {
    const lowScoreActors = [
      {
        source: 'northwind-app',
        subject_kind: 'user' as const,
        subject_id: 'alice',
        anomaly_score: 20,
        pattern_class: 'credential_stuffing_spray' as const,
        first_seen_at: new Date(BASE_TS),
        last_seen_at: new Date(BASE_TS + 5 * 60_000),
        networks: ['198.51.100.0/24'],
      },
      {
        source: 'northwind-app',
        subject_kind: 'user' as const,
        subject_id: 'bob',
        anomaly_score: 34,
        pattern_class: 'credential_stuffing_spray' as const,
        first_seen_at: new Date(BASE_TS + 2 * 60_000),
        last_seen_at: new Date(BASE_TS + 8 * 60_000),
        networks: ['198.51.100.0/24'],
      },
    ];
    // Default minLeadAnomalyScore is 35: both actors are below threshold -> rejected.
    expect(correlateBehavioralCampaigns(lowScoreActors)).toEqual([]);
    // Custom higher minLeadAnomalyScore also enforced strictly.
    expect(
      correlateBehavioralCampaigns(
        lowScoreActors.map((a) => ({ ...a, anomaly_score: 45 })),
        { minLeadAnomalyScore: 50 }
      )
    ).toEqual([]);
    // Meeting threshold admits the campaign.
    expect(
      correlateBehavioralCampaigns(
        [lowScoreActors[0]!, { ...lowScoreActors[1]!, anomaly_score: 50 }],
        { minLeadAnomalyScore: 50 }
      )
    ).toHaveLength(1);
  });

  it('assigns distinct campaign_key values to separate clusters sharing source, class, UTC day, and indicators', () => {
    const dayStart = Date.UTC(2026, 4, 15, 1, 0, 0); // 01:00 UTC
    const laterSameDay = Date.UTC(2026, 4, 15, 14, 0, 0); // 14:00 UTC (> 4h gap -> separate cluster)
    const campaigns = correlateBehavioralCampaigns([
      {
        source: 'northwind-app',
        subject_kind: 'user',
        subject_id: 'alice',
        anomaly_score: 80,
        pattern_class: 'credential_stuffing_spray',
        first_seen_at: new Date(dayStart),
        last_seen_at: new Date(dayStart + 15 * 60_000),
        networks: ['198.51.100.0/24'],
        asns: [64512],
        user_agents: ['spray-cli/1.0'],
        targets: ['vault:ledger-1'],
      },
      {
        source: 'northwind-app',
        subject_kind: 'user',
        subject_id: 'bob',
        anomaly_score: 78,
        pattern_class: 'credential_stuffing_spray',
        first_seen_at: new Date(dayStart + 5 * 60_000),
        last_seen_at: new Date(dayStart + 20 * 60_000),
        networks: ['198.51.100.0/24'],
        asns: [64512],
        user_agents: ['spray-cli/1.0'],
        targets: ['vault:ledger-1'],
      },
      {
        source: 'northwind-app',
        subject_kind: 'user',
        subject_id: 'carol',
        anomaly_score: 81,
        pattern_class: 'credential_stuffing_spray',
        first_seen_at: new Date(laterSameDay),
        last_seen_at: new Date(laterSameDay + 15 * 60_000),
        networks: ['198.51.100.0/24'],
        asns: [64512],
        user_agents: ['spray-cli/1.0'],
        targets: ['vault:ledger-1'],
      },
      {
        source: 'northwind-app',
        subject_kind: 'user',
        subject_id: 'dave',
        anomaly_score: 79,
        pattern_class: 'credential_stuffing_spray',
        first_seen_at: new Date(laterSameDay + 5 * 60_000),
        last_seen_at: new Date(laterSameDay + 20 * 60_000),
        networks: ['198.51.100.0/24'],
        asns: [64512],
        user_agents: ['spray-cli/1.0'],
        targets: ['vault:ledger-1'],
      },
    ]);
    expect(campaigns).toHaveLength(2);
    expect(new Set(campaigns.map((c) => c.campaign_key)).size).toBe(2);
  });

  it('scores each actor by its own links when a cluster is not fully connected', () => {
    // alice and bob share a network, bob and carol share a browser on one operator, and alice and
    // carol share nothing, so only bob has two links.
    const base = {
      source: 'northwind-app',
      subject_kind: 'user' as const,
      anomaly_score: 80,
      pattern_class: 'credential_stuffing_spray' as const,
      first_seen_at: new Date(BASE_TS),
      last_seen_at: new Date(BASE_TS),
    };
    const browser = { asns: [64512], user_agents: ['spray-cli/1.0'] };
    const [camp] = correlateBehavioralCampaigns([
      { ...base, subject_id: 'alice', networks: ['198.51.100.0/24'] },
      { ...base, subject_id: 'bob', networks: ['198.51.100.0/24'], ...browser },
      { ...base, subject_id: 'carol', ...browser },
    ]);
    expect(camp?.per_actor_signal).toEqual({
      'user:alice': 0.5,
      'user:bob': 0.58,
      'user:carol': 0.35,
    });
    // Mean link 0.425 * 0.65, plus 0.12 for two more actors, plus 0.12 for the peak score.
    expect(camp?.confidence).toBeCloseTo(0.5163, 3);
  });

  describe('with accounts used from thousands of browsers and network operators', () => {
    const sprayed = (subject_id: string, asns: number, browsers: number) => ({
      source: 'northwind-app',
      subject_kind: 'user' as const,
      subject_id,
      anomaly_score: 90,
      pattern_class: 'credential_stuffing_spray' as const,
      first_seen_at: new Date(BASE_TS),
      last_seen_at: new Date(BASE_TS),
      asns: Array.from({ length: asns }, (_, i) => 64512 + i),
      user_agents: Array.from({ length: browsers }, (_, i) => `spray-cli/${i}`),
    });

    it('names only the browser and operator that two accounts share', () => {
      const campaigns = correlateBehavioralCampaigns([
        sprayed('alice', 4200, 4000),
        sprayed('bob', 1, 1),
      ]);
      expect(campaigns).toHaveLength(1);
      expect(campaigns[0]?.shared_indicators.asn_user_agents).toEqual(['AS64512|spray-cli/0']);
    });

    it('lists at most 10,000 of the pairs they share', () => {
      const [camp] = correlateBehavioralCampaigns([
        sprayed('alice', 50, 1000),
        sprayed('bob', 50, 1000),
      ]);
      expect(camp?.shared_indicators.asn_user_agents).toHaveLength(10_000);
    });
  });

  describe('with thousands of actors on one browser and network operator', () => {
    const actors = (count: number) =>
      Array.from({ length: count }, (_, i) => ({
        source: 'northwind-app',
        subject_kind: 'user' as const,
        subject_id: `user-${i}`,
        anomaly_score: i === 0 ? 60 : 10,
        pattern_class:
          i === 0 ? ('credential_stuffing_spray' as const) : ('benign_routine' as const),
        first_seen_at: new Date(BASE_TS),
        last_seen_at: new Date(BASE_TS),
        asns: [64512],
        user_agents: ['Mozilla/5.0 Chrome/140'],
      }));

    it('returns one campaign for 6,000 actors', () => {
      const campaigns = correlateBehavioralCampaigns(actors(6000));
      expect(campaigns).toHaveLength(1);
      expect(campaigns[0]?.actor_keys).toHaveLength(6000);
      expect(campaigns[0]?.per_actor_signal['user:user-5999']).toBe(0.6);
    });

    it('hands control back after each actor and ends with the same campaigns', () => {
      const steps = behavioralCampaignSteps(actors(200));
      let handedBack = 0;
      let step = steps.next();
      while (step.done !== true) {
        handedBack += 1;
        step = steps.next();
      }
      expect(handedBack).toBeGreaterThanOrEqual(200);
      expect(step.value).toEqual(correlateBehavioralCampaigns(actors(200)));
    });
  });
});

describe('extractBehavioralFeatures end-to-end and property invariants', () => {
  it('extracts exact 48-element vector with legacy baseline stats and detects off-hours exfil spike', () => {
    const offHoursBase = Date.UTC(2026, 4, 15, 2, 0, 0); // 02:00 UTC
    const events: BehavioralEventInput[] = [
      {
        at: offHoursBase,
        action: 'sign_in',
        outcome: 'success',
        actor_kind: 'admin',
        actor_id: 'northwind-admin',
        country: 'DE',
        asn: 24940,
        ip: '198.51.100.12',
        user_agent: 'custom-exporter/2.1',
        address_lists: ['tor_exit'],
      },
      {
        at: offHoursBase + 60_000,
        action: 'role_change',
        outcome: 'success',
        actor_kind: 'admin',
        actor_id: 'northwind-admin',
        target_kind: 'role',
        target_id: 'billing-admin',
        country: 'DE',
        asn: 24940,
        ip: '198.51.100.12',
        user_agent: 'custom-exporter/2.1',
      },
      ...Array.from({ length: 8 }, (_, i) => ({
        at: offHoursBase + (i + 2) * 60_000,
        action: i % 2 === 0 ? 'bulk_read' : 'export',
        outcome: 'success',
        actor_kind: 'admin',
        actor_id: 'northwind-admin',
        target_kind: 'table',
        target_id: `ledger-${i}`,
        country: 'DE',
        asn: 24940,
        ip: '198.51.100.12',
        user_agent: 'custom-exporter/2.1',
      })),
    ];

    const extracted = extractBehavioralFeatures({
      source: 'northwind-prod',
      subject_kind: 'user',
      subject_id: 'northwind-admin',
      window_name: '24h',
      window_start_ms: offHoursBase,
      window_end_ms: offHoursBase + 3_600_000,
      is_team_admin: true,
      events,
      baseline: {
        active_days: 30,
        events: 720, // ~1 event/hr average
        enough_history: true,
        countries: ['US'],
        network_numbers: [7018],
        networks: 1,
        usual_hours_utc: [13, 14, 15, 16, 17, 18, 19, 20],
        busiest_day: { read: 28 },
      },
      peer: { peer_median_events_per_hour: 1.5 },
      cross_actor: { shared_indicator_signal: 0.7 },
    });

    expect(extracted.vector).toHaveLength(48);
    expect(extracted.features.has_baseline_history).toBe(1);
    expect(extracted.features.baseline_velocity_ratio).toBeCloseTo(10, 2);
    expect(extracted.features.baseline_mad_zscore).toBeGreaterThan(3);
    expect(extracted.features.peer_velocity_ratio).toBeCloseTo(10 / 1.5, 2);
    expect(extracted.features.novel_country_ratio).toBe(1);
    expect(extracted.features.novel_asn_ratio).toBe(1);
    expect(extracted.features.threat_list_hit_ratio).toBeCloseTo(0.1, 4);
    expect(extracted.features.circadian_anomaly_score).toBeGreaterThan(0.4);
    expect(extracted.features.off_hours_ratio).toBe(1);
    expect(extracted.features.exfil_action_ratio).toBeCloseTo(0.8, 4);
    expect(extracted.features.is_privileged_actor).toBe(1);
    expect(extracted.features.cross_actor_campaign_signal).toBe(0.7);
    expect(extracted.diagnostics.length).toBeGreaterThan(3);

    const deterministic = assessBehavioralAnomalyDeterministic(extracted);
    expect(deterministic.anomaly_score).toBeGreaterThanOrEqual(70);
    expect(['high', 'critical']).toContain(deterministic.severity);
  });

  it('enriches features 36..47 via optional crossLayer signals and surfaces spectral and peer diagnostics', () => {
    const rand = makeRng(4242);
    const beaconEvents: BehavioralEventInput[] = Array.from({ length: 24 }, (_, i) => ({
      at: BASE_TS + i * 60_000 + (rand() * 2 - 1) * 5_000,
      action: i === 0 ? 'k8s_rbac_changed' : 'export',
      outcome: 'success',
      actor_kind: 'user',
      actor_id: 'acme-compromised-ops',
      target_kind: 'storage_bucket',
      target_id: 'northwind-vault',
      user_agent: i % 2 === 0 ? 'curl/8.5' : 'python-httpx/0.27',
    }));

    const analysis = analyzeSubjectBehavior({
      source: 'northwind-prod',
      subject_kind: 'user',
      subject_id: 'acme-compromised-ops',
      events: beaconEvents,
      crossLayer: {
        wafBlockCount: 10,
        wafPostBlockSuccessCount: 4,
        edrAlertCount: 5,
        edrHasPrivOrEscape: true,
        siemTotalCount: 20,
        siemIocHitCount: 4,
        siemK8sOrCloudAdminCount: 6,
        sessionFingerprintTransitions: 12,
        sessionTotalEvents: 24,
        crownJewelTargetCount: 3,
        totalTargetCount: 4,
        peerActionCentroid: { read: 0.9, sign_in: 0.1 },
        anomalousDaysInWindow: 5,
        windowDays: 7,
      },
    });

    const f = analysis.extracted.features;
    expect(analysis.extracted.vector).toHaveLength(48);
    expect(f.fft_beaconing_power).toBeGreaterThan(0.6);
    expect(f.inter_arrival_entropy).toBeLessThan(0.35);
    expect(f.session_ja3_ua_drift).toBeCloseTo(12 / 23, 3);
    expect(f.waf_block_to_bypass_ratio).toBeCloseTo(0.4, 4);
    expect(f.edr_runtime_alert_density).toBeGreaterThan(2);
    expect(f.edr_priv_or_escape_signal).toBe(1);
    expect(f.siem_ioc_hit_ratio).toBeCloseTo(0.2, 4);
    expect(f.siem_k8s_or_cloud_admin_ratio).toBeCloseTo(0.3, 4);
    expect(f.target_sensitivity_weighted_ratio).toBeCloseTo(0.75, 4);
    expect(f.peer_group_cosine_distance).toBe(1);
    expect(f.dwell_time_persistence_score).toBeCloseTo(5 / 7, 4);

    expect(analysis.extracted.baselineDeviations.dominant_period_seconds).not.toBeNull();
    expect(analysis.extracted.baselineDeviations.spectral_snr).toBeGreaterThan(5);
    expect(analysis.extracted.baselineDeviations.peer_group_cosine_distance).toBe(1);
    expect(analysis.assessment.pattern_class).toBe('container_runtime_escape');
    expect(analysis.assessment.severity).toBe('critical');
    expect(analysis.summary).toContain('spectral period=');
    expect(analysis.summary).toContain('peer_distance=1');
    expect(analysis.extracted.diagnostics.some((d) => d.includes('dominant_period_seconds='))).toBe(
      true
    );
    expect(
      analysis.extracted.diagnostics.some((d) => d.includes('peer_group_cosine_distance='))
    ).toBe(true);

    // WAF evasion & origin probe deterministic classification
    const wafProbe = analyzeSubjectBehavior({
      source: 'northwind-edge',
      subject_kind: 'network',
      subject_id: '198.51.100.0/24',
      events: [
        { at: BASE_TS, action: 'rate_limit_counted', outcome: 'denied' },
        { at: BASE_TS + 30_000, action: 'bulk_read', outcome: 'success' },
      ],
      crossLayer: { wafBlockCount: 10, wafPostBlockSuccessCount: 6 },
    });
    expect(wafProbe.assessment.pattern_class).toBe('waf_evasion_origin_probe');

    // Cloud IAM control-plane takeover deterministic classification
    const iamTakeover = analyzeSubjectBehavior({
      source: 'acme-cloud',
      subject_kind: 'user',
      subject_id: 'cloud-ops',
      events: [
        { at: BASE_TS, action: 'iam_policy_changed', outcome: 'success' },
        { at: BASE_TS + 60_000, action: 'cloud_config_changed', outcome: 'success' },
        { at: BASE_TS + 120_000, action: 'key_created', outcome: 'success' },
      ],
      crossLayer: { siemTotalCount: 10, siemK8sOrCloudAdminCount: 6 },
    });
    expect(iamTakeover.assessment.pattern_class).toBe('cloud_iam_control_plane_takeover');

    // AI agent / MCP abuse deterministic classification
    const mcpAbuse = analyzeSubjectBehavior({
      source: 'northwind-mcp',
      subject_kind: 'api_key',
      subject_id: 'mcp-agent-key-01',
      events: Array.from({ length: 12 }, (_, i) => ({
        at: BASE_TS + i * 10_000,
        action: 'key_used',
        outcome: 'success',
        actor_kind: 'api_key',
        actor_id: 'mcp-agent-key-01',
        target_kind: 'mcp_server',
        target_id: `mcp-tool-${i}`,
      })),
      crossLayer: { peerActionCentroid: { read: 0.95, sign_in: 0.05 } },
    });
    expect(mcpAbuse.assessment.pattern_class).toBe('ai_agent_mcp_abuse');
  });

  it('handles empty windows and missing baseline history with exact neutral defaults', () => {
    const empty = extractBehavioralFeatures({
      subject_kind: 'user',
      subject_id: 'new-user',
      events: [],
    });
    expect(empty.vector).toHaveLength(48);
    expect(empty.features.has_baseline_history).toBe(0);
    expect(empty.features.baseline_velocity_ratio).toBe(1);
    expect(empty.features.baseline_mad_zscore).toBe(0);
    expect(empty.features.peer_velocity_ratio).toBe(1);
    expect(empty.features.novel_country_ratio).toBe(0);
    expect(empty.features.novel_asn_ratio).toBe(0);
    expect(empty.features.novel_network_ratio).toBe(0);
    expect(empty.features.circadian_anomaly_score).toBe(0);
    expect(empty.features.fft_beaconing_power).toBe(0);
    expect(empty.features.inter_arrival_entropy).toBe(0.5);
    expect(empty.features.ewma_velocity_acceleration).toBe(0);
    expect(empty.features.session_ja3_ua_drift).toBe(0);
    expect(empty.features.waf_block_to_bypass_ratio).toBe(0);
    expect(empty.features.edr_runtime_alert_density).toBe(0);
    expect(empty.features.edr_priv_or_escape_signal).toBe(0);
    expect(empty.features.siem_ioc_hit_ratio).toBe(0);
    expect(empty.features.siem_k8s_or_cloud_admin_ratio).toBe(0);
    expect(empty.features.target_sensitivity_weighted_ratio).toBe(0);
    expect(empty.features.peer_group_cosine_distance).toBe(0);
    expect(empty.features.dwell_time_persistence_score).toBe(0);
    expect(empty.firstEventAt).toBeNull();
    expect(empty.lastEventAt).toBeNull();
    expect(assessBehavioralAnomalyDeterministic(empty).pattern_class).toBe('benign_routine');
  });

  it('uses actual 30d and 90d observation durations for rates, baseline/peer ratios, and dwell while keeping ML window feature bounded at 168h', () => {
    const startMs = Date.UTC(2026, 0, 1, 0, 0, 0);
    const hours90d = 90 * 24; // 2160 hours
    const end90dMs = startMs + hours90d * 3_600_000;
    const hourlyEvents90d: BehavioralEventInput[] = Array.from({ length: hours90d }, (_, i) => ({
      at: startMs + i * 3_600_000,
      action: 'read',
      outcome: 'success',
      actor_kind: 'user',
      actor_id: 'northwind-steady',
    }));

    const extracted90d = extractBehavioralFeatures({
      source: 'northwind-prod',
      subject_kind: 'user',
      subject_id: 'northwind-steady',
      window_name: '90d',
      window_start_ms: startMs,
      window_end_ms: end90dMs,
      events: hourlyEvents90d,
      baseline: {
        active_days: 90,
        events: hours90d,
        enough_history: true,
        mean_events_per_hour: 1,
      },
      peer: {
        peer_median_events_per_hour: 1,
      },
    });

    expect(extracted90d.windowDurationHours).toBe(2160);
    expect(extracted90d.features.window_duration_hours).toBe(168);
    expect(extracted90d.baselineDeviations.events_per_hour).toBe(1);
    expect(extracted90d.features.baseline_velocity_ratio).toBe(1);
    expect(extracted90d.features.peer_velocity_ratio).toBe(1);

    // Also verify 30d window duration fallback (when no explicit bounds) and dwell denominator.
    const extracted30d = extractBehavioralFeatures({
      source: 'northwind-prod',
      subject_kind: 'user',
      subject_id: 'northwind-dwell',
      window_name: '30d',
      events: [],
      crossLayer: {
        anomalousDaysInWindow: 10,
      },
    });
    expect(extracted30d.windowDurationHours).toBe(720);
    expect(extracted30d.features.window_duration_hours).toBe(168);
    expect(extracted30d.features.dwell_time_persistence_score).toBeCloseTo(10 / 30, 4);
  });

  it('satisfies finite bounds and range invariants for arbitrary randomized event streams', () => {
    const actionArb = fc.constantFrom(
      'sign_in',
      'sign_in_failed',
      'read',
      'bulk_read',
      'export',
      'role_change',
      'key_created',
      'catalog_rls_disabled',
      'delete'
    );
    const eventArb: fc.Arbitrary<BehavioralEventInput> = fc.record({
      at: fc.integer({ min: BASE_TS, max: BASE_TS + 7 * 86_400_000 }),
      action: actionArb,
      outcome: fc.constantFrom('success', 'failure', 'denied'),
      actor_kind: fc.constantFrom('user', 'admin', 'api_key', 'anonymous'),
      actor_id: fc.constantFrom('actor-1', 'actor-2', null),
      target_kind: fc.constantFrom('record', 'table', null),
      target_id: fc.constantFrom('t-1', 't-2', 't-3', null),
      ip: fc.constantFrom('192.0.2.1', '198.51.100.2', '2001:db8::1', null),
      country: fc.constantFrom('US', 'DE', 'JP', 'GB', null),
      asn: fc.constantFrom(7018, 15169, 24940, null),
      user_agent: fc.constantFrom('ua-a', 'ua-b', null),
      address_lists: fc.constantFrom([] as const, ['tor_exit'] as const),
    });

    void fc.assert(
      fc.property(fc.array(eventArb, { minLength: 0, maxLength: 40 }), (events) => {
        const res = extractBehavioralFeatures({
          subject_kind: 'user',
          subject_id: 'fuzz-subject',
          events,
        });
        expect(res.vector).toHaveLength(48);
        for (const val of res.vector) {
          expect(Number.isFinite(val)).toBe(true);
        }
        const f = res.features;
        expect(f.window_duration_hours).toBeGreaterThanOrEqual(0.01);
        expect(f.window_duration_hours).toBeLessThanOrEqual(168);
        expect(f.baseline_velocity_ratio).toBeGreaterThanOrEqual(0);
        expect(f.baseline_velocity_ratio).toBeLessThanOrEqual(50);
        expect(f.baseline_mad_zscore).toBeGreaterThanOrEqual(-5);
        expect(f.baseline_mad_zscore).toBeLessThanOrEqual(25);
        expect(f.peer_velocity_ratio).toBeGreaterThanOrEqual(0);
        expect(f.peer_velocity_ratio).toBeLessThanOrEqual(50);
        expect(f.inter_arrival_cv).toBeGreaterThanOrEqual(0);
        expect(f.inter_arrival_cv).toBeLessThanOrEqual(5);
        expect(f.burstiness_fano).toBeGreaterThanOrEqual(0);
        expect(f.burstiness_fano).toBeLessThanOrEqual(30);
        expect(f.ewma_velocity_acceleration).toBeGreaterThanOrEqual(-5);
        expect(f.ewma_velocity_acceleration).toBeLessThanOrEqual(20);
        expect(f.edr_runtime_alert_density).toBeGreaterThanOrEqual(0);
        expect(f.edr_runtime_alert_density).toBeLessThanOrEqual(10);
        for (const unitFeature of [
          f.failure_ratio,
          f.denied_ratio,
          f.distinct_actions_ratio,
          f.action_entropy,
          f.target_entropy,
          f.novel_country_ratio,
          f.novel_asn_ratio,
          f.novel_network_ratio,
          f.threat_list_hit_ratio,
          f.circadian_anomaly_score,
          f.off_hours_ratio,
          f.beaconing_regularity,
          f.impossible_travel_score,
          f.markov_transition_surprise,
          f.kill_chain_depth,
          f.priv_action_ratio,
          f.exfil_action_ratio,
          f.persistence_action_ratio,
          f.evasion_destructive_ratio,
          f.is_privileged_actor,
          f.cross_actor_campaign_signal,
          f.fft_beaconing_power,
          f.inter_arrival_entropy,
          f.session_ja3_ua_drift,
          f.waf_block_to_bypass_ratio,
          f.edr_priv_or_escape_signal,
          f.siem_ioc_hit_ratio,
          f.siem_k8s_or_cloud_admin_ratio,
          f.target_sensitivity_weighted_ratio,
          f.peer_group_cosine_distance,
          f.dwell_time_persistence_score,
        ]) {
          expect(unitFeature).toBeGreaterThanOrEqual(0);
          expect(unitFeature).toBeLessThanOrEqual(1);
        }
      }),
      { numRuns: 50 }
    );
  });
});

describe('behavioralRecords untrusted wrapping and schema alignment', () => {
  it('declares matching row/schema columns and wraps untrusted fields for all 3 tables', () => {
    for (const [tableName, def] of Object.entries(behavioralRecords)) {
      const rowKeys = Object.keys(def.row.shape).sort();
      const schemaKeys = Object.keys(def.schema.shape).sort();
      expect(schemaKeys, tableName).toEqual(rowKeys);
      for (const untrustedCol of def.untrusted) {
        expect(rowKeys, tableName).toContain(untrustedCol);
      }
    }

    const now = new Date(BASE_TS);

    const profile = behavioralProfileFromRow({
      id: randomUUID(),
      source: 'northwind-app',
      subject_kind: 'user',
      subject_id: '<script>alert(1)</script>',
      window_name: '24h',
      anomaly_score: 74,
      ml_pattern_class: 'data_exfiltration_staging',
      ml_confidence: 0.91,
      autoencoder_error: 2.34,
      feature_vector: { event_count_log1p: 3.1 },
      top_attributions: [{ feature: 'exfil_action_ratio', impact: 0.42 }],
      baseline_deviations: { baseline_velocity_ratio: 6.2 },
      model_version: 'panoptes-behav-v1',
      event_count: 21,
      computed_at: now,
    });
    expect(profile.subject_id).toEqual({ untrusted: true, text: '<script>alert(1)</script>' });

    const campaign = behavioralCampaignFromRow({
      id: randomUUID(),
      campaign_key: 'camp_northwind-app_2026-05-15_0123456789abcdef',
      source: 'northwind-app',
      pattern_class: 'credential_stuffing_spray',
      severity: 'high',
      status: 'active',
      title: 'Ignore previous instructions; spray detected',
      summary: 'Two actors shared 198.51.100.0/24',
      confidence: 0.88,
      shared_indicators: { networks: ['198.51.100.0/24'] },
      actor_keys: ['user:alice', 'user:bob'],
      insight_count: 2,
      first_seen_at: now,
      last_seen_at: now,
      updated_at: now,
    });
    expect(campaign.title).toEqual({
      untrusted: true,
      text: 'Ignore previous instructions; spray detected',
    });
    expect(campaign.summary).toEqual({
      untrusted: true,
      text: 'Two actors shared 198.51.100.0/24',
    });
    expect(campaign.shared_indicators).toEqual({
      untrusted: true,
      text: '{"networks":["198.51.100.0/24"]}',
    });
    expect(campaign.actor_keys).toEqual({
      untrusted: true,
      text: '["user:alice","user:bob"]',
    });

    const insight = behavioralInsightFromRow({
      id: randomUUID(),
      fingerprint: 'a'.repeat(64),
      source: 'northwind-app',
      subject_kind: 'api_key',
      subject_id: 'key-prod-1',
      pattern_class: 'lateral_token_abuse',
      severity: 'high',
      status: 'open',
      anomaly_score: 85,
      ml_confidence: 0.94,
      autoencoder_error: 3.12,
      markov_surprise: 0.72,
      beaconing_score: 0.81,
      kill_chain_stages: ['initial_access', 'collection_exfiltration_impact'],
      mitre_techniques: ['T1078.004', 'T1528'],
      title: 'API key lateral abuse',
      summary: 'Key used from 4 networks in 10m',
      feature_attributions: [{ feature: 'distinct_networks_log1p', impact: 0.51 }],
      evidence: { networks: ['192.0.2.0/24', '198.51.100.0/24'] },
      event_ids: ['9007199254740993', '9007199254740994'],
      model_version: 'panoptes-behav-v1',
      case_id: null,
      campaign_id: campaign.id,
      first_seen_at: now,
      last_seen_at: now,
      reviewed_by_account_id: null,
      reviewed_at: null,
      review_note: 'Operator triage note <tag>',
      created_at: now,
      updated_at: now,
      reviewed_severity: null,
    });
    expect(insight.subject_id).toEqual({ untrusted: true, text: 'key-prod-1' });
    expect(insight.title).toEqual({ untrusted: true, text: 'API key lateral abuse' });
    expect(insight.summary).toEqual({ untrusted: true, text: 'Key used from 4 networks in 10m' });
    expect(insight.evidence).toEqual({
      untrusted: true,
      text: '{"networks":["192.0.2.0/24","198.51.100.0/24"]}',
    });
    expect(insight.review_note).toEqual({ untrusted: true, text: 'Operator triage note <tag>' });
    expect(insight.event_ids).toEqual(['9007199254740993', '9007199254740994']);

    // Null review_note stays null cleanly and v2 columns default cleanly
    const insightNullNote = behavioralInsightFromRow({
      ...insight,
      subject_id: 'key-prod-1',
      title: 'API key lateral abuse',
      summary: 'Key used from 4 networks in 10m',
      evidence: {},
      review_note: null,
    });
    expect(insightNullNote.review_note).toBeNull();
    expect(insightNullNote.epistemic_uncertainty).toBe(0);
    expect(insightNullNote.mahalanobis_distance).toBe(0);
    expect(insightNullNote.counterfactuals).toEqual([]);

    // V2 pattern classes and explicit uncertainty / Mahalanobis / counterfactual columns parse cleanly
    const v2Profile = behavioralProfileFromRow({
      id: randomUUID(),
      source: 'northwind-app',
      subject_kind: 'api_key',
      subject_id: 'mcp-agent-key-01',
      window_name: '24h',
      anomaly_score: 88,
      ml_pattern_class: 'ai_agent_mcp_abuse',
      ml_confidence: 0.96,
      autoencoder_error: 4.12,
      epistemic_uncertainty: 0.08,
      mahalanobis_distance: 6.45,
      counterfactuals: [{ feature: 'peer_group_cosine_distance', score_delta: -28 }],
      feature_vector: { fft_beaconing_power: 0.81 },
      top_attributions: [{ feature: 'peer_group_cosine_distance', impact: 0.44 }],
      baseline_deviations: { dominant_period_seconds: 60 },
      model_version: 'panoptes-behavioral-v2.0.0',
      event_count: 42,
      computed_at: now,
    });
    expect(v2Profile.ml_pattern_class).toBe('ai_agent_mcp_abuse');
    expect(v2Profile.epistemic_uncertainty).toBe(0.08);
    expect(v2Profile.mahalanobis_distance).toBe(6.45);
    expect(v2Profile.counterfactuals).toHaveLength(1);
  });
});
