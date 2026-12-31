#!/usr/bin/env python3
"""
Panoptes Behavioral Intelligence v2.0.0 Ensemble ML Training Pipeline (MIT License).

Trains a zero-egress, deterministic-first multi-head behavioral ensemble on a
48-feature behavioral telemetry contract covering 16 pattern classes and exports
compact pure-ASCII IEEE-754 float32 weights (<= 600 KB) for zero-dependency
TypeScript inference in @panoptes/core:

  Head A - 3-Member Diverse Calibrated Deep Ensemble (distinct seeds,
           architectures, and 3-fold out-of-fold temperature calibration):
           - Member 0 (se_resmlp):
               Linear(48, 128)->LN->GELU
               -> Bottleneck Residual (128->32->128) with Squeeze-Excitation
                  channel gate (128->32->128 sigmoid) + skip -> LN
               -> Linear(128, 64)->LN->GELU -> Linear(64, 16)
           - Member 1 (gated_resmlp):
               Linear(48, 112)->LN->GELU
               -> Gated Residual Block (GELU(LN(Linear(112, 112)))
                  * Sigmoid(Linear(112, 112)) + skip) -> LN
               -> Linear(112, 64)->LN->GELU -> Linear(64, 16)
           - Member 2 (feature_attn_mlp):
               Learned Feature-Attention Gate x * (0.5 + Sigmoid(Linear(48, 48)(x)))
               -> Linear(48, 96)->LN->GELU -> Residual(96)->LN
               -> Linear(96, 64)->LN->GELU -> Linear(64, 16)
           Outputs ensemble-averaged calibrated probabilities, normalized
           Jensen-Shannon Divergence epistemic uncertainty in [0, 1], and
           ensemble class agreement.

  Head B - Benign-Only Denoising Autoencoder + 24-dim Latent Mahalanobis OOD:
           48 -> 64 -> 24 -> 64 -> 48 (LayerNorm + GELU(tanh))
           Trained exclusively on benign operational windows (ordinary routine
           users + 14 hard-negative operational archetypes with stress tails and
           legacy 36-feature sensor dropout). Exports both reconstruction MSE
           benign percentiles (p50/p95/p99/p999) and regularized 24x24 latent
           Mahalanobis precision matrix + mean + benign percentiles.

  Head C - Exact Analytical Ensemble Attributions + Benign Medians:
           Verifies exact chain-rule Input x Gradient attributions
           (d log P_ens(c_hat) / d z * z) across all 3 ensemble members and
           exports benign training medians for deterministic counterfactual
           simulation in TypeScript.

Usage:
  python3 scripts/ml/train_behavioral_model.py \
      --device cuda \
      --output packages/core/src/behavioral-model-weights.json \
      --parity-out /tmp/parity_vectors_v2.json \
      --metrics-out /tmp/metrics_summary_v2.json
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import math
import os
import time
from typing import Any

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, TensorDataset

MODEL_VERSION = "panoptes-behavioral-v2.0.0"
SCHEMA_VERSION = 2

# Exact shared 48-feature contract matching packages/core/src/behavioral-ml.ts
# and packages/core/src/behavioral-patterns.ts.
# Indices 0..35 are identical to v1.0.0; indices 36..47 add cross-layer,
# spectral, drift, peer-cohort, and dwell-time features.
BEHAVIORAL_FEATURE_NAMES: tuple[str, ...] = (
    "event_count_log1p",                 # 0
    "window_duration_hours",             # 1
    "events_per_hour_log1p",             # 2
    "baseline_velocity_ratio",           # 3
    "baseline_mad_zscore",               # 4
    "peer_velocity_ratio",               # 5
    "has_baseline_history",              # 6
    "failure_ratio",                     # 7
    "denied_ratio",                      # 8
    "auth_failure_count_log1p",          # 9
    "distinct_actions_ratio",            # 10
    "action_entropy",                    # 11
    "target_entropy",                    # 12
    "distinct_targets_log1p",            # 13
    "distinct_networks_log1p",           # 14
    "distinct_countries_log1p",          # 15
    "distinct_asns_log1p",               # 16
    "distinct_user_agents_log1p",        # 17
    "novel_country_ratio",               # 18
    "novel_asn_ratio",                   # 19
    "novel_network_ratio",               # 20
    "threat_list_hit_ratio",             # 21
    "circadian_anomaly_score",           # 22
    "off_hours_ratio",                   # 23
    "inter_arrival_cv",                  # 24
    "beaconing_regularity",              # 25
    "burstiness_fano",                   # 26
    "impossible_travel_score",           # 27
    "markov_transition_surprise",        # 28
    "kill_chain_depth",                  # 29
    "priv_action_ratio",                 # 30
    "exfil_action_ratio",                # 31
    "persistence_action_ratio",          # 32
    "evasion_destructive_ratio",         # 33
    "is_privileged_actor",               # 34
    "cross_actor_campaign_signal",       # 35
    "fft_beaconing_power",               # 36
    "inter_arrival_entropy",             # 37
    "ewma_velocity_acceleration",        # 38
    "session_ja3_ua_drift",              # 39
    "waf_block_to_bypass_ratio",         # 40
    "edr_runtime_alert_density",         # 41
    "edr_priv_or_escape_signal",         # 42
    "siem_ioc_hit_ratio",                # 43
    "siem_k8s_or_cloud_admin_ratio",     # 44
    "target_sensitivity_weighted_ratio", # 45
    "peer_group_cosine_distance",        # 46
    "dwell_time_persistence_score",      # 47
)

# Exact shared 16-class contract (0..11 identical to v1.0.0; 12..15 added in v2.0.0).
BEHAVIORAL_PATTERN_CLASSES: tuple[str, ...] = (
    "benign_routine",                    # 0
    "credential_stuffing_spray",         # 1
    "impossible_travel_hijack",          # 2
    "privilege_escalation_chain",        # 3
    "data_exfiltration_staging",         # 4
    "lateral_token_abuse",               # 5
    "persistence_backdoor_install",      # 6
    "defense_evasion_tamper",            # 7
    "automated_scraping_beaconing",      # 8
    "supply_chain_deploy_abuse",         # 9
    "webhook_replay_flood",              # 10
    "insider_slow_burn_drift",           # 11
    "waf_evasion_origin_probe",          # 12
    "container_runtime_escape",          # 13
    "cloud_iam_control_plane_takeover",  # 14
    "ai_agent_mcp_abuse",                # 15
)

HARD_NEGATIVE_ARCHETYPES: tuple[str, ...] = (
    "ci_release_bot",
    "nightly_backup",
    "load_test",
    "blue_green_deploy",
    "sre_break_glass",
    "terraform_apply",
    "authorized_pentest_window",
    "security_scanner",
    "db_migration",
    "vpn_commuter",
    "multi_region_failover",
    "batch_etl",
    "webhook_retries",
    "sdk_docs_crawler",
)

OOD_ZERO_DAY_FAMILIES: tuple[str, ...] = (
    "ood_cryptomining_control_plane_hijack",
    "ood_session_fixation_shadow_admin",
    "ood_distributed_low_rate_recon_swarm",
    "ood_stealth_token_minting_drift",
    "ood_kernel_ebpf_rootkit_beacon",
    "ood_cross_tenant_sidechannel_oracle",
    "ood_ci_artifact_poisoning_sleeper",
    "ood_dns_tunneling_slow_exfil_mesh",
)

# Domain clamping bounds and safe sanitization defaults per feature index.
FEATURE_BOUNDS: tuple[tuple[float, float, float], ...] = (
    # (min, max, safe_default)
    (0.0, 14.0, 0.0),    # 0 event_count_log1p
    (0.01, 168.0, 1.0),  # 1 window_duration_hours
    (0.0, 12.0, 0.0),    # 2 events_per_hour_log1p
    (0.0, 50.0, 1.0),    # 3 baseline_velocity_ratio
    (-5.0, 25.0, 0.0),   # 4 baseline_mad_zscore
    (0.0, 50.0, 1.0),    # 5 peer_velocity_ratio
    (0.0, 1.0, 0.0),     # 6 has_baseline_history
    (0.0, 1.0, 0.0),     # 7 failure_ratio
    (0.0, 1.0, 0.0),     # 8 denied_ratio
    (0.0, 12.0, 0.0),    # 9 auth_failure_count_log1p
    (0.0, 1.0, 0.0),     # 10 distinct_actions_ratio
    (0.0, 1.0, 0.0),     # 11 action_entropy
    (0.0, 1.0, 0.0),     # 12 target_entropy
    (0.0, 12.0, 0.0),    # 13 distinct_targets_log1p
    (0.0, 10.0, 0.0),    # 14 distinct_networks_log1p
    (0.0, 6.0, 0.0),     # 15 distinct_countries_log1p
    (0.0, 8.0, 0.0),     # 16 distinct_asns_log1p
    (0.0, 8.0, 0.0),     # 17 distinct_user_agents_log1p
    (0.0, 1.0, 0.0),     # 18 novel_country_ratio
    (0.0, 1.0, 0.0),     # 19 novel_asn_ratio
    (0.0, 1.0, 0.0),     # 20 novel_network_ratio
    (0.0, 1.0, 0.0),     # 21 threat_list_hit_ratio
    (0.0, 1.0, 0.0),     # 22 circadian_anomaly_score
    (0.0, 1.0, 0.0),     # 23 off_hours_ratio
    (0.0, 5.0, 1.0),     # 24 inter_arrival_cv
    (0.0, 1.0, 0.0),     # 25 beaconing_regularity
    (0.0, 30.0, 1.0),    # 26 burstiness_fano
    (0.0, 1.0, 0.0),     # 27 impossible_travel_score
    (0.0, 1.0, 0.0),     # 28 markov_transition_surprise
    (0.0, 1.0, 0.0),     # 29 kill_chain_depth
    (0.0, 1.0, 0.0),     # 30 priv_action_ratio
    (0.0, 1.0, 0.0),     # 31 exfil_action_ratio
    (0.0, 1.0, 0.0),     # 32 persistence_action_ratio
    (0.0, 1.0, 0.0),     # 33 evasion_destructive_ratio
    (0.0, 1.0, 0.0),     # 34 is_privileged_actor
    (0.0, 1.0, 0.0),     # 35 cross_actor_campaign_signal
    (0.0, 1.0, 0.0),     # 36 fft_beaconing_power
    (0.0, 1.0, 0.5),     # 37 inter_arrival_entropy
    (-5.0, 20.0, 0.0),   # 38 ewma_velocity_acceleration
    (0.0, 1.0, 0.0),     # 39 session_ja3_ua_drift
    (0.0, 1.0, 0.0),     # 40 waf_block_to_bypass_ratio
    (0.0, 10.0, 0.0),    # 41 edr_runtime_alert_density
    (0.0, 1.0, 0.0),     # 42 edr_priv_or_escape_signal
    (0.0, 1.0, 0.0),     # 43 siem_ioc_hit_ratio
    (0.0, 1.0, 0.0),     # 44 siem_k8s_or_cloud_admin_ratio
    (0.0, 1.0, 0.0),     # 45 target_sensitivity_weighted_ratio
    (0.0, 1.0, 0.0),     # 46 peer_group_cosine_distance
    (0.0, 1.0, 0.0),     # 47 dwell_time_persistence_score
)

NUM_FEATURES = len(BEHAVIORAL_FEATURE_NAMES)
NUM_CLASSES = len(BEHAVIORAL_PATTERN_CLASSES)
LATENT_DIM = 24
FEATURE_MIN = np.array([b[0] for b in FEATURE_BOUNDS], dtype=np.float32)
FEATURE_MAX = np.array([b[1] for b in FEATURE_BOUNDS], dtype=np.float32)
FEATURE_DEFAULT = np.array([b[2] for b in FEATURE_BOUNDS], dtype=np.float32)

CLASSIFIER_Z_CLIP = 10.0
AUTOENCODER_Z_CLIP = 10.0
LAYERNORM_EPS = 1e-5
LN3 = math.log(3.0)
MAHAL_SHRINKAGE = 0.05
MAHAL_DIAG_EPS = 1e-4

UNCERTAINTY_MEDIUM_THRESHOLD = 0.08
UNCERTAINTY_HIGH_THRESHOLD = 0.25


# ---------------------------------------------------------------------------
# Pure-NumPy Evaluation Metrics (Zero External ML Library Dependency)
# ---------------------------------------------------------------------------


def confusion_matrix_np(
    y_true: np.ndarray, y_pred: np.ndarray, num_classes: int = NUM_CLASSES
) -> np.ndarray:
    cm = np.zeros((num_classes, num_classes), dtype=np.int64)
    np.add.at(cm, (y_true.astype(np.int64), y_pred.astype(np.int64)), 1)
    return cm


def classification_metrics_np(
    y_true: np.ndarray, y_pred: np.ndarray, num_classes: int = NUM_CLASSES
) -> dict[str, Any]:
    cm = confusion_matrix_np(y_true, y_pred, num_classes)
    per_class: dict[str, dict[str, float | int]] = {}
    f1s: list[float] = []
    supports: list[int] = []
    for k in range(num_classes):
        tp = int(cm[k, k])
        fp = int(np.sum(cm[:, k]) - tp)
        fn = int(np.sum(cm[k, :]) - tp)
        sup = int(np.sum(cm[k, :]))
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        per_class[BEHAVIORAL_PATTERN_CLASSES[k]] = {
            "precision": float(prec),
            "recall": float(rec),
            "f1": float(f1),
            "support": sup,
        }
        f1s.append(f1)
        supports.append(sup)
    total_sup = max(1, sum(supports))
    macro_f1 = float(np.mean(f1s))
    weighted_f1 = float(sum(f * s for f, s in zip(f1s, supports)) / total_sup)
    accuracy = float(np.trace(cm) / total_sup)
    return {
        "macro_f1": macro_f1,
        "weighted_f1": weighted_f1,
        "accuracy": accuracy,
        "per_class": per_class,
        "confusion_matrix": cm.tolist(),
    }


def roc_auc_score_np(y_true: np.ndarray, y_score: np.ndarray) -> float:
    """Exact rank-based ROC-AUC (Mann-Whitney U with average ranks for ties)."""
    y_t = np.asarray(y_true, dtype=np.int64)
    y_s = np.asarray(y_score, dtype=np.float64)
    n_pos = int(np.sum(y_t == 1))
    n_neg = int(np.sum(y_t == 0))
    if n_pos == 0 or n_neg == 0:
        return 0.5
    order = np.argsort(y_s, kind="mergesort")
    sorted_scores = y_s[order]
    sorted_y = y_t[order]
    n = len(sorted_scores)
    ranks = np.empty(n, dtype=np.float64)
    i = 0
    while i < n:
        j = i + 1
        while j < n and sorted_scores[j] == sorted_scores[i]:
            j += 1
        avg_rank = 0.5 * (i + 1 + j)
        ranks[i:j] = avg_rank
        i = j
    pos_rank_sum = float(np.sum(ranks[sorted_y == 1]))
    auc = (pos_rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)
    return float(max(0.0, min(1.0, auc)))


# ---------------------------------------------------------------------------
# Synthetic Behavioral Telemetry Generator (48 Features, 16 Classes, 14 HNs)
# ---------------------------------------------------------------------------


def _trunc_norm(
    rng: np.random.Generator,
    n: int,
    mean: float,
    std: float,
    lo: float,
    hi: float,
) -> np.ndarray:
    return np.clip(rng.normal(mean, std, size=n), lo, hi).astype(np.float32)


def _beta_scaled(
    rng: np.random.Generator,
    n: int,
    a: float,
    b: float,
    lo: float = 0.0,
    hi: float = 1.0,
) -> np.ndarray:
    vals = rng.beta(a, b, size=n)
    return (lo + vals * (hi - lo)).astype(np.float32)


def _log_uniform(
    rng: np.random.Generator,
    n: int,
    lo: float,
    hi: float,
) -> np.ndarray:
    return np.exp(rng.uniform(math.log(lo), math.log(hi), size=n)).astype(np.float32)


def _fill_default_v2_signals(
    rng: np.random.Generator,
    x: np.ndarray,
    is_benign: bool,
) -> None:
    """Populate coherent baseline v2 features (36..47) derived from 0..35 before overrides."""
    n = x.shape[0]
    # 36 fft_beaconing_power correlates with beaconing_regularity (col 25)
    x[:, 36] = np.clip(
        0.72 * x[:, 25] + rng.normal(0.0, 0.08, size=n), 0.0, 1.0
    ).astype(np.float32)
    # 37 inter_arrival_entropy inversely correlates with beaconing_regularity
    base_ent = 0.80 - 0.58 * x[:, 25]
    x[:, 37] = np.clip(base_ent + rng.normal(0.0, 0.10, size=n), 0.02, 0.99).astype(np.float32)
    # 38 ewma_velocity_acceleration loosely follows baseline_velocity_ratio - 1
    if is_benign:
        x[:, 38] = _trunc_norm(rng, n, 0.15, 0.85, -2.5, 3.2)
        x[:, 39] = _beta_scaled(rng, n, 0.6, 14.0, 0.0, 0.22)
        x[:, 40] = _beta_scaled(rng, n, 0.2, 40.0, 0.0, 0.04)
        x[:, 41] = _beta_scaled(rng, n, 0.25, 30.0, 0.0, 0.35)
        x[:, 42] = np.zeros(n, dtype=np.float32)
        x[:, 43] = _beta_scaled(rng, n, 0.15, 45.0, 0.0, 0.04)
        x[:, 44] = _beta_scaled(rng, n, 0.4, 22.0, 0.0, 0.12)
        x[:, 45] = _beta_scaled(rng, n, 0.8, 12.0, 0.0, 0.28)
        x[:, 46] = _beta_scaled(rng, n, 1.1, 8.0, 0.0, 0.34)
        x[:, 47] = _beta_scaled(rng, n, 0.5, 18.0, 0.0, 0.18)
    else:
        accel = np.clip((x[:, 3] - 1.0) * 0.45 + rng.normal(0.5, 1.4, size=n), -1.0, 18.0)
        x[:, 38] = accel.astype(np.float32)
        x[:, 39] = _beta_scaled(rng, n, 1.3, 4.5, 0.0, 0.55)
        x[:, 40] = _beta_scaled(rng, n, 0.3, 25.0, 0.0, 0.08)
        x[:, 41] = _beta_scaled(rng, n, 0.5, 14.0, 0.0, 1.2)
        x[:, 42] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.08)
        x[:, 43] = np.clip(
            0.65 * x[:, 21] + _beta_scaled(rng, n, 0.4, 10.0, 0.0, 0.20), 0.0, 1.0
        ).astype(np.float32)
        x[:, 44] = _beta_scaled(rng, n, 0.6, 12.0, 0.0, 0.22)
        x[:, 45] = _beta_scaled(rng, n, 1.8, 4.0, 0.05, 0.65)
        x[:, 46] = _beta_scaled(rng, n, 2.5, 3.0, 0.15, 0.85)
        x[:, 47] = _beta_scaled(rng, n, 1.2, 5.0, 0.0, 0.48)


def _finalize_window(
    rng: np.random.Generator,
    x: np.ndarray,
    event_count: np.ndarray,
    window_hours: np.ndarray,
    has_history_prob: float,
    privileged_probs: tuple[float, float, float],
    geo_dropout_prob: float = 0.07,
    legacy36_dropout_prob: float = 0.20,
    partial_sensor_dropout_prob: float = 0.14,
    noise_scale: float = 1.0,
) -> np.ndarray:
    """Enforce cross-feature physical coherence, sensor dropout, and jitter."""
    n = len(event_count)
    event_count = np.clip(event_count, 1.0, 1_000_000.0)
    # Keep actual observation duration separate from ML feature clamping so
    # events_per_hour reflects true multi-week/monthly rates while
    # window_duration_hours stays clamped to [0.01, 168.0], matching
    # packages/core/src/behavioral-patterns.ts.
    observation_hours = np.maximum(window_hours, 0.01)

    x[:, 0] = np.log1p(event_count)
    x[:, 1] = np.clip(observation_hours, FEATURE_MIN[1], FEATURE_MAX[1])
    events_per_hour = event_count / observation_hours
    x[:, 2] = np.log1p(events_per_hour)

    # Cold-start actors lack 90d baseline history.
    has_hist = (rng.random(n) < has_history_prob).astype(np.float32)
    x[:, 6] = has_hist
    no_hist = has_hist < 0.5
    if np.any(no_hist):
        x[no_hist, 3] = 1.0
        x[no_hist, 4] = 0.0
        x[no_hist, 18] = 0.0
        x[no_hist, 19] = 0.0
        x[no_hist, 20] = 0.0
        x[no_hist, 22] = 0.0

    # Partial GeoIP/ASN enrichment dropout.
    if geo_dropout_prob > 0.0:
        no_geo = rng.random(n) < geo_dropout_prob
        if np.any(no_geo):
            x[no_geo, 15] = 0.0
            x[no_geo, 16] = 0.0
            x[no_geo, 18] = 0.0
            x[no_geo, 19] = 0.0
            x[no_geo, 27] = 0.0

    # Mutually exclusive outcomes: failure_ratio + denied_ratio <= 0.99.
    fail_sum = x[:, 7] + x[:, 8]
    over = fail_sum > 0.99
    if np.any(over):
        scale = 0.99 / fail_sum[over]
        x[over, 7] *= scale
        x[over, 8] *= scale

    x[:, 9] = np.minimum(x[:, 9], x[:, 0])

    # Distinct cardinality bounds.
    for col in (13, 14, 15, 16, 17):
        x[:, col] = np.minimum(x[:, col], x[:, 0])
    x[:, 15] = np.minimum(x[:, 15], x[:, 16] + 0.25)
    x[:, 16] = np.minimum(x[:, 16], x[:, 14] + 0.30)

    # Discrete actor privilege level: 0 (user), 0.5 (api_key/service), 1.0 (admin).
    p0, p05, _ = privileged_probs
    r = rng.random(n)
    priv = np.zeros(n, dtype=np.float32)
    priv[r >= p0] = 0.5
    priv[r >= (p0 + p05)] = 1.0
    x[:, 34] = priv

    # Sensitive action ratios are mutually exclusive categories summing <= 0.98.
    act_sum = x[:, 30] + x[:, 31] + x[:, 32] + x[:, 33]
    over_act = act_sum > 0.98
    if np.any(over_act):
        scale = 0.98 / act_sum[over_act]
        for col in (30, 31, 32, 33):
            x[over_act, col] *= scale

    # Discretize kill_chain_depth to 0/6..6/6 steps.
    x[:, 29] = np.round(np.clip(x[:, 29], 0.0, 1.0) * 6.0) / 6.0

    # Continuous sensor jitter.
    if noise_scale > 0.0:
        noise_stds = {
            3: 0.40,
            4: 0.80,
            5: 0.50,
            7: 0.040,
            8: 0.035,
            9: 0.22,
            10: 0.050,
            11: 0.065,
            12: 0.065,
            13: 0.28,
            14: 0.20,
            15: 0.13,
            16: 0.16,
            17: 0.16,
            18: 0.050,
            19: 0.055,
            20: 0.060,
            21: 0.028,
            22: 0.065,
            23: 0.065,
            24: 0.16,
            25: 0.065,
            26: 0.85,
            27: 0.055,
            28: 0.065,
            30: 0.040,
            31: 0.040,
            32: 0.040,
            33: 0.035,
            35: 0.050,
            36: 0.055,
            37: 0.055,
            38: 0.55,
            39: 0.045,
            40: 0.030,
            41: 0.18,
            42: 0.030,
            43: 0.030,
            44: 0.040,
            45: 0.050,
            46: 0.055,
            47: 0.045,
        }
        sparse_cols = {21, 40, 41, 42, 43}
        hist_cols = {3, 4, 18, 19, 20, 22}
        for col, std in noise_stds.items():
            if col in hist_cols:
                mask = ~no_hist
                if np.any(mask):
                    x[mask, col] += rng.normal(
                        0.0, std * noise_scale, size=int(np.sum(mask))
                    ).astype(np.float32)
            elif col in sparse_cols:
                active = (x[:, col] > 0.0) | (rng.random(n) < 0.015)
                if np.any(active):
                    x[active, col] += rng.normal(
                        0.0, std * noise_scale, size=int(np.sum(active))
                    ).astype(np.float32)
            else:
                x[:, col] += rng.normal(0.0, std * noise_scale, size=n).astype(np.float32)

    # Simulate partial cross-layer sensor absence (WAF/EDR/SIEM not all enabled).
    if partial_sensor_dropout_prob > 0.0:
        drop_waf = rng.random(n) < partial_sensor_dropout_prob
        if np.any(drop_waf):
            x[drop_waf, 40] = FEATURE_DEFAULT[40]
        drop_edr = rng.random(n) < partial_sensor_dropout_prob
        if np.any(drop_edr):
            x[drop_edr, 41] = FEATURE_DEFAULT[41]
            x[drop_edr, 42] = FEATURE_DEFAULT[42]
        drop_siem = rng.random(n) < partial_sensor_dropout_prob
        if np.any(drop_siem):
            x[drop_siem, 43] = FEATURE_DEFAULT[43]
            x[drop_siem, 44] = FEATURE_DEFAULT[44]

    # Simulate 36-feature legacy callers where indices 36..47 take exact safe defaults.
    # This ensures Head A & Head B remain 100% backward-compatible with v1 callers.
    if legacy36_dropout_prob > 0.0:
        legacy_mask = rng.random(n) < legacy36_dropout_prob
        if np.any(legacy_mask):
            x[legacy_mask, 36:NUM_FEATURES] = FEATURE_DEFAULT[36:NUM_FEATURES]

    return np.clip(x, FEATURE_MIN, FEATURE_MAX).astype(np.float32)


def _sample_benign_ordinary(rng: np.random.Generator, n: int) -> np.ndarray:
    """Diverse ordinary routine users including power-user, multi-region SaaS, and poller tails."""
    x = np.zeros((n, NUM_FEATURES), dtype=np.float32)
    events = _log_uniform(rng, n, 2.0, 320.0)
    hours = _log_uniform(rng, n, 0.2, 96.0)

    x[:, 3] = _trunc_norm(rng, n, 1.15, 0.70, 0.2, 4.5)
    x[:, 4] = _trunc_norm(rng, n, 0.25, 1.40, -3.0, 5.0)
    x[:, 5] = _trunc_norm(rng, n, 1.25, 0.90, 0.2, 5.5)
    x[:, 7] = _beta_scaled(rng, n, 0.8, 12.0, 0.0, 0.26)
    x[:, 8] = _beta_scaled(rng, n, 0.6, 18.0, 0.0, 0.16)
    x[:, 9] = np.log1p(
        rng.binomial(np.maximum(1, events.astype(int)), np.clip(x[:, 7] * 0.30, 0, 0.20))
    )
    x[:, 10] = _beta_scaled(rng, n, 2.0, 4.5, 0.03, 0.78)
    x[:, 11] = _beta_scaled(rng, n, 2.5, 3.2, 0.04, 0.86)
    x[:, 12] = _beta_scaled(rng, n, 2.0, 3.2, 0.02, 0.84)
    x[:, 13] = np.log1p(np.maximum(1.0, events * _beta_scaled(rng, n, 1.6, 4.0, 0.04, 0.75)))
    x[:, 14] = np.log1p(rng.choice([1, 1, 1, 2, 2, 3, 4, 5], size=n).astype(np.float32))
    x[:, 15] = np.log1p(rng.choice([1, 1, 1, 1, 2], size=n).astype(np.float32))
    x[:, 16] = np.log1p(rng.choice([1, 1, 1, 2, 3], size=n).astype(np.float32))
    x[:, 17] = np.log1p(rng.choice([1, 1, 2, 2, 3], size=n).astype(np.float32))
    x[:, 18] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 0.24)
    x[:, 19] = _beta_scaled(rng, n, 0.45, 12.0, 0.0, 0.34)
    x[:, 20] = _beta_scaled(rng, n, 0.7, 9.0, 0.0, 0.44)
    x[:, 21] = _beta_scaled(rng, n, 0.12, 45.0, 0.0, 0.05)
    x[:, 22] = _beta_scaled(rng, n, 1.3, 5.0, 0.0, 0.52)
    x[:, 23] = _beta_scaled(rng, n, 1.1, 4.5, 0.0, 0.55)
    x[:, 24] = _trunc_norm(rng, n, 1.35, 0.65, 0.25, 3.6)
    x[:, 25] = _beta_scaled(rng, n, 1.1, 4.5, 0.0, 0.48)
    x[:, 26] = _trunc_norm(rng, n, 2.2, 1.4, 0.3, 7.8)
    x[:, 27] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 0.20)
    x[:, 28] = _beta_scaled(rng, n, 1.6, 5.5, 0.0, 0.45)
    x[:, 29] = rng.choice(
        [0.0, 0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.46, 0.25, 0.10, 0.14, 0.05]
    ).astype(np.float32)
    x[:, 30] = _beta_scaled(rng, n, 0.4, 18.0, 0.0, 0.16)
    x[:, 31] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.18)
    x[:, 32] = _beta_scaled(rng, n, 0.35, 22.0, 0.0, 0.12)
    x[:, 33] = _beta_scaled(rng, n, 0.25, 28.0, 0.0, 0.07)
    x[:, 35] = _beta_scaled(rng, n, 0.35, 20.0, 0.0, 0.14)

    _fill_default_v2_signals(rng, x, is_benign=True)

    # 15% power-engineer tail (higher peer velocity + many distinct targets, known network).
    pwr = rng.random(n) < 0.15
    if np.any(pwr):
        k = int(np.sum(pwr))
        events[pwr] = _log_uniform(rng, k, 70.0, 1200.0)
        x[pwr, 5] = _trunc_norm(rng, k, 3.0, 1.15, 1.2, 6.2)
        x[pwr, 11] = _beta_scaled(rng, k, 4.0, 2.2, 0.30, 0.88)
        x[pwr, 12] = _beta_scaled(rng, k, 3.8, 2.4, 0.28, 0.86)
        x[pwr, 13] = np.log1p(_log_uniform(rng, k, 18.0, 280.0))
        x[pwr, 45] = _beta_scaled(rng, k, 1.4, 8.0, 0.02, 0.32)

    # 8% multi-week/monthly observation-window tail (30d/90d windows where
    # events_per_hour uses actual observation duration while window_duration_hours
    # clamps to [0.01, 168], matching packages/core/src/behavioral-patterns.ts).
    long_win = (~pwr) & (rng.random(n) < 0.08)
    if np.any(long_win):
        k = int(np.sum(long_win))
        obs_h = _log_uniform(rng, k, 168.0, 2160.0)
        rate = _log_uniform(rng, k, 0.05, 6.0)
        hours[long_win] = obs_h
        events[long_win] = np.clip(obs_h * rate, 10.0, 50_000.0)
        x[long_win, 13] = np.log1p(
            np.maximum(1.0, events[long_win] * _beta_scaled(rng, k, 1.4, 5.0, 0.02, 0.45))
        )

    return _finalize_window(
        rng,
        x,
        events,
        hours,
        has_history_prob=0.80,
        privileged_probs=(0.74, 0.08, 0.18),
        legacy36_dropout_prob=0.25,
    )


def _sample_hard_negative(rng: np.random.Generator, archetype: str, n: int) -> np.ndarray:
    """14 hard-negative benign operational archetypes with 15% realistic stress tails."""
    x = np.zeros((n, NUM_FEATURES), dtype=np.float32)
    stress = rng.random(n) < 0.15
    n_stress = int(np.sum(stress))

    if archetype == "ci_release_bot":
        events = _log_uniform(rng, n, 18.0, 850.0)
        hours = _log_uniform(rng, n, 0.35, 24.0)
        x[:, 3] = _trunc_norm(rng, n, 1.4, 0.80, 0.3, 5.0)
        x[:, 4] = _trunc_norm(rng, n, 0.6, 1.5, -2.0, 5.5)
        x[:, 5] = _trunc_norm(rng, n, 1.9, 1.10, 0.4, 6.2)
        x[:, 7] = _beta_scaled(rng, n, 1.1, 11.0, 0.0, 0.22)
        x[:, 8] = _beta_scaled(rng, n, 0.6, 20.0, 0.0, 0.10)
        x[:, 9] = _beta_scaled(rng, n, 0.3, 18.0, 0.0, 0.9)
        x[:, 10] = _beta_scaled(rng, n, 1.6, 7.0, 0.02, 0.42)
        x[:, 11] = _beta_scaled(rng, n, 2.2, 4.2, 0.10, 0.66)
        x[:, 12] = _beta_scaled(rng, n, 2.0, 4.8, 0.05, 0.58)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 32.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.25, 22.0, 0.0, 0.14)
        x[:, 19] = _beta_scaled(rng, n, 0.35, 16.0, 0.0, 0.22)
        x[:, 20] = _beta_scaled(rng, n, 0.5, 12.0, 0.0, 0.28)
        x[:, 22] = _beta_scaled(rng, n, 1.4, 4.2, 0.0, 0.50)
        x[:, 23] = _beta_scaled(rng, n, 2.0, 2.2, 0.10, 0.88)
        x[:, 24] = _trunc_norm(rng, n, 0.34, 0.24, 0.05, 1.3)
        x[:, 25] = _beta_scaled(rng, n, 3.0, 2.4, 0.18, 0.86)
        x[:, 26] = _trunc_norm(rng, n, 3.2, 1.9, 0.5, 10.0)
        x[:, 27] = _beta_scaled(rng, n, 0.25, 25.0, 0.0, 0.10)
        x[:, 28] = _beta_scaled(rng, n, 1.6, 6.0, 0.0, 0.38)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.45, 0.25, 0.22, 0.08]).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.6, 15.0, 0.0, 0.14)
        x[:, 31] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.14)
        x[:, 32] = _beta_scaled(rng, n, 0.9, 11.0, 0.0, 0.16)
        x[:, 33] = _beta_scaled(rng, n, 0.25, 28.0, 0.0, 0.06)
        x[:, 35] = _beta_scaled(rng, n, 0.35, 20.0, 0.0, 0.12)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 36] = _beta_scaled(rng, n, 2.8, 2.5, 0.15, 0.78)
        x[:, 37] = _beta_scaled(rng, n, 2.0, 3.2, 0.12, 0.62)
        x[:, 44] = _beta_scaled(rng, n, 1.2, 8.0, 0.0, 0.28)
        x[stress, 20] = np.maximum(x[stress, 20], rng.uniform(0.28, 0.58, size=n_stress))
        x[stress, 3] = np.maximum(x[stress, 3], rng.uniform(2.5, 5.2, size=n_stress))
        return _finalize_window(rng, x, events, hours, 0.90, (0.05, 0.90, 0.05), legacy36_dropout_prob=0.25)

    if archetype == "nightly_backup":
        hours = _log_uniform(rng, n, 0.5, 6.0)
        events = _log_uniform(rng, n, 40.0, 1200.0)
        x[:, 3] = _trunc_norm(rng, n, 1.35, 0.55, 0.5, 3.8)
        x[:, 4] = _trunc_norm(rng, n, 0.8, 1.3, -1.5, 4.5)
        x[:, 5] = _trunc_norm(rng, n, 2.2, 1.1, 0.6, 5.8)
        x[:, 7] = _beta_scaled(rng, n, 0.5, 22.0, 0.0, 0.08)
        x[:, 8] = _beta_scaled(rng, n, 0.3, 30.0, 0.0, 0.04)
        x[:, 10] = _beta_scaled(rng, n, 1.0, 12.0, 0.01, 0.22)
        x[:, 11] = _beta_scaled(rng, n, 1.2, 7.5, 0.02, 0.36)
        x[:, 12] = _beta_scaled(rng, n, 1.8, 4.8, 0.06, 0.55)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 45.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 17] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.15, 32.0, 0.0, 0.04)
        x[:, 19] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.06)
        x[:, 20] = _beta_scaled(rng, n, 0.25, 22.0, 0.0, 0.10)
        x[:, 22] = _beta_scaled(rng, n, 1.1, 6.0, 0.0, 0.35)
        x[:, 23] = _beta_scaled(rng, n, 5.0, 1.4, 0.55, 1.0)
        x[:, 24] = _trunc_norm(rng, n, 0.22, 0.16, 0.02, 0.75)
        x[:, 25] = _beta_scaled(rng, n, 4.5, 1.8, 0.40, 0.94)
        x[:, 26] = _trunc_norm(rng, n, 2.2, 1.4, 0.3, 7.0)
        x[:, 28] = _beta_scaled(rng, n, 1.0, 9.0, 0.0, 0.24)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0], size=n, p=[0.65, 0.20, 0.15]).astype(np.float32)
        x[:, 31] = _beta_scaled(rng, n, 3.5, 3.0, 0.18, 0.68)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 36] = _beta_scaled(rng, n, 4.2, 1.8, 0.35, 0.92)
        x[:, 37] = _beta_scaled(rng, n, 1.4, 4.5, 0.06, 0.42)
        x[:, 45] = _beta_scaled(rng, n, 2.4, 4.5, 0.10, 0.48)
        x[:, 46] = _beta_scaled(rng, n, 0.8, 12.0, 0.0, 0.22)
        x[stress, 31] = np.maximum(x[stress, 31], rng.uniform(0.50, 0.72, size=n_stress))
        return _finalize_window(rng, x, events, hours, 0.95, (0.04, 0.90, 0.06), legacy36_dropout_prob=0.22)

    if archetype == "load_test":
        hours = _log_uniform(rng, n, 0.15, 4.0)
        events = _log_uniform(rng, n, 250.0, 18000.0)
        x[:, 3] = _trunc_norm(rng, n, 3.2, 1.6, 1.0, 8.5)
        x[:, 4] = _trunc_norm(rng, n, 3.2, 1.8, 0.2, 8.0)
        x[:, 5] = _trunc_norm(rng, n, 3.5, 1.7, 1.0, 9.0)
        x[:, 7] = _beta_scaled(rng, n, 1.2, 9.0, 0.0, 0.24)
        x[:, 8] = _beta_scaled(rng, n, 0.6, 16.0, 0.0, 0.12)
        x[:, 10] = _beta_scaled(rng, n, 1.2, 9.0, 0.005, 0.25)
        x[:, 11] = _beta_scaled(rng, n, 1.8, 5.5, 0.05, 0.45)
        x[:, 12] = _beta_scaled(rng, n, 2.2, 4.5, 0.08, 0.55)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 40.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.2, 26.0, 0.0, 0.08)
        x[:, 19] = _beta_scaled(rng, n, 0.3, 20.0, 0.0, 0.12)
        x[:, 20] = _beta_scaled(rng, n, 0.5, 14.0, 0.0, 0.22)
        x[:, 22] = _beta_scaled(rng, n, 1.1, 6.0, 0.0, 0.38)
        x[:, 23] = _beta_scaled(rng, n, 1.0, 6.0, 0.0, 0.40)
        x[:, 24] = _trunc_norm(rng, n, 0.30, 0.22, 0.04, 1.1)
        x[:, 25] = _beta_scaled(rng, n, 2.8, 2.8, 0.15, 0.78)
        x[:, 26] = _trunc_norm(rng, n, 5.5, 2.8, 1.0, 14.0)
        x[:, 28] = _beta_scaled(rng, n, 1.2, 7.0, 0.0, 0.30)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0], size=n, p=[0.60, 0.25, 0.15]).astype(np.float32)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 38] = _trunc_norm(rng, n, 2.4, 1.5, 0.0, 6.8)
        x[:, 41] = _beta_scaled(rng, n, 0.4, 18.0, 0.0, 0.65)
        x[:, 46] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.25)
        x[stress, 7] = np.maximum(x[stress, 7], rng.uniform(0.18, 0.32, size=n_stress))
        return _finalize_window(rng, x, events, hours, 0.88, (0.10, 0.85, 0.05), legacy36_dropout_prob=0.22)

    if archetype == "blue_green_deploy":
        hours = _log_uniform(rng, n, 0.2, 6.0)
        events = _log_uniform(rng, n, 30.0, 650.0)
        x[:, 3] = _trunc_norm(rng, n, 2.2, 1.0, 0.6, 5.5)
        x[:, 4] = _trunc_norm(rng, n, 2.0, 1.4, -0.5, 6.0)
        x[:, 5] = _trunc_norm(rng, n, 2.2, 1.0, 0.6, 5.5)
        x[:, 7] = _beta_scaled(rng, n, 0.9, 13.0, 0.0, 0.18)
        x[:, 8] = _beta_scaled(rng, n, 0.5, 20.0, 0.0, 0.10)
        x[:, 10] = _beta_scaled(rng, n, 2.2, 4.5, 0.06, 0.58)
        x[:, 11] = _beta_scaled(rng, n, 3.0, 3.0, 0.18, 0.78)
        x[:, 12] = _beta_scaled(rng, n, 2.4, 3.6, 0.10, 0.68)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 4.0, 60.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.2, 26.0, 0.0, 0.08)
        x[:, 19] = _beta_scaled(rng, n, 0.3, 20.0, 0.0, 0.14)
        x[:, 20] = _beta_scaled(rng, n, 0.5, 14.0, 0.0, 0.24)
        x[:, 22] = _beta_scaled(rng, n, 1.2, 5.5, 0.0, 0.42)
        x[:, 23] = _beta_scaled(rng, n, 1.4, 4.5, 0.0, 0.55)
        x[:, 24] = _trunc_norm(rng, n, 0.65, 0.40, 0.10, 2.0)
        x[:, 25] = _beta_scaled(rng, n, 1.8, 3.8, 0.05, 0.60)
        x[:, 26] = _trunc_norm(rng, n, 3.6, 1.8, 0.6, 9.5)
        x[:, 28] = _beta_scaled(rng, n, 1.6, 5.8, 0.02, 0.38)
        x[:, 29] = rng.choice([0.0, 1.0 / 6.0, 1.0 / 6.0, 2.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.1, 10.0, 0.0, 0.22)
        x[:, 32] = _beta_scaled(rng, n, 1.2, 9.0, 0.0, 0.22)
        x[:, 33] = _beta_scaled(rng, n, 0.5, 18.0, 0.0, 0.10)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 38] = _trunc_norm(rng, n, 1.5, 1.1, -0.5, 5.0)
        x[:, 44] = _beta_scaled(rng, n, 2.2, 5.0, 0.05, 0.42)
        x[:, 45] = _beta_scaled(rng, n, 1.6, 6.5, 0.04, 0.35)
        x[stress, 44] = np.maximum(x[stress, 44], rng.uniform(0.32, 0.48, size=n_stress))
        return _finalize_window(rng, x, events, hours, 0.92, (0.05, 0.70, 0.25), legacy36_dropout_prob=0.22)

    if archetype == "sre_break_glass":
        events = _log_uniform(rng, n, 8.0, 240.0)
        hours = _log_uniform(rng, n, 0.35, 12.0)
        x[:, 3] = _trunc_norm(rng, n, 2.3, 1.15, 0.7, 5.8)
        x[:, 4] = _trunc_norm(rng, n, 2.4, 1.50, -0.5, 6.5)
        x[:, 5] = _trunc_norm(rng, n, 2.0, 1.05, 0.5, 5.5)
        x[:, 7] = _beta_scaled(rng, n, 1.1, 11.0, 0.0, 0.20)
        x[:, 8] = _beta_scaled(rng, n, 0.6, 18.0, 0.0, 0.12)
        x[:, 9] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 1.0)
        x[:, 10] = _beta_scaled(rng, n, 2.2, 3.8, 0.08, 0.70)
        x[:, 11] = _beta_scaled(rng, n, 3.0, 2.8, 0.20, 0.82)
        x[:, 12] = _beta_scaled(rng, n, 2.2, 3.5, 0.10, 0.74)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 36.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.08)
        x[:, 19] = _beta_scaled(rng, n, 0.3, 22.0, 0.0, 0.12)
        x[:, 20] = _beta_scaled(rng, n, 0.6, 12.0, 0.0, 0.24)
        x[:, 22] = _beta_scaled(rng, n, 3.2, 2.0, 0.25, 0.90)
        x[:, 23] = _beta_scaled(rng, n, 3.8, 1.5, 0.40, 1.00)
        x[:, 24] = _trunc_norm(rng, n, 1.25, 0.55, 0.35, 3.0)
        x[:, 25] = _beta_scaled(rng, n, 0.9, 5.0, 0.0, 0.34)
        x[:, 26] = _trunc_norm(rng, n, 2.8, 1.6, 0.5, 8.2)
        x[:, 27] = _beta_scaled(rng, n, 0.25, 25.0, 0.0, 0.08)
        x[:, 28] = _beta_scaled(rng, n, 1.8, 5.4, 0.05, 0.42)
        x[:, 29] = rng.choice([0.0, 1.0 / 6.0, 1.0 / 6.0, 2.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 2.2, 5.0, 0.04, 0.38)
        x[:, 31] = _beta_scaled(rng, n, 0.6, 14.0, 0.0, 0.15)
        x[:, 32] = _beta_scaled(rng, n, 1.2, 8.0, 0.0, 0.22)
        x[:, 33] = _beta_scaled(rng, n, 0.5, 18.0, 0.0, 0.13)
        x[:, 35] = _beta_scaled(rng, n, 0.3, 24.0, 0.0, 0.10)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 41] = _beta_scaled(rng, n, 0.6, 15.0, 0.0, 0.75)
        x[:, 42] = _beta_scaled(rng, n, 0.2, 35.0, 0.0, 0.08)
        x[:, 44] = _beta_scaled(rng, n, 2.0, 5.5, 0.04, 0.38)
        x[:, 45] = _beta_scaled(rng, n, 2.0, 5.5, 0.06, 0.42)
        x[:, 46] = _beta_scaled(rng, n, 1.6, 6.0, 0.04, 0.42)
        x[stress, 30] = np.maximum(x[stress, 30], rng.uniform(0.24, 0.45, size=n_stress))
        x[stress, 33] = np.maximum(x[stress, 33], rng.uniform(0.08, 0.18, size=n_stress))
        return _finalize_window(rng, x, events, hours, 0.93, (0.0, 0.05, 0.95), legacy36_dropout_prob=0.25)

    if archetype == "terraform_apply":
        hours = _log_uniform(rng, n, 0.15, 4.0)
        events = _log_uniform(rng, n, 25.0, 500.0)
        x[:, 3] = _trunc_norm(rng, n, 2.0, 0.95, 0.6, 5.2)
        x[:, 4] = _trunc_norm(rng, n, 1.8, 1.35, -0.5, 5.8)
        x[:, 5] = _trunc_norm(rng, n, 2.4, 1.15, 0.6, 6.0)
        x[:, 7] = _beta_scaled(rng, n, 0.8, 14.0, 0.0, 0.16)
        x[:, 8] = _beta_scaled(rng, n, 0.5, 20.0, 0.0, 0.10)
        x[:, 10] = _beta_scaled(rng, n, 2.0, 4.8, 0.05, 0.52)
        x[:, 11] = _beta_scaled(rng, n, 2.8, 3.2, 0.18, 0.74)
        x[:, 12] = _beta_scaled(rng, n, 3.0, 3.0, 0.18, 0.78)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 8.0, 140.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.15, 32.0, 0.0, 0.05)
        x[:, 19] = _beta_scaled(rng, n, 0.25, 24.0, 0.0, 0.10)
        x[:, 20] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 0.18)
        x[:, 22] = _beta_scaled(rng, n, 1.1, 6.0, 0.0, 0.36)
        x[:, 23] = _beta_scaled(rng, n, 1.1, 5.5, 0.0, 0.42)
        x[:, 24] = _trunc_norm(rng, n, 0.72, 0.40, 0.12, 2.0)
        x[:, 25] = _beta_scaled(rng, n, 1.6, 4.2, 0.04, 0.55)
        x[:, 26] = _trunc_norm(rng, n, 4.2, 2.0, 0.8, 10.5)
        x[:, 28] = _beta_scaled(rng, n, 1.5, 6.2, 0.02, 0.36)
        x[:, 29] = rng.choice([0.0, 1.0 / 6.0, 1.0 / 6.0, 2.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.6, 7.5, 0.02, 0.28)
        x[:, 32] = _beta_scaled(rng, n, 1.2, 8.5, 0.0, 0.22)
        x[:, 33] = _beta_scaled(rng, n, 0.6, 16.0, 0.0, 0.12)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 44] = _beta_scaled(rng, n, 2.6, 4.8, 0.08, 0.45)
        x[:, 45] = _beta_scaled(rng, n, 2.0, 5.5, 0.06, 0.40)
        x[:, 46] = _beta_scaled(rng, n, 1.0, 9.0, 0.0, 0.28)
        x[stress, 44] = np.maximum(x[stress, 44], rng.uniform(0.35, 0.50, size=n_stress))
        return _finalize_window(rng, x, events, hours, 0.94, (0.04, 0.66, 0.30), legacy36_dropout_prob=0.22)

    if archetype == "authorized_pentest_window":
        # Authorized internal/scheduled pentest: elevated failures/denials and target breadth,
        # but from known pre-registered corporate/partner IP during business hours, zero bypass/escape/IOC!
        hours = _log_uniform(rng, n, 0.5, 8.0)
        events = _log_uniform(rng, n, 35.0, 480.0)
        x[:, 3] = _trunc_norm(rng, n, 2.1, 0.95, 0.6, 5.0)
        x[:, 4] = _trunc_norm(rng, n, 2.0, 1.35, -0.5, 5.8)
        x[:, 5] = _trunc_norm(rng, n, 2.4, 1.15, 0.6, 5.8)
        x[:, 7] = _beta_scaled(rng, n, 2.2, 5.0, 0.08, 0.45)
        x[:, 8] = _beta_scaled(rng, n, 1.8, 6.5, 0.04, 0.34)
        x[:, 9] = _beta_scaled(rng, n, 0.6, 12.0, 0.0, 1.5)
        x[:, 10] = _beta_scaled(rng, n, 2.4, 4.0, 0.08, 0.62)
        x[:, 11] = _beta_scaled(rng, n, 2.8, 3.2, 0.16, 0.72)
        x[:, 12] = _beta_scaled(rng, n, 2.8, 3.2, 0.16, 0.74)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 8.0, 95.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.15, 32.0, 0.0, 0.05)
        x[:, 19] = _beta_scaled(rng, n, 0.2, 26.0, 0.0, 0.08)
        x[:, 20] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 0.14)
        x[:, 22] = _beta_scaled(rng, n, 0.9, 7.5, 0.0, 0.28)
        x[:, 23] = _beta_scaled(rng, n, 0.8, 8.0, 0.0, 0.28)
        x[:, 24] = _trunc_norm(rng, n, 0.95, 0.45, 0.22, 2.5)
        x[:, 25] = _beta_scaled(rng, n, 1.4, 4.5, 0.04, 0.48)
        x[:, 26] = _trunc_norm(rng, n, 3.5, 1.7, 0.6, 8.5)
        x[:, 28] = _beta_scaled(rng, n, 1.8, 5.5, 0.04, 0.40)
        x[:, 29] = rng.choice([0.0, 1.0 / 6.0, 1.0 / 6.0, 2.0 / 6.0], size=n).astype(np.float32)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 39] = _beta_scaled(rng, n, 1.2, 8.0, 0.0, 0.28)
        x[:, 40] = _beta_scaled(rng, n, 0.4, 24.0, 0.0, 0.08)
        x[:, 46] = _beta_scaled(rng, n, 1.6, 5.8, 0.04, 0.42)
        return _finalize_window(rng, x, events, hours, 0.90, (0.40, 0.45, 0.15), legacy36_dropout_prob=0.22)

    if archetype == "security_scanner":
        # Scheduled internal vuln/DAST/compliance scanner (regular cadence, known IP, zero bypass/exfil).
        hours = _log_uniform(rng, n, 0.5, 12.0)
        events = _log_uniform(rng, n, 60.0, 1800.0)
        x[:, 3] = _trunc_norm(rng, n, 1.25, 0.45, 0.5, 3.0)
        x[:, 4] = _trunc_norm(rng, n, 0.5, 1.1, -1.8, 3.8)
        x[:, 5] = _trunc_norm(rng, n, 2.2, 1.0, 0.6, 5.5)
        x[:, 7] = _beta_scaled(rng, n, 1.5, 8.0, 0.0, 0.28)
        x[:, 8] = _beta_scaled(rng, n, 1.2, 10.0, 0.0, 0.22)
        x[:, 10] = _beta_scaled(rng, n, 1.0, 12.0, 0.01, 0.20)
        x[:, 11] = _beta_scaled(rng, n, 1.4, 7.0, 0.02, 0.36)
        x[:, 12] = _beta_scaled(rng, n, 2.8, 3.4, 0.15, 0.72)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 10.0, 180.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 17] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.15, 32.0, 0.0, 0.04)
        x[:, 19] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.06)
        x[:, 20] = _beta_scaled(rng, n, 0.25, 22.0, 0.0, 0.10)
        x[:, 22] = _beta_scaled(rng, n, 1.0, 6.5, 0.0, 0.32)
        x[:, 23] = _beta_scaled(rng, n, 2.5, 2.4, 0.15, 0.85)
        x[:, 24] = _trunc_norm(rng, n, 0.22, 0.15, 0.02, 0.65)
        x[:, 25] = _beta_scaled(rng, n, 4.2, 1.8, 0.38, 0.92)
        x[:, 26] = _trunc_norm(rng, n, 2.2, 1.3, 0.3, 6.5)
        x[:, 28] = _beta_scaled(rng, n, 1.1, 8.5, 0.0, 0.25)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0], size=n, p=[0.60, 0.25, 0.15]).astype(np.float32)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 36] = _beta_scaled(rng, n, 3.8, 2.0, 0.32, 0.88)
        x[:, 37] = _beta_scaled(rng, n, 1.4, 4.2, 0.08, 0.44)
        x[:, 40] = _beta_scaled(rng, n, 0.3, 28.0, 0.0, 0.06)
        x[:, 46] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.25)
        return _finalize_window(rng, x, events, hours, 0.94, (0.05, 0.90, 0.05), legacy36_dropout_prob=0.22)

    if archetype == "db_migration":
        hours = _log_uniform(rng, n, 0.25, 6.0)
        events = _log_uniform(rng, n, 20.0, 480.0)
        x[:, 3] = _trunc_norm(rng, n, 2.4, 1.1, 0.7, 5.8)
        x[:, 4] = _trunc_norm(rng, n, 2.3, 1.45, -0.4, 6.2)
        x[:, 5] = _trunc_norm(rng, n, 2.2, 1.05, 0.6, 5.6)
        x[:, 7] = _beta_scaled(rng, n, 0.8, 14.0, 0.0, 0.16)
        x[:, 8] = _beta_scaled(rng, n, 0.45, 22.0, 0.0, 0.08)
        x[:, 10] = _beta_scaled(rng, n, 1.6, 6.0, 0.04, 0.42)
        x[:, 11] = _beta_scaled(rng, n, 2.2, 4.2, 0.10, 0.62)
        x[:, 12] = _beta_scaled(rng, n, 1.8, 5.0, 0.06, 0.54)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 28.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.15, 32.0, 0.0, 0.05)
        x[:, 19] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.08)
        x[:, 20] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 0.14)
        x[:, 22] = _beta_scaled(rng, n, 2.2, 3.2, 0.10, 0.72)
        x[:, 23] = _beta_scaled(rng, n, 3.0, 2.0, 0.25, 0.92)
        x[:, 24] = _trunc_norm(rng, n, 0.80, 0.42, 0.15, 2.2)
        x[:, 25] = _beta_scaled(rng, n, 1.5, 4.2, 0.04, 0.52)
        x[:, 26] = _trunc_norm(rng, n, 3.4, 1.7, 0.5, 8.8)
        x[:, 28] = _beta_scaled(rng, n, 1.5, 6.2, 0.02, 0.36)
        x[:, 29] = rng.choice([0.0, 1.0 / 6.0, 1.0 / 6.0, 2.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.5, 8.0, 0.02, 0.26)
        x[:, 31] = _beta_scaled(rng, n, 1.8, 6.5, 0.04, 0.32)
        x[:, 33] = _beta_scaled(rng, n, 0.6, 16.0, 0.0, 0.12)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 41] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.65)
        x[:, 45] = _beta_scaled(rng, n, 2.6, 4.2, 0.12, 0.52)
        return _finalize_window(rng, x, events, hours, 0.92, (0.08, 0.52, 0.40), legacy36_dropout_prob=0.22)

    if archetype == "vpn_commuter":
        # Traveling executive + corporate VPN commuter (multi-country/network, moderate travel score, benign actions).
        events = _log_uniform(rng, n, 4.0, 140.0)
        hours = _log_uniform(rng, n, 3.0, 72.0)
        x[:, 3] = _trunc_norm(rng, n, 1.2, 0.58, 0.3, 3.4)
        x[:, 4] = _trunc_norm(rng, n, 0.45, 1.25, -1.8, 4.0)
        x[:, 5] = _trunc_norm(rng, n, 1.2, 0.62, 0.3, 3.6)
        x[:, 7] = _beta_scaled(rng, n, 0.8, 13.0, 0.0, 0.18)
        x[:, 8] = _beta_scaled(rng, n, 0.5, 20.0, 0.0, 0.10)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 14.0, 0.0, 1.3)
        x[:, 10] = _beta_scaled(rng, n, 2.0, 4.5, 0.05, 0.66)
        x[:, 11] = _beta_scaled(rng, n, 2.5, 3.4, 0.10, 0.76)
        x[:, 12] = _beta_scaled(rng, n, 2.0, 3.6, 0.05, 0.72)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 40.0))
        x[:, 14] = np.log1p(rng.choice([2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([2, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 2.2, 2.6, 0.12, 0.88)
        x[:, 19] = _beta_scaled(rng, n, 2.4, 2.4, 0.14, 0.88)
        x[:, 20] = _beta_scaled(rng, n, 2.6, 2.0, 0.18, 0.92)
        x[:, 22] = _beta_scaled(rng, n, 2.4, 2.6, 0.12, 0.78)
        x[:, 23] = _beta_scaled(rng, n, 2.2, 2.5, 0.12, 0.80)
        x[:, 24] = _trunc_norm(rng, n, 1.45, 0.58, 0.45, 3.4)
        x[:, 25] = _beta_scaled(rng, n, 0.8, 5.5, 0.0, 0.28)
        x[:, 26] = _trunc_norm(rng, n, 2.2, 1.25, 0.4, 6.5)
        x[:, 27] = _beta_scaled(rng, n, 1.4, 5.2, 0.0, 0.46)
        x[:, 28] = _beta_scaled(rng, n, 1.4, 6.0, 0.0, 0.38)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.46, 0.25, 0.21, 0.08]).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.35, 22.0, 0.0, 0.10)
        x[:, 31] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.15)
        x[:, 32] = _beta_scaled(rng, n, 0.25, 26.0, 0.0, 0.06)
        x[:, 33] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.04)
        x[:, 35] = _beta_scaled(rng, n, 0.25, 26.0, 0.0, 0.08)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 39] = _beta_scaled(rng, n, 0.8, 12.0, 0.0, 0.22)
        x[stress, 27] = np.maximum(x[stress, 27], rng.uniform(0.30, 0.52, size=n_stress))
        return _finalize_window(rng, x, events, hours, 0.88, (0.55, 0.0, 0.45), geo_dropout_prob=0.04, legacy36_dropout_prob=0.25)

    if archetype == "multi_region_failover":
        # Multi-region DR failover / multi-region SaaS traffic across several POPs/networks.
        events = _log_uniform(rng, n, 16.0, 420.0)
        hours = _log_uniform(rng, n, 2.0, 72.0)
        x[:, 3] = _trunc_norm(rng, n, 1.45, 0.68, 0.4, 4.0)
        x[:, 4] = _trunc_norm(rng, n, 0.65, 1.3, -1.6, 4.5)
        x[:, 5] = _trunc_norm(rng, n, 1.50, 0.78, 0.4, 4.2)
        x[:, 7] = _beta_scaled(rng, n, 0.9, 13.0, 0.0, 0.18)
        x[:, 8] = _beta_scaled(rng, n, 0.55, 20.0, 0.0, 0.10)
        x[:, 9] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 1.0)
        x[:, 10] = _beta_scaled(rng, n, 2.0, 4.5, 0.04, 0.62)
        x[:, 11] = _beta_scaled(rng, n, 2.5, 3.5, 0.10, 0.76)
        x[:, 12] = _beta_scaled(rng, n, 2.2, 3.6, 0.08, 0.76)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 65.0))
        x[:, 14] = np.log1p(rng.choice([3, 4, 5, 6, 8, 10], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([2, 3, 4, 5, 6], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.0, 7.5, 0.0, 0.34)
        x[:, 19] = _beta_scaled(rng, n, 1.2, 6.0, 0.0, 0.40)
        x[:, 20] = _beta_scaled(rng, n, 1.5, 5.0, 0.0, 0.48)
        x[:, 22] = _beta_scaled(rng, n, 1.5, 4.8, 0.0, 0.46)
        x[:, 23] = _beta_scaled(rng, n, 1.6, 4.0, 0.0, 0.55)
        x[:, 24] = _trunc_norm(rng, n, 1.30, 0.55, 0.35, 3.2)
        x[:, 25] = _beta_scaled(rng, n, 0.9, 5.0, 0.0, 0.34)
        x[:, 26] = _trunc_norm(rng, n, 2.6, 1.35, 0.4, 7.2)
        x[:, 27] = _beta_scaled(rng, n, 1.2, 6.2, 0.0, 0.36)
        x[:, 28] = _beta_scaled(rng, n, 1.4, 6.0, 0.0, 0.34)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.48, 0.25, 0.20, 0.07]).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.45, 18.0, 0.0, 0.14)
        x[:, 31] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.16)
        x[:, 32] = _beta_scaled(rng, n, 0.35, 22.0, 0.0, 0.10)
        x[:, 33] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.05)
        x[:, 35] = _beta_scaled(rng, n, 0.3, 24.0, 0.0, 0.10)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 44] = _beta_scaled(rng, n, 1.4, 7.5, 0.0, 0.30)
        return _finalize_window(rng, x, events, hours, 0.88, (0.65, 0.22, 0.13), legacy36_dropout_prob=0.25)

    if archetype == "batch_etl":
        # Finance month-end exporter & batch ETL data warehouse sync.
        events = _log_uniform(rng, n, 25.0, 600.0)
        hours = _log_uniform(rng, n, 0.8, 16.0)
        x[:, 3] = _trunc_norm(rng, n, 2.5, 1.15, 0.8, 6.0)
        x[:, 4] = _trunc_norm(rng, n, 2.5, 1.45, 0.0, 6.5)
        x[:, 5] = _trunc_norm(rng, n, 2.3, 1.05, 0.6, 5.5)
        x[:, 7] = _beta_scaled(rng, n, 0.7, 18.0, 0.0, 0.12)
        x[:, 8] = _beta_scaled(rng, n, 0.45, 24.0, 0.0, 0.08)
        x[:, 9] = _beta_scaled(rng, n, 0.25, 22.0, 0.0, 0.7)
        x[:, 10] = _beta_scaled(rng, n, 1.5, 6.5, 0.02, 0.36)
        x[:, 11] = _beta_scaled(rng, n, 2.0, 4.5, 0.08, 0.56)
        x[:, 12] = _beta_scaled(rng, n, 2.0, 4.8, 0.05, 0.55)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 30.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.05)
        x[:, 19] = _beta_scaled(rng, n, 0.2, 26.0, 0.0, 0.08)
        x[:, 20] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 0.14)
        x[:, 22] = _beta_scaled(rng, n, 1.2, 5.5, 0.0, 0.42)
        x[:, 23] = _beta_scaled(rng, n, 1.0, 6.0, 0.0, 0.42)
        x[:, 24] = _trunc_norm(rng, n, 1.15, 0.50, 0.35, 2.8)
        x[:, 25] = _beta_scaled(rng, n, 1.0, 5.0, 0.0, 0.36)
        x[:, 26] = _trunc_norm(rng, n, 2.8, 1.5, 0.5, 7.8)
        x[:, 27] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 28] = _beta_scaled(rng, n, 1.4, 6.5, 0.0, 0.35)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.50, 0.25, 0.20, 0.05]).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.25, 26.0, 0.0, 0.06)
        x[:, 31] = _beta_scaled(rng, n, 3.2, 3.2, 0.16, 0.66)
        x[:, 32] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.05)
        x[:, 33] = _beta_scaled(rng, n, 0.15, 32.0, 0.0, 0.04)
        x[:, 35] = _beta_scaled(rng, n, 0.25, 26.0, 0.0, 0.08)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 45] = _beta_scaled(rng, n, 2.2, 4.8, 0.08, 0.46)
        x[stress, 23] = np.maximum(x[stress, 23], rng.uniform(0.35, 0.70, size=n_stress))
        x[stress, 22] = np.maximum(x[stress, 22], rng.uniform(0.28, 0.60, size=n_stress))
        return _finalize_window(rng, x, events, hours, 0.92, (0.72, 0.20, 0.08), legacy36_dropout_prob=0.25)

    if archetype == "webhook_retries":
        events = _log_uniform(rng, n, 15.0, 380.0)
        hours = _log_uniform(rng, n, 0.3, 12.0)
        x[:, 3] = _trunc_norm(rng, n, 2.2, 1.15, 0.6, 6.0)
        x[:, 4] = _trunc_norm(rng, n, 2.2, 1.55, -0.5, 6.5)
        x[:, 5] = _trunc_norm(rng, n, 2.0, 1.05, 0.5, 5.6)
        x[:, 7] = _beta_scaled(rng, n, 3.0, 2.8, 0.18, 0.70)
        x[:, 8] = _beta_scaled(rng, n, 0.5, 18.0, 0.0, 0.12)
        x[:, 9] = _beta_scaled(rng, n, 0.35, 16.0, 0.0, 0.9)
        x[:, 10] = _beta_scaled(rng, n, 1.2, 8.0, 0.01, 0.28)
        x[:, 11] = _beta_scaled(rng, n, 1.5, 6.5, 0.02, 0.38)
        x[:, 12] = _beta_scaled(rng, n, 1.4, 6.5, 0.02, 0.38)
        x[:, 13] = np.log1p(rng.choice([1, 1, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 19] = _beta_scaled(rng, n, 0.25, 25.0, 0.0, 0.08)
        x[:, 20] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 0.14)
        x[:, 22] = _beta_scaled(rng, n, 1.3, 5.0, 0.0, 0.42)
        x[:, 23] = _beta_scaled(rng, n, 1.8, 2.8, 0.05, 0.72)
        x[:, 24] = _trunc_norm(rng, n, 0.95, 0.48, 0.22, 2.6)
        x[:, 25] = _beta_scaled(rng, n, 1.8, 3.8, 0.05, 0.56)
        x[:, 26] = _trunc_norm(rng, n, 4.8, 2.3, 1.0, 11.5)
        x[:, 27] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 28] = _beta_scaled(rng, n, 1.3, 6.5, 0.0, 0.34)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0], size=n).astype(np.float32)
        x[:, 35] = _beta_scaled(rng, n, 0.35, 20.0, 0.0, 0.14)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[stress, 8] = np.maximum(x[stress, 8], rng.uniform(0.14, 0.36, size=n_stress))
        x[stress, 26] = np.maximum(x[stress, 26], rng.uniform(6.5, 12.5, size=n_stress))
        return _finalize_window(rng, x, events, hours, 0.88, (0.12, 0.88, 0.0), legacy36_dropout_prob=0.25)

    if archetype == "sdk_docs_crawler":
        # Covers both benign SDK/docs crawlers AND healthcheck pollers (high cadence regularity,
        # low action entropy, known baseline & network, zero bypass/exfil/IOC).
        hours = _log_uniform(rng, n, 0.5, 48.0)
        rate = _log_uniform(rng, n, 6.0, 180.0)
        events = np.clip(hours * rate, 12.0, 6000.0)
        x[:, 3] = _trunc_norm(rng, n, 1.10, 0.32, 0.55, 2.6)
        x[:, 4] = _trunc_norm(rng, n, 0.2, 0.95, -1.8, 3.0)
        x[:, 5] = _trunc_norm(rng, n, 1.50, 0.80, 0.4, 4.2)
        x[:, 7] = _beta_scaled(rng, n, 0.5, 22.0, 0.0, 0.10)
        x[:, 8] = _beta_scaled(rng, n, 0.25, 30.0, 0.0, 0.05)
        x[:, 10] = _beta_scaled(rng, n, 0.9, 14.0, 0.005, 0.18)
        x[:, 11] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.28)
        x[:, 12] = _beta_scaled(rng, n, 1.2, 6.5, 0.0, 0.45)
        x[:, 13] = np.log1p(rng.choice([1, 2, 2, 3, 5, 8, 16, 32], size=n).astype(np.float32))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 19] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.08)
        x[:, 20] = _beta_scaled(rng, n, 0.25, 24.0, 0.0, 0.10)
        x[:, 22] = _beta_scaled(rng, n, 1.0, 6.5, 0.0, 0.30)
        x[:, 23] = _beta_scaled(rng, n, 3.0, 2.4, 0.20, 0.80)
        x[:, 24] = _trunc_norm(rng, n, 0.12, 0.09, 0.01, 0.36)
        x[:, 25] = _beta_scaled(rng, n, 5.2, 1.6, 0.48, 0.98)
        x[:, 26] = _trunc_norm(rng, n, 0.75, 0.58, 0.05, 3.0)
        x[:, 28] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.22)
        x[:, 29] = np.zeros(n, dtype=np.float32)
        x[:, 35] = _beta_scaled(rng, n, 0.25, 28.0, 0.0, 0.08)
        _fill_default_v2_signals(rng, x, is_benign=True)
        x[:, 36] = _beta_scaled(rng, n, 4.8, 1.8, 0.42, 0.96)
        x[:, 37] = _beta_scaled(rng, n, 1.2, 4.8, 0.05, 0.38)
        x[:, 45] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.05)
        x[stress, 13] = np.maximum(x[stress, 13], np.log1p(rng.uniform(12.0, 48.0, size=n_stress)))
        x[stress, 12] = np.maximum(x[stress, 12], rng.uniform(0.32, 0.56, size=n_stress))
        return _finalize_window(rng, x, events, hours, 0.92, (0.20, 0.80, 0.0), legacy36_dropout_prob=0.25)

    raise ValueError(f"Unknown hard-negative archetype: {archetype}")


def _sample_attack_class(rng: np.random.Generator, class_name: str, n: int) -> np.ndarray:
    """Generate realistic telemetry for all 15 malicious pattern classes (indices 1..15)."""
    x = np.zeros((n, NUM_FEATURES), dtype=np.float32)

    if class_name == "credential_stuffing_spray":
        events = _log_uniform(rng, n, 18.0, 5000.0)
        hours = _log_uniform(rng, n, 0.05, 12.0)
        x[:, 3] = _log_uniform(rng, n, 2.2, 48.0)
        x[:, 4] = _trunc_norm(rng, n, 10.5, 5.5, 2.2, 24.5)
        x[:, 5] = _log_uniform(rng, n, 2.5, 48.0)
        x[:, 7] = _beta_scaled(rng, n, 4.8, 2.0, 0.38, 0.99)
        x[:, 8] = _beta_scaled(rng, n, 1.3, 4.5, 0.0, 0.45)
        auth_fails = np.maximum(
            5.0, events * np.clip(x[:, 7] * rng.uniform(0.65, 1.0, size=n), 0.28, 0.99)
        )
        x[:, 9] = np.log1p(auth_fails)
        x[:, 10] = _beta_scaled(rng, n, 1.2, 8.5, 0.005, 0.28)
        x[:, 11] = _beta_scaled(rng, n, 1.4, 5.5, 0.02, 0.44)
        x[:, 12] = _beta_scaled(rng, n, 3.0, 2.2, 0.25, 0.98)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 5.0, 900.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 1.0, 140.0))
        x[:, 15] = np.log1p(_log_uniform(rng, n, 1.0, 18.0))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 1.0, 60.0))
        x[:, 17] = np.log1p(_log_uniform(rng, n, 1.0, 24.0))
        x[:, 18] = _beta_scaled(rng, n, 2.0, 2.2, 0.10, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 2.8, 1.8, 0.20, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 3.5, 1.5, 0.35, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 1.5, 2.8, 0.0, 0.95) * (rng.random(n) > 0.22)
        x[:, 22] = _beta_scaled(rng, n, 2.2, 2.4, 0.10, 0.95)
        x[:, 23] = _beta_scaled(rng, n, 2.0, 2.4, 0.08, 0.95)
        x[:, 24] = _trunc_norm(rng, n, 0.50, 0.42, 0.03, 1.8)
        x[:, 25] = _beta_scaled(rng, n, 2.2, 2.5, 0.08, 0.88)
        x[:, 26] = _trunc_norm(rng, n, 10.0, 5.8, 2.0, 27.0)
        x[:, 27] = _beta_scaled(rng, n, 1.0, 4.5, 0.0, 0.55)
        x[:, 28] = _beta_scaled(rng, n, 2.2, 3.0, 0.12, 0.75)
        x[:, 29] = rng.choice([1.0 / 6.0, 2.0 / 6.0, 2.0 / 6.0, 3.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.06)
        x[:, 31] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.06)
        x[:, 32] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 33] = _beta_scaled(rng, n, 0.2, 32.0, 0.0, 0.05)
        x[:, 35] = _beta_scaled(rng, n, 3.0, 2.0, 0.15, 1.0)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 38] = _trunc_norm(rng, n, 7.5, 4.2, 1.0, 19.0)
        x[:, 39] = _beta_scaled(rng, n, 2.2, 3.2, 0.08, 0.78)
        x[:, 43] = _beta_scaled(rng, n, 2.0, 3.0, 0.05, 0.85) * (rng.random(n) > 0.25)
        return _finalize_window(rng, x, events, hours, 0.55, (0.88, 0.08, 0.04), legacy36_dropout_prob=0.25)

    if class_name == "impossible_travel_hijack":
        events = _log_uniform(rng, n, 5.0, 260.0)
        hours = _log_uniform(rng, n, 0.08, 12.0)
        x[:, 3] = _log_uniform(rng, n, 1.2, 16.0)
        x[:, 4] = _trunc_norm(rng, n, 4.8, 3.5, 0.5, 16.5)
        x[:, 5] = _log_uniform(rng, n, 1.1, 14.0)
        x[:, 7] = _beta_scaled(rng, n, 1.3, 6.5, 0.0, 0.42)
        x[:, 8] = _beta_scaled(rng, n, 0.9, 9.0, 0.0, 0.28)
        x[:, 9] = np.log1p(rng.uniform(0.0, 8.0, size=n)) * (rng.random(n) < 0.50)
        x[:, 10] = _beta_scaled(rng, n, 2.5, 3.5, 0.08, 0.76)
        x[:, 11] = _beta_scaled(rng, n, 3.0, 2.8, 0.18, 0.86)
        x[:, 12] = _beta_scaled(rng, n, 2.6, 3.0, 0.14, 0.85)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 80.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 2.0, 16.0))
        x[:, 15] = np.log1p(rng.choice([2, 2, 3, 3, 4, 5, 6], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([2, 3, 4, 5, 6, 8], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 3.6, 2.0, 0.30, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 3.8, 1.8, 0.35, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 4.2, 1.6, 0.40, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 1.2, 3.4, 0.0, 0.85) * (rng.random(n) > 0.35)
        x[:, 22] = _beta_scaled(rng, n, 3.2, 2.0, 0.25, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 2.6, 2.2, 0.15, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 1.1, 0.58, 0.20, 2.9)
        x[:, 25] = _beta_scaled(rng, n, 1.0, 5.0, 0.0, 0.38)
        x[:, 26] = _trunc_norm(rng, n, 3.8, 2.4, 0.7, 13.0)
        x[:, 27] = _beta_scaled(rng, n, 4.8, 1.8, 0.46, 1.0)
        x[:, 28] = _beta_scaled(rng, n, 3.2, 2.4, 0.24, 0.92)
        x[:, 29] = rng.choice([1.0 / 6.0, 2.0 / 6.0, 2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.0, 7.0, 0.0, 0.28)
        x[:, 31] = _beta_scaled(rng, n, 1.2, 6.0, 0.0, 0.34)
        x[:, 32] = _beta_scaled(rng, n, 0.9, 8.0, 0.0, 0.24)
        x[:, 33] = _beta_scaled(rng, n, 0.4, 15.0, 0.0, 0.12)
        x[:, 35] = _beta_scaled(rng, n, 1.1, 4.5, 0.0, 0.55)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 39] = _beta_scaled(rng, n, 3.4, 2.2, 0.25, 0.95)
        x[:, 46] = _beta_scaled(rng, n, 3.2, 2.4, 0.22, 0.92)
        return _finalize_window(rng, x, events, hours, 0.82, (0.64, 0.08, 0.28), geo_dropout_prob=0.0, legacy36_dropout_prob=0.25)

    if class_name == "privilege_escalation_chain":
        events = _log_uniform(rng, n, 8.0, 280.0)
        hours = _log_uniform(rng, n, 0.08, 16.0)
        x[:, 3] = _log_uniform(rng, n, 1.6, 22.0)
        x[:, 4] = _trunc_norm(rng, n, 6.8, 4.0, 1.5, 20.5)
        x[:, 5] = _log_uniform(rng, n, 1.6, 20.0)
        x[:, 7] = _beta_scaled(rng, n, 1.2, 7.0, 0.0, 0.35)
        x[:, 8] = _beta_scaled(rng, n, 2.3, 4.5, 0.04, 0.60)
        x[:, 9] = _beta_scaled(rng, n, 0.6, 12.0, 0.0, 1.8)
        x[:, 10] = _beta_scaled(rng, n, 2.8, 3.0, 0.10, 0.82)
        x[:, 11] = _beta_scaled(rng, n, 4.0, 2.2, 0.30, 0.94)
        x[:, 12] = _beta_scaled(rng, n, 2.8, 3.0, 0.16, 0.84)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 65.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.3, 4.0, 0.0, 0.80)
        x[:, 19] = _beta_scaled(rng, n, 1.9, 3.0, 0.05, 0.92)
        x[:, 20] = _beta_scaled(rng, n, 2.4, 2.4, 0.08, 0.96)
        x[:, 21] = _beta_scaled(rng, n, 0.6, 8.0, 0.0, 0.45) * (rng.random(n) > 0.35)
        x[:, 22] = _beta_scaled(rng, n, 2.8, 2.4, 0.15, 0.96)
        x[:, 23] = _beta_scaled(rng, n, 2.5, 2.4, 0.12, 0.96)
        x[:, 24] = _trunc_norm(rng, n, 0.95, 0.50, 0.18, 2.6)
        x[:, 25] = _beta_scaled(rng, n, 1.1, 4.8, 0.0, 0.42)
        x[:, 26] = _trunc_norm(rng, n, 4.8, 2.8, 0.9, 15.0)
        x[:, 27] = _beta_scaled(rng, n, 0.8, 6.0, 0.0, 0.40)
        x[:, 28] = _beta_scaled(rng, n, 4.4, 2.0, 0.38, 0.99)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 4.2, 2.6, 0.26, 0.88)
        x[:, 31] = _beta_scaled(rng, n, 0.7, 9.5, 0.0, 0.22)
        x[:, 32] = _beta_scaled(rng, n, 1.4, 5.8, 0.0, 0.30)
        x[:, 33] = _beta_scaled(rng, n, 0.8, 8.5, 0.0, 0.20)
        x[:, 35] = _beta_scaled(rng, n, 0.9, 5.0, 0.0, 0.50)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 42] = _beta_scaled(rng, n, 0.8, 9.0, 0.0, 0.26)
        x[:, 44] = _beta_scaled(rng, n, 1.2, 7.0, 0.0, 0.32)
        x[:, 46] = _beta_scaled(rng, n, 3.6, 2.2, 0.28, 0.94)
        return _finalize_window(rng, x, events, hours, 0.80, (0.56, 0.20, 0.24), legacy36_dropout_prob=0.25)

    if class_name == "data_exfiltration_staging":
        events = _log_uniform(rng, n, 35.0, 4500.0)
        hours = _log_uniform(rng, n, 0.15, 24.0)
        x[:, 3] = _log_uniform(rng, n, 3.0, 38.0)
        x[:, 4] = _trunc_norm(rng, n, 9.5, 5.0, 2.8, 23.5)
        x[:, 5] = _log_uniform(rng, n, 3.0, 36.0)
        x[:, 7] = _beta_scaled(rng, n, 0.8, 11.0, 0.0, 0.22)
        x[:, 8] = _beta_scaled(rng, n, 1.3, 7.5, 0.0, 0.32)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 1.4)
        x[:, 10] = _beta_scaled(rng, n, 1.6, 6.0, 0.02, 0.42)
        x[:, 11] = _beta_scaled(rng, n, 2.3, 4.0, 0.10, 0.68)
        x[:, 12] = _beta_scaled(rng, n, 4.5, 2.0, 0.40, 0.99)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 16.0, 1600.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.4, 3.8, 0.0, 0.88)
        x[:, 19] = _beta_scaled(rng, n, 1.8, 3.0, 0.04, 0.95)
        x[:, 20] = _beta_scaled(rng, n, 2.4, 2.4, 0.08, 0.98)
        x[:, 21] = _beta_scaled(rng, n, 0.7, 7.0, 0.0, 0.50) * (rng.random(n) > 0.40)
        x[:, 22] = _beta_scaled(rng, n, 3.4, 2.0, 0.25, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 3.4, 1.8, 0.28, 1.00)
        x[:, 24] = _trunc_norm(rng, n, 0.75, 0.48, 0.10, 2.5)
        x[:, 25] = _beta_scaled(rng, n, 1.6, 3.5, 0.04, 0.68)
        x[:, 26] = _trunc_norm(rng, n, 8.5, 5.0, 1.8, 25.0)
        x[:, 27] = _beta_scaled(rng, n, 0.7, 6.0, 0.0, 0.42)
        x[:, 28] = _beta_scaled(rng, n, 3.4, 2.4, 0.25, 0.90)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.5, 14.0, 0.0, 0.16)
        x[:, 31] = _beta_scaled(rng, n, 4.4, 2.4, 0.26, 0.94)
        x[:, 32] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 0.12)
        x[:, 33] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 0.12)
        x[:, 35] = _beta_scaled(rng, n, 1.0, 4.5, 0.0, 0.58)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 38] = _trunc_norm(rng, n, 6.8, 3.8, 1.0, 18.0)
        x[:, 45] = _beta_scaled(rng, n, 4.6, 1.8, 0.42, 0.98)
        return _finalize_window(rng, x, events, hours, 0.82, (0.55, 0.25, 0.20), legacy36_dropout_prob=0.25)

    if class_name == "lateral_token_abuse":
        events = _log_uniform(rng, n, 18.0, 1600.0)
        hours = _log_uniform(rng, n, 0.15, 24.0)
        x[:, 3] = _log_uniform(rng, n, 2.0, 28.0)
        x[:, 4] = _trunc_norm(rng, n, 7.0, 4.2, 1.5, 20.5)
        x[:, 5] = _log_uniform(rng, n, 2.0, 25.0)
        x[:, 7] = _beta_scaled(rng, n, 1.4, 6.0, 0.0, 0.38)
        x[:, 8] = _beta_scaled(rng, n, 2.2, 4.5, 0.05, 0.55)
        x[:, 9] = _beta_scaled(rng, n, 0.8, 8.0, 0.0, 2.2)
        x[:, 10] = _beta_scaled(rng, n, 2.2, 4.2, 0.04, 0.65)
        x[:, 11] = _beta_scaled(rng, n, 3.0, 3.0, 0.18, 0.84)
        x[:, 12] = _beta_scaled(rng, n, 4.2, 2.2, 0.35, 0.96)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 8.0, 480.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 4.0, 160.0))
        x[:, 15] = np.log1p(_log_uniform(rng, n, 2.0, 24.0))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 3.0, 75.0))
        x[:, 17] = np.log1p(_log_uniform(rng, n, 2.0, 25.0))
        x[:, 18] = _beta_scaled(rng, n, 3.8, 1.8, 0.35, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 4.4, 1.5, 0.42, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 4.8, 1.4, 0.45, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 1.4, 3.2, 0.0, 0.80) * (rng.random(n) > 0.30)
        x[:, 22] = _beta_scaled(rng, n, 2.4, 2.4, 0.12, 0.92)
        x[:, 23] = _beta_scaled(rng, n, 2.4, 2.4, 0.12, 0.92)
        x[:, 24] = _trunc_norm(rng, n, 0.85, 0.50, 0.10, 2.5)
        x[:, 25] = _beta_scaled(rng, n, 1.4, 4.0, 0.0, 0.58)
        x[:, 26] = _trunc_norm(rng, n, 6.0, 3.8, 1.0, 19.0)
        x[:, 27] = _beta_scaled(rng, n, 2.6, 2.8, 0.18, 0.88)
        x[:, 28] = _beta_scaled(rng, n, 3.4, 2.4, 0.25, 0.90)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.8, 9.0, 0.0, 0.22)
        x[:, 31] = _beta_scaled(rng, n, 1.2, 6.5, 0.0, 0.30)
        x[:, 32] = _beta_scaled(rng, n, 0.8, 9.0, 0.0, 0.22)
        x[:, 33] = _beta_scaled(rng, n, 0.4, 15.0, 0.0, 0.12)
        x[:, 35] = _beta_scaled(rng, n, 3.0, 2.2, 0.20, 0.98)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 39] = _beta_scaled(rng, n, 3.6, 2.0, 0.28, 0.94)
        x[:, 43] = _beta_scaled(rng, n, 1.8, 3.5, 0.05, 0.78) * (rng.random(n) > 0.30)
        x[:, 47] = _beta_scaled(rng, n, 2.2, 3.5, 0.10, 0.70)
        return _finalize_window(rng, x, events, hours, 0.80, (0.12, 0.76, 0.12), legacy36_dropout_prob=0.25)

    if class_name == "persistence_backdoor_install":
        events = _log_uniform(rng, n, 4.0, 120.0)
        hours = _log_uniform(rng, n, 0.08, 24.0)
        x[:, 3] = _log_uniform(rng, n, 1.3, 16.0)
        x[:, 4] = _trunc_norm(rng, n, 5.0, 3.2, 1.0, 17.0)
        x[:, 5] = _log_uniform(rng, n, 1.2, 14.0)
        x[:, 7] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.25)
        x[:, 8] = _beta_scaled(rng, n, 1.0, 9.0, 0.0, 0.28)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 1.4)
        x[:, 10] = _beta_scaled(rng, n, 2.8, 3.2, 0.10, 0.84)
        x[:, 11] = _beta_scaled(rng, n, 3.2, 2.8, 0.20, 0.88)
        x[:, 12] = _beta_scaled(rng, n, 2.4, 3.4, 0.10, 0.78)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 35.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.5, 3.6, 0.0, 0.88)
        x[:, 19] = _beta_scaled(rng, n, 2.0, 2.8, 0.05, 0.95)
        x[:, 20] = _beta_scaled(rng, n, 2.5, 2.2, 0.12, 0.98)
        x[:, 21] = _beta_scaled(rng, n, 0.7, 7.0, 0.0, 0.45) * (rng.random(n) > 0.40)
        x[:, 22] = _beta_scaled(rng, n, 3.2, 2.0, 0.22, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 3.0, 2.0, 0.18, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 1.0, 0.52, 0.18, 2.6)
        x[:, 25] = _beta_scaled(rng, n, 1.0, 5.0, 0.0, 0.38)
        x[:, 26] = _trunc_norm(rng, n, 3.4, 2.1, 0.6, 11.5)
        x[:, 27] = _beta_scaled(rng, n, 0.7, 6.5, 0.0, 0.38)
        x[:, 28] = _beta_scaled(rng, n, 4.4, 2.0, 0.36, 0.98)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.4, 5.5, 0.0, 0.32)
        x[:, 31] = _beta_scaled(rng, n, 0.5, 14.0, 0.0, 0.16)
        x[:, 32] = _beta_scaled(rng, n, 4.4, 2.4, 0.26, 0.90)
        x[:, 33] = _beta_scaled(rng, n, 0.7, 10.0, 0.0, 0.22)
        x[:, 35] = _beta_scaled(rng, n, 0.9, 5.0, 0.0, 0.50)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 41] = _beta_scaled(rng, n, 1.4, 6.0, 0.0, 2.2)
        x[:, 47] = _beta_scaled(rng, n, 4.2, 2.0, 0.35, 0.96)
        return _finalize_window(rng, x, events, hours, 0.82, (0.35, 0.28, 0.37), legacy36_dropout_prob=0.25)

    if class_name == "defense_evasion_tamper":
        events = _log_uniform(rng, n, 6.0, 280.0)
        hours = _log_uniform(rng, n, 0.05, 12.0)
        x[:, 3] = _log_uniform(rng, n, 1.8, 22.0)
        x[:, 4] = _trunc_norm(rng, n, 7.0, 4.2, 1.5, 21.0)
        x[:, 5] = _log_uniform(rng, n, 1.8, 20.0)
        x[:, 7] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.28)
        x[:, 8] = _beta_scaled(rng, n, 1.0, 9.0, 0.0, 0.30)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 1.4)
        x[:, 10] = _beta_scaled(rng, n, 2.5, 3.5, 0.08, 0.80)
        x[:, 11] = _beta_scaled(rng, n, 3.2, 2.8, 0.18, 0.88)
        x[:, 12] = _beta_scaled(rng, n, 2.5, 3.2, 0.12, 0.82)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 95.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.3, 4.0, 0.0, 0.82)
        x[:, 19] = _beta_scaled(rng, n, 1.8, 3.0, 0.04, 0.92)
        x[:, 20] = _beta_scaled(rng, n, 2.2, 2.5, 0.08, 0.95)
        x[:, 21] = _beta_scaled(rng, n, 0.7, 7.5, 0.0, 0.48) * (rng.random(n) > 0.40)
        x[:, 22] = _beta_scaled(rng, n, 3.0, 2.2, 0.20, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 2.8, 2.2, 0.16, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 0.85, 0.48, 0.12, 2.4)
        x[:, 25] = _beta_scaled(rng, n, 1.1, 4.8, 0.0, 0.45)
        x[:, 26] = _trunc_norm(rng, n, 5.5, 3.4, 1.0, 18.5)
        x[:, 27] = _beta_scaled(rng, n, 0.6, 7.0, 0.0, 0.38)
        x[:, 28] = _beta_scaled(rng, n, 4.6, 1.8, 0.40, 0.99)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.4, 5.8, 0.0, 0.32)
        x[:, 31] = _beta_scaled(rng, n, 0.6, 12.0, 0.0, 0.18)
        x[:, 32] = _beta_scaled(rng, n, 0.9, 9.0, 0.0, 0.24)
        x[:, 33] = _beta_scaled(rng, n, 4.4, 2.2, 0.28, 0.94)
        x[:, 35] = _beta_scaled(rng, n, 1.0, 5.0, 0.0, 0.55)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 41] = _beta_scaled(rng, n, 1.5, 6.0, 0.0, 2.4)
        x[:, 42] = _beta_scaled(rng, n, 0.8, 8.5, 0.0, 0.28)
        x[:, 44] = _beta_scaled(rng, n, 1.2, 7.0, 0.0, 0.30)
        return _finalize_window(rng, x, events, hours, 0.82, (0.18, 0.27, 0.55), legacy36_dropout_prob=0.25)

    if class_name == "automated_scraping_beaconing":
        events = _log_uniform(rng, n, 50.0, 9000.0)
        hours = _log_uniform(rng, n, 0.25, 48.0)
        x[:, 3] = _log_uniform(rng, n, 2.6, 42.0)
        x[:, 4] = _trunc_norm(rng, n, 9.5, 5.2, 2.5, 24.0)
        x[:, 5] = _log_uniform(rng, n, 2.6, 40.0)
        x[:, 7] = _beta_scaled(rng, n, 1.5, 6.5, 0.0, 0.45)
        x[:, 8] = _beta_scaled(rng, n, 1.6, 5.5, 0.02, 0.50)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 15.0, 0.0, 1.5)
        x[:, 10] = _beta_scaled(rng, n, 1.1, 10.0, 0.005, 0.22)
        x[:, 11] = _beta_scaled(rng, n, 1.4, 6.0, 0.02, 0.40)
        x[:, 12] = _beta_scaled(rng, n, 4.8, 1.8, 0.44, 0.99)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 18.0, 3500.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 1.0, 24.0))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 1.0, 14.0))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.7, 3.0, 0.0, 0.90)
        x[:, 19] = _beta_scaled(rng, n, 2.6, 2.0, 0.16, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 3.0, 1.8, 0.20, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 1.4, 3.0, 0.0, 0.88) * (rng.random(n) > 0.30)
        x[:, 22] = _beta_scaled(rng, n, 2.2, 2.5, 0.08, 0.90)
        x[:, 23] = _beta_scaled(rng, n, 2.4, 2.2, 0.12, 0.92)
        x[:, 24] = _trunc_norm(rng, n, 0.15, 0.12, 0.01, 0.48)
        x[:, 25] = _beta_scaled(rng, n, 4.8, 1.8, 0.48, 0.99)
        x[:, 26] = _trunc_norm(rng, n, 2.5, 1.9, 0.2, 9.5)
        x[:, 27] = _beta_scaled(rng, n, 0.4, 12.0, 0.0, 0.24)
        x[:, 28] = _beta_scaled(rng, n, 2.3, 3.2, 0.10, 0.74)
        x[:, 29] = rng.choice([1.0 / 6.0, 2.0 / 6.0, 2.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.05)
        x[:, 31] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.22)
        x[:, 32] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.05)
        x[:, 33] = _beta_scaled(rng, n, 0.2, 32.0, 0.0, 0.04)
        x[:, 35] = _beta_scaled(rng, n, 1.8, 3.0, 0.05, 0.85)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 36] = _beta_scaled(rng, n, 5.2, 1.6, 0.52, 0.99)
        x[:, 37] = _beta_scaled(rng, n, 1.2, 4.8, 0.04, 0.36)
        x[:, 47] = _beta_scaled(rng, n, 2.2, 3.2, 0.12, 0.72)
        return _finalize_window(rng, x, events, hours, 0.68, (0.54, 0.42, 0.04), legacy36_dropout_prob=0.25)

    if class_name == "supply_chain_deploy_abuse":
        events = _log_uniform(rng, n, 10.0, 360.0)
        hours = _log_uniform(rng, n, 0.12, 16.0)
        x[:, 3] = _log_uniform(rng, n, 1.8, 18.0)
        x[:, 4] = _trunc_norm(rng, n, 6.0, 3.6, 1.4, 18.5)
        x[:, 5] = _log_uniform(rng, n, 1.8, 18.0)
        x[:, 7] = _beta_scaled(rng, n, 1.0, 9.0, 0.0, 0.28)
        x[:, 8] = _beta_scaled(rng, n, 1.0, 9.5, 0.0, 0.28)
        x[:, 9] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 1.1)
        x[:, 10] = _beta_scaled(rng, n, 2.8, 3.0, 0.10, 0.80)
        x[:, 11] = _beta_scaled(rng, n, 4.4, 2.0, 0.38, 0.95)
        x[:, 12] = _beta_scaled(rng, n, 3.2, 2.8, 0.18, 0.86)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 4.0, 70.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 2.3, 2.4, 0.12, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 3.8, 1.7, 0.34, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 4.4, 1.5, 0.40, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 0.9, 6.0, 0.0, 0.55) * (rng.random(n) > 0.38)
        x[:, 22] = _beta_scaled(rng, n, 3.6, 1.8, 0.30, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 3.2, 2.0, 0.25, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 0.60, 0.38, 0.08, 1.9)
        x[:, 25] = _beta_scaled(rng, n, 2.0, 3.0, 0.08, 0.74)
        x[:, 26] = _trunc_norm(rng, n, 5.2, 3.0, 1.0, 16.0)
        x[:, 27] = _beta_scaled(rng, n, 1.2, 4.5, 0.0, 0.54)
        x[:, 28] = _beta_scaled(rng, n, 4.8, 1.8, 0.44, 0.99)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 2.2, 5.8, 0.05, 0.36)
        x[:, 31] = _beta_scaled(rng, n, 1.0, 8.0, 0.0, 0.24)
        x[:, 32] = _beta_scaled(rng, n, 2.4, 5.4, 0.06, 0.40)
        x[:, 33] = _beta_scaled(rng, n, 1.8, 6.2, 0.04, 0.34)
        x[:, 35] = _beta_scaled(rng, n, 2.0, 3.0, 0.08, 0.82)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 41] = _beta_scaled(rng, n, 1.2, 6.5, 0.0, 2.0)
        x[:, 44] = _beta_scaled(rng, n, 1.5, 6.5, 0.0, 0.35)
        return _finalize_window(rng, x, events, hours, 0.86, (0.06, 0.64, 0.30), legacy36_dropout_prob=0.25)

    if class_name == "webhook_replay_flood":
        events = _log_uniform(rng, n, 100.0, 25000.0)
        hours = _log_uniform(rng, n, 0.04, 6.0)
        x[:, 3] = _log_uniform(rng, n, 5.0, 50.0)
        x[:, 4] = _trunc_norm(rng, n, 13.5, 5.8, 4.8, 25.0)
        x[:, 5] = _log_uniform(rng, n, 5.0, 50.0)
        x[:, 7] = _beta_scaled(rng, n, 4.0, 2.4, 0.28, 0.92)
        x[:, 8] = _beta_scaled(rng, n, 2.2, 3.5, 0.08, 0.72)
        x[:, 9] = _beta_scaled(rng, n, 0.5, 12.0, 0.0, 1.8)
        x[:, 10] = _beta_scaled(rng, n, 0.8, 14.0, 0.002, 0.14)
        x[:, 11] = _beta_scaled(rng, n, 1.0, 10.0, 0.0, 0.25)
        x[:, 12] = _beta_scaled(rng, n, 1.1, 8.0, 0.0, 0.32)
        x[:, 13] = np.log1p(rng.choice([1, 1, 2, 3, 4, 6, 8], size=n).astype(np.float32))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 1.0, 35.0))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2, 3, 5], size=n).astype(np.float32))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 1.0, 18.0))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.8, 2.8, 0.04, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 2.8, 2.0, 0.18, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 3.4, 1.8, 0.25, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 1.3, 3.2, 0.0, 0.82) * (rng.random(n) > 0.30)
        x[:, 22] = _beta_scaled(rng, n, 2.2, 2.5, 0.08, 0.95)
        x[:, 23] = _beta_scaled(rng, n, 2.0, 2.5, 0.08, 0.95)
        x[:, 24] = _trunc_norm(rng, n, 0.26, 0.22, 0.01, 0.90)
        x[:, 25] = _beta_scaled(rng, n, 3.2, 2.2, 0.25, 0.96)
        x[:, 26] = _trunc_norm(rng, n, 17.0, 6.2, 6.5, 30.0)
        x[:, 27] = _beta_scaled(rng, n, 0.5, 9.0, 0.0, 0.28)
        x[:, 28] = _beta_scaled(rng, n, 2.6, 3.0, 0.16, 0.82)
        x[:, 29] = rng.choice([1.0 / 6.0, 2.0 / 6.0], size=n).astype(np.float32)
        x[:, 33] = _beta_scaled(rng, n, 0.3, 22.0, 0.0, 0.08)
        x[:, 35] = _beta_scaled(rng, n, 2.6, 2.4, 0.12, 0.95)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 36] = _beta_scaled(rng, n, 4.0, 2.0, 0.35, 0.96)
        x[:, 37] = _beta_scaled(rng, n, 1.2, 4.5, 0.04, 0.40)
        x[:, 38] = _trunc_norm(rng, n, 11.5, 4.5, 3.0, 20.0)
        return _finalize_window(rng, x, events, hours, 0.75, (0.35, 0.65, 0.0), legacy36_dropout_prob=0.25)

    if class_name == "insider_slow_burn_drift":
        events = _log_uniform(rng, n, 35.0, 1100.0)
        hours = _log_uniform(rng, n, 36.0, 168.0)
        long_win = rng.random(n) < 0.15
        if np.any(long_win):
            k = int(np.sum(long_win))
            obs_h = _log_uniform(rng, k, 168.0, 2160.0)
            hours[long_win] = obs_h
            events[long_win] = np.clip(obs_h * _log_uniform(rng, k, 0.2, 4.0), 40.0, 20_000.0)
        x[:, 3] = _trunc_norm(rng, n, 2.1, 0.80, 1.0, 4.5)
        x[:, 4] = _trunc_norm(rng, n, 3.2, 1.5, 1.0, 7.5)
        x[:, 5] = _trunc_norm(rng, n, 2.4, 1.1, 0.9, 6.0)
        x[:, 7] = _beta_scaled(rng, n, 1.0, 10.0, 0.0, 0.24)
        x[:, 8] = _beta_scaled(rng, n, 2.6, 5.5, 0.06, 0.48)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 1.4)
        x[:, 10] = _beta_scaled(rng, n, 2.2, 4.5, 0.04, 0.56)
        x[:, 11] = _beta_scaled(rng, n, 3.4, 2.6, 0.26, 0.86)
        x[:, 12] = _beta_scaled(rng, n, 5.0, 1.8, 0.48, 0.99)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 20.0, 850.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.3, 22.0, 0.0, 0.14)
        x[:, 19] = _beta_scaled(rng, n, 0.4, 18.0, 0.0, 0.18)
        x[:, 20] = _beta_scaled(rng, n, 0.6, 11.0, 0.0, 0.28)
        x[:, 22] = _beta_scaled(rng, n, 3.6, 2.0, 0.28, 0.92)
        x[:, 23] = _beta_scaled(rng, n, 3.6, 2.0, 0.30, 0.94)
        x[:, 24] = _trunc_norm(rng, n, 1.50, 0.58, 0.55, 3.4)
        x[:, 25] = _beta_scaled(rng, n, 0.85, 5.8, 0.0, 0.32)
        x[:, 26] = _trunc_norm(rng, n, 2.2, 1.2, 0.5, 5.8)
        x[:, 27] = _beta_scaled(rng, n, 0.25, 25.0, 0.0, 0.10)
        x[:, 28] = _beta_scaled(rng, n, 3.8, 2.2, 0.30, 0.88)
        x[:, 29] = rng.choice([1.0 / 6.0, 2.0 / 6.0, 3.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.65, 11.0, 0.0, 0.18)
        x[:, 31] = _beta_scaled(rng, n, 2.6, 4.8, 0.10, 0.48)
        x[:, 32] = _beta_scaled(rng, n, 0.55, 13.0, 0.0, 0.14)
        x[:, 33] = _beta_scaled(rng, n, 0.35, 22.0, 0.0, 0.08)
        x[:, 35] = _beta_scaled(rng, n, 0.35, 22.0, 0.0, 0.12)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 38] = _trunc_norm(rng, n, 2.8, 1.4, 0.5, 7.5)
        x[:, 45] = _beta_scaled(rng, n, 4.2, 2.0, 0.35, 0.94)
        x[:, 46] = _beta_scaled(rng, n, 4.4, 1.8, 0.38, 0.96)
        x[:, 47] = _beta_scaled(rng, n, 5.2, 1.6, 0.48, 0.99)
        return _finalize_window(rng, x, events, hours, 0.94, (0.66, 0.04, 0.30), legacy36_dropout_prob=0.25)

    # ---- 4 New v2.0.0 Cross-Layer Attack Classes (12..15) ----

    if class_name == "waf_evasion_origin_probe":
        # WAF rule fuzzing, JA3/User-Agent mutation, followed by post-block origin bypass successes.
        events = _log_uniform(rng, n, 30.0, 3200.0)
        hours = _log_uniform(rng, n, 0.08, 16.0)
        x[:, 3] = _log_uniform(rng, n, 2.4, 34.0)
        x[:, 4] = _trunc_norm(rng, n, 8.8, 4.5, 2.0, 22.0)
        x[:, 5] = _log_uniform(rng, n, 2.5, 34.0)
        x[:, 7] = _beta_scaled(rng, n, 3.0, 3.2, 0.18, 0.72)
        x[:, 8] = _beta_scaled(rng, n, 3.2, 3.0, 0.20, 0.75)
        x[:, 9] = _beta_scaled(rng, n, 0.6, 12.0, 0.0, 1.8)
        x[:, 10] = _beta_scaled(rng, n, 2.0, 4.5, 0.05, 0.60)
        x[:, 11] = _beta_scaled(rng, n, 2.6, 3.4, 0.14, 0.76)
        x[:, 12] = _beta_scaled(rng, n, 3.6, 2.5, 0.26, 0.94)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 6.0, 260.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 2.0, 65.0))
        x[:, 15] = np.log1p(rng.choice([1, 2, 2, 3, 4, 6], size=n).astype(np.float32))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 2.0, 32.0))
        x[:, 17] = np.log1p(_log_uniform(rng, n, 4.0, 48.0))
        x[:, 18] = _beta_scaled(rng, n, 2.6, 2.2, 0.16, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 3.8, 1.7, 0.30, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 4.4, 1.5, 0.40, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 2.2, 2.8, 0.08, 0.92) * (rng.random(n) > 0.20)
        x[:, 22] = _beta_scaled(rng, n, 2.4, 2.5, 0.10, 0.92)
        x[:, 23] = _beta_scaled(rng, n, 2.2, 2.5, 0.10, 0.92)
        x[:, 24] = _trunc_norm(rng, n, 0.45, 0.32, 0.04, 1.6)
        x[:, 25] = _beta_scaled(rng, n, 2.4, 2.8, 0.10, 0.82)
        x[:, 26] = _trunc_norm(rng, n, 9.2, 4.8, 1.8, 24.0)
        x[:, 27] = _beta_scaled(rng, n, 0.9, 5.5, 0.0, 0.46)
        x[:, 28] = _beta_scaled(rng, n, 3.4, 2.4, 0.24, 0.90)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 0.12)
        x[:, 31] = _beta_scaled(rng, n, 1.0, 8.0, 0.0, 0.24)
        x[:, 32] = _beta_scaled(rng, n, 0.3, 20.0, 0.0, 0.08)
        x[:, 33] = _beta_scaled(rng, n, 0.7, 11.0, 0.0, 0.20)
        x[:, 35] = _beta_scaled(rng, n, 2.4, 2.6, 0.12, 0.90)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 36] = _beta_scaled(rng, n, 2.5, 2.6, 0.12, 0.82)
        x[:, 38] = _trunc_norm(rng, n, 6.5, 3.6, 1.0, 17.5)
        x[:, 39] = _beta_scaled(rng, n, 5.4, 1.6, 0.48, 0.99)
        x[:, 40] = _beta_scaled(rng, n, 5.2, 1.6, 0.42, 0.99)
        x[:, 41] = _beta_scaled(rng, n, 0.3, 22.0, 0.0, 0.45)
        x[:, 42] = np.zeros(n, dtype=np.float32)
        x[:, 43] = _beta_scaled(rng, n, 2.8, 2.4, 0.14, 0.92)
        x[:, 44] = _beta_scaled(rng, n, 0.25, 24.0, 0.0, 0.08)
        x[:, 45] = _beta_scaled(rng, n, 2.4, 3.2, 0.12, 0.76)
        x[:, 46] = _beta_scaled(rng, n, 3.2, 2.5, 0.20, 0.88)
        return _finalize_window(
            rng, x, events, hours, 0.72, (0.72, 0.24, 0.04),
            legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0,
        )

    if class_name == "container_runtime_escape":
        # Namespace escape, ptrace/mount/bpf abuse, host pivot with high eBPF EDR alerts.
        events = _log_uniform(rng, n, 12.0, 620.0)
        hours = _log_uniform(rng, n, 0.04, 12.0)
        x[:, 3] = _log_uniform(rng, n, 2.2, 30.0)
        x[:, 4] = _trunc_norm(rng, n, 8.5, 4.4, 2.0, 22.5)
        x[:, 5] = _log_uniform(rng, n, 2.2, 28.0)
        x[:, 7] = _beta_scaled(rng, n, 1.1, 8.0, 0.0, 0.30)
        x[:, 8] = _beta_scaled(rng, n, 1.5, 6.5, 0.02, 0.42)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 1.2)
        x[:, 10] = _beta_scaled(rng, n, 3.0, 2.8, 0.15, 0.85)
        x[:, 11] = _beta_scaled(rng, n, 3.8, 2.2, 0.28, 0.94)
        x[:, 12] = _beta_scaled(rng, n, 3.0, 2.8, 0.18, 0.86)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 4.0, 110.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.2, 4.5, 0.0, 0.72)
        x[:, 19] = _beta_scaled(rng, n, 1.8, 3.2, 0.04, 0.88)
        x[:, 20] = _beta_scaled(rng, n, 2.4, 2.4, 0.10, 0.94)
        x[:, 21] = _beta_scaled(rng, n, 1.2, 4.5, 0.0, 0.72) * (rng.random(n) > 0.30)
        x[:, 22] = _beta_scaled(rng, n, 3.0, 2.2, 0.18, 0.96)
        x[:, 23] = _beta_scaled(rng, n, 2.8, 2.2, 0.16, 0.96)
        x[:, 24] = _trunc_norm(rng, n, 0.62, 0.40, 0.06, 2.0)
        x[:, 25] = _beta_scaled(rng, n, 1.6, 3.8, 0.04, 0.68)
        x[:, 26] = _trunc_norm(rng, n, 7.8, 4.2, 1.4, 22.0)
        x[:, 27] = _beta_scaled(rng, n, 0.5, 8.5, 0.0, 0.30)
        x[:, 28] = _beta_scaled(rng, n, 5.2, 1.6, 0.48, 0.99)
        x[:, 29] = rng.choice([4.0 / 6.0, 5.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 2.6, 3.8, 0.10, 0.54)
        x[:, 31] = _beta_scaled(rng, n, 1.4, 6.5, 0.02, 0.34)
        x[:, 32] = _beta_scaled(rng, n, 2.0, 5.0, 0.06, 0.42)
        x[:, 33] = _beta_scaled(rng, n, 2.2, 4.8, 0.06, 0.44)
        x[:, 35] = _beta_scaled(rng, n, 1.8, 3.5, 0.06, 0.80)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 38] = _trunc_norm(rng, n, 6.5, 3.6, 1.2, 18.0)
        x[:, 40] = _beta_scaled(rng, n, 0.3, 22.0, 0.0, 0.10)
        x[:, 41] = _trunc_norm(rng, n, 5.8, 2.2, 2.0, 10.0)
        x[:, 42] = _beta_scaled(rng, n, 6.0, 1.4, 0.56, 1.0)
        x[:, 43] = _beta_scaled(rng, n, 2.4, 2.8, 0.10, 0.86)
        x[:, 44] = _beta_scaled(rng, n, 2.6, 3.2, 0.12, 0.72)
        x[:, 45] = _beta_scaled(rng, n, 4.4, 1.8, 0.38, 0.98)
        x[:, 46] = _beta_scaled(rng, n, 4.5, 1.8, 0.40, 0.98)
        x[:, 47] = _beta_scaled(rng, n, 2.2, 3.2, 0.10, 0.75)
        return _finalize_window(
            rng, x, events, hours, 0.82, (0.14, 0.62, 0.24),
            legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0,
        )

    if class_name == "cloud_iam_control_plane_takeover":
        # IAM trust policy / STS AssumeRole / K8s ClusterRoleBinding / CloudTrail tamper hijack.
        events = _log_uniform(rng, n, 10.0, 420.0)
        hours = _log_uniform(rng, n, 0.10, 48.0)
        x[:, 3] = _log_uniform(rng, n, 1.8, 24.0)
        x[:, 4] = _trunc_norm(rng, n, 6.8, 3.8, 1.5, 20.0)
        x[:, 5] = _log_uniform(rng, n, 1.8, 22.0)
        x[:, 7] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.26)
        x[:, 8] = _beta_scaled(rng, n, 1.8, 5.5, 0.04, 0.48)
        x[:, 9] = _beta_scaled(rng, n, 0.5, 14.0, 0.0, 1.5)
        x[:, 10] = _beta_scaled(rng, n, 3.0, 2.8, 0.14, 0.84)
        x[:, 11] = _beta_scaled(rng, n, 4.2, 2.0, 0.32, 0.95)
        x[:, 12] = _beta_scaled(rng, n, 3.4, 2.6, 0.22, 0.90)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 5.0, 140.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 2.0, 2.8, 0.08, 0.95)
        x[:, 19] = _beta_scaled(rng, n, 3.0, 2.0, 0.20, 0.98)
        x[:, 20] = _beta_scaled(rng, n, 3.6, 1.8, 0.25, 0.99)
        x[:, 21] = _beta_scaled(rng, n, 1.0, 5.5, 0.0, 0.65) * (rng.random(n) > 0.35)
        x[:, 22] = _beta_scaled(rng, n, 3.6, 1.8, 0.28, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 3.2, 2.0, 0.24, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 0.92, 0.48, 0.14, 2.5)
        x[:, 25] = _beta_scaled(rng, n, 1.2, 4.5, 0.0, 0.48)
        x[:, 26] = _trunc_norm(rng, n, 5.2, 3.0, 0.9, 16.0)
        x[:, 27] = _beta_scaled(rng, n, 1.2, 4.8, 0.0, 0.56)
        x[:, 28] = _beta_scaled(rng, n, 5.0, 1.6, 0.46, 0.99)
        x[:, 29] = rng.choice([4.0 / 6.0, 5.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 3.2, 3.0, 0.18, 0.62)
        x[:, 31] = _beta_scaled(rng, n, 1.0, 8.0, 0.0, 0.24)
        x[:, 32] = _beta_scaled(rng, n, 2.4, 4.4, 0.08, 0.46)
        x[:, 33] = _beta_scaled(rng, n, 2.0, 4.8, 0.06, 0.40)
        x[:, 35] = _beta_scaled(rng, n, 2.0, 3.2, 0.08, 0.85)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 38] = _trunc_norm(rng, n, 4.5, 2.8, 0.5, 14.0)
        x[:, 40] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.06)
        x[:, 41] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.85)
        x[:, 42] = _beta_scaled(rng, n, 0.25, 24.0, 0.0, 0.12)
        x[:, 43] = _beta_scaled(rng, n, 2.2, 3.0, 0.08, 0.84)
        x[:, 44] = _beta_scaled(rng, n, 6.2, 1.4, 0.56, 0.99)
        x[:, 45] = _beta_scaled(rng, n, 5.4, 1.5, 0.50, 0.99)
        x[:, 46] = _beta_scaled(rng, n, 5.0, 1.6, 0.46, 0.99)
        x[:, 47] = _beta_scaled(rng, n, 3.8, 2.2, 0.28, 0.96)
        return _finalize_window(
            rng, x, events, hours, 0.86, (0.24, 0.34, 0.42),
            legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0,
        )

    if class_name == "ai_agent_mcp_abuse":
        # Rogue or prompt-injected AI agent / MCP client: high action+target entropy tool sweep,
        # sharp EWMA burst acceleration, rhythmic spectral cadence, crown-jewel reads, denied boundary probes.
        events = _log_uniform(rng, n, 85.0, 6500.0)
        hours = _log_uniform(rng, n, 0.05, 6.0)
        x[:, 3] = _log_uniform(rng, n, 4.0, 42.0)
        x[:, 4] = _trunc_norm(rng, n, 11.8, 4.8, 3.5, 24.5)
        x[:, 5] = _log_uniform(rng, n, 4.0, 42.0)
        x[:, 7] = _beta_scaled(rng, n, 1.8, 4.8, 0.05, 0.46)
        x[:, 8] = _beta_scaled(rng, n, 2.4, 4.0, 0.08, 0.58)
        x[:, 9] = _beta_scaled(rng, n, 0.3, 18.0, 0.0, 1.0)
        x[:, 10] = _beta_scaled(rng, n, 5.2, 1.8, 0.44, 0.97)
        x[:, 11] = _beta_scaled(rng, n, 6.4, 1.4, 0.66, 0.99)
        x[:, 12] = _beta_scaled(rng, n, 5.6, 1.6, 0.56, 0.99)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 22.0, 1400.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.5, 10.0, 0.0, 0.28)
        x[:, 19] = _beta_scaled(rng, n, 1.2, 4.8, 0.0, 0.60)
        x[:, 20] = _beta_scaled(rng, n, 1.6, 3.6, 0.04, 0.78)
        x[:, 21] = _beta_scaled(rng, n, 0.3, 16.0, 0.0, 0.16)
        x[:, 22] = _beta_scaled(rng, n, 2.8, 2.4, 0.16, 0.92)
        x[:, 23] = _beta_scaled(rng, n, 2.6, 2.4, 0.15, 0.92)
        x[:, 24] = _trunc_norm(rng, n, 0.16, 0.11, 0.01, 0.42)
        x[:, 25] = _beta_scaled(rng, n, 5.2, 1.6, 0.48, 0.98)
        x[:, 26] = _trunc_norm(rng, n, 15.8, 5.5, 5.2, 29.0)
        x[:, 27] = _beta_scaled(rng, n, 0.3, 16.0, 0.0, 0.18)
        x[:, 28] = _beta_scaled(rng, n, 5.2, 1.6, 0.50, 0.99)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.8, 5.5, 0.04, 0.32)
        x[:, 31] = _beta_scaled(rng, n, 2.4, 4.5, 0.08, 0.42)
        x[:, 32] = _beta_scaled(rng, n, 0.9, 9.0, 0.0, 0.18)
        x[:, 33] = _beta_scaled(rng, n, 0.8, 9.5, 0.0, 0.18)
        x[:, 35] = _beta_scaled(rng, n, 1.8, 3.5, 0.06, 0.72)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 36] = _beta_scaled(rng, n, 5.4, 1.6, 0.50, 0.99)
        x[:, 37] = _beta_scaled(rng, n, 1.3, 4.6, 0.05, 0.38)
        x[:, 38] = _trunc_norm(rng, n, 11.5, 4.2, 3.5, 20.0)
        x[:, 39] = _beta_scaled(rng, n, 0.8, 10.0, 0.0, 0.28)
        x[:, 40] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.06)
        x[:, 41] = _beta_scaled(rng, n, 0.4, 18.0, 0.0, 0.70)
        x[:, 42] = np.zeros(n, dtype=np.float32)
        x[:, 43] = _beta_scaled(rng, n, 0.5, 14.0, 0.0, 0.25)
        x[:, 44] = _beta_scaled(rng, n, 1.2, 7.0, 0.0, 0.32)
        x[:, 45] = _beta_scaled(rng, n, 4.8, 1.7, 0.44, 0.98)
        x[:, 46] = _beta_scaled(rng, n, 5.2, 1.6, 0.48, 0.99)
        x[:, 47] = _beta_scaled(rng, n, 1.4, 5.0, 0.04, 0.50)
        return _finalize_window(
            rng, x, events, hours, 0.86, (0.08, 0.70, 0.22),
            legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0,
        )

    raise ValueError(f"Unknown attack class: {class_name}")


def _sample_ood_zero_day(rng: np.random.Generator, family: str, n: int) -> np.ndarray:
    """8 unseen zero-day families NEVER used during training of Head A or Head B."""
    x = np.zeros((n, NUM_FEATURES), dtype=np.float32)

    if family == "ood_cryptomining_control_plane_hijack":
        events = _log_uniform(rng, n, 25.0, 800.0)
        hours = _log_uniform(rng, n, 0.2, 12.0)
        x[:, 3] = _log_uniform(rng, n, 3.5, 32.0)
        x[:, 4] = _trunc_norm(rng, n, 10.5, 4.5, 3.5, 22.0)
        x[:, 5] = _log_uniform(rng, n, 3.5, 32.0)
        x[:, 7] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.38)
        x[:, 8] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.38)
        x[:, 10] = _beta_scaled(rng, n, 2.5, 3.5, 0.10, 0.68)
        x[:, 11] = _beta_scaled(rng, n, 3.5, 2.5, 0.28, 0.85)
        x[:, 12] = _beta_scaled(rng, n, 3.5, 2.5, 0.28, 0.85)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 12.0, 350.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 6.0, 100.0))
        x[:, 15] = np.log1p(_log_uniform(rng, n, 3.0, 18.0))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 5.0, 60.0))
        x[:, 17] = np.log1p(_log_uniform(rng, n, 2.0, 18.0))
        x[:, 18] = _beta_scaled(rng, n, 4.5, 1.6, 0.45, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 4.5, 1.6, 0.45, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 5.0, 1.4, 0.50, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 3.8, 2.0, 0.28, 0.95)
        x[:, 22] = _beta_scaled(rng, n, 3.8, 1.8, 0.35, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 3.5, 1.8, 0.35, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 0.32, 0.22, 0.04, 1.1)
        x[:, 25] = _beta_scaled(rng, n, 3.5, 2.2, 0.30, 0.90)
        x[:, 26] = _trunc_norm(rng, n, 12.0, 5.0, 3.5, 25.0)
        x[:, 27] = _beta_scaled(rng, n, 3.8, 2.0, 0.35, 0.92)
        x[:, 28] = _beta_scaled(rng, n, 4.8, 1.8, 0.45, 0.98)
        x[:, 29] = rng.choice([3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.25)
        x[:, 32] = _beta_scaled(rng, n, 3.8, 2.8, 0.22, 0.52)
        x[:, 33] = _beta_scaled(rng, n, 3.5, 3.0, 0.20, 0.48)
        x[:, 35] = _beta_scaled(rng, n, 4.8, 1.6, 0.48, 1.0)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 41] = _trunc_norm(rng, n, 4.2, 1.8, 1.0, 9.0)
        x[:, 43] = _beta_scaled(rng, n, 4.0, 1.8, 0.35, 0.96)
        x[:, 44] = _beta_scaled(rng, n, 4.2, 1.8, 0.35, 0.95)
        return _finalize_window(rng, x, events, hours, 0.75, (0.10, 0.50, 0.40), legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0)

    if family == "ood_session_fixation_shadow_admin":
        events = _log_uniform(rng, n, 4.0, 30.0)
        hours = _log_uniform(rng, n, 0.02, 0.6)
        x[:, 3] = _log_uniform(rng, n, 3.5, 24.0)
        x[:, 4] = _trunc_norm(rng, n, 8.5, 4.0, 2.5, 19.0)
        x[:, 5] = _log_uniform(rng, n, 3.5, 22.0)
        x[:, 7] = _beta_scaled(rng, n, 0.8, 10.0, 0.0, 0.20)
        x[:, 8] = _beta_scaled(rng, n, 2.2, 4.5, 0.08, 0.50)
        x[:, 10] = _beta_scaled(rng, n, 4.8, 1.8, 0.45, 0.95)
        x[:, 11] = _beta_scaled(rng, n, 5.2, 1.6, 0.55, 0.98)
        x[:, 12] = _beta_scaled(rng, n, 4.0, 2.2, 0.35, 0.92)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 24.0))
        x[:, 14] = np.log1p(rng.choice([2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([2, 3], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([2, 3, 4], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([2, 3, 4], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 4.8, 1.6, 0.50, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 4.8, 1.6, 0.50, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 5.2, 1.5, 0.55, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 2.2, 2.8, 0.10, 0.85) * (rng.random(n) > 0.30)
        x[:, 22] = _beta_scaled(rng, n, 4.8, 1.6, 0.50, 1.0)
        x[:, 23] = _beta_scaled(rng, n, 4.5, 1.6, 0.48, 1.0)
        x[:, 24] = _trunc_norm(rng, n, 0.60, 0.35, 0.10, 1.6)
        x[:, 25] = _beta_scaled(rng, n, 1.2, 4.5, 0.0, 0.40)
        x[:, 26] = _trunc_norm(rng, n, 6.8, 3.2, 1.5, 16.0)
        x[:, 27] = _beta_scaled(rng, n, 4.5, 1.8, 0.45, 0.98)
        x[:, 28] = _beta_scaled(rng, n, 5.8, 1.5, 0.62, 1.0)
        x[:, 29] = rng.choice([4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 3.8, 2.8, 0.25, 0.52)
        x[:, 32] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.20)
        x[:, 33] = _beta_scaled(rng, n, 3.8, 2.8, 0.25, 0.52)
        x[:, 35] = _beta_scaled(rng, n, 2.4, 2.8, 0.15, 0.85)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 39] = _beta_scaled(rng, n, 5.5, 1.4, 0.60, 1.0)
        x[:, 45] = _beta_scaled(rng, n, 5.0, 1.6, 0.50, 0.99)
        x[:, 46] = _beta_scaled(rng, n, 5.5, 1.5, 0.55, 0.99)
        return _finalize_window(rng, x, events, hours, 0.90, (0.90, 0.05, 0.05), legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0)

    if family == "ood_distributed_low_rate_recon_swarm":
        events = _log_uniform(rng, n, 60.0, 900.0)
        hours = _log_uniform(rng, n, 12.0, 96.0)
        x[:, 3] = _log_uniform(rng, n, 1.8, 12.0)
        x[:, 4] = _trunc_norm(rng, n, 5.2, 3.0, 1.0, 14.0)
        x[:, 5] = _log_uniform(rng, n, 2.0, 14.0)
        x[:, 7] = _beta_scaled(rng, n, 2.5, 4.5, 0.10, 0.48)
        x[:, 8] = _beta_scaled(rng, n, 4.0, 2.6, 0.30, 0.80)
        x[:, 10] = _beta_scaled(rng, n, 2.0, 5.0, 0.05, 0.45)
        x[:, 11] = _beta_scaled(rng, n, 2.5, 3.5, 0.15, 0.68)
        x[:, 12] = _beta_scaled(rng, n, 6.0, 1.5, 0.65, 0.99)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 40.0, 800.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 25.0, 300.0))
        x[:, 15] = np.log1p(_log_uniform(rng, n, 8.0, 45.0))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 15.0, 160.0))
        x[:, 17] = np.log1p(_log_uniform(rng, n, 12.0, 100.0))
        x[:, 18] = _beta_scaled(rng, n, 5.0, 1.5, 0.55, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 5.0, 1.5, 0.55, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 5.5, 1.4, 0.60, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 3.2, 2.2, 0.25, 0.92) * (rng.random(n) > 0.25)
        x[:, 22] = _beta_scaled(rng, n, 2.8, 2.4, 0.20, 0.90)
        x[:, 23] = _beta_scaled(rng, n, 2.8, 2.4, 0.20, 0.90)
        x[:, 24] = _trunc_norm(rng, n, 0.18, 0.12, 0.02, 0.45)
        x[:, 25] = _beta_scaled(rng, n, 4.5, 1.8, 0.45, 0.95)
        x[:, 26] = _trunc_norm(rng, n, 9.5, 4.0, 2.5, 20.0)
        x[:, 27] = _beta_scaled(rng, n, 3.8, 2.2, 0.30, 0.90)
        x[:, 28] = _beta_scaled(rng, n, 3.8, 2.2, 0.30, 0.90)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0], size=n).astype(np.float32)
        x[:, 31] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.25)
        x[:, 35] = _beta_scaled(rng, n, 5.5, 1.5, 0.60, 1.0)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 36] = _beta_scaled(rng, n, 5.0, 1.6, 0.50, 0.98)
        x[:, 39] = _beta_scaled(rng, n, 5.0, 1.6, 0.50, 0.98)
        x[:, 43] = _beta_scaled(rng, n, 4.2, 1.8, 0.35, 0.96)
        return _finalize_window(rng, x, events, hours, 0.70, (0.75, 0.25, 0.0), legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0)

    if family == "ood_stealth_token_minting_drift":
        events = _log_uniform(rng, n, 12.0, 140.0)
        hours = _log_uniform(rng, n, 12.0, 96.0)
        x[:, 3] = _trunc_norm(rng, n, 2.0, 0.9, 0.8, 5.0)
        x[:, 4] = _trunc_norm(rng, n, 3.2, 1.8, 0.2, 8.5)
        x[:, 5] = _trunc_norm(rng, n, 2.2, 1.1, 0.7, 6.0)
        x[:, 7] = _beta_scaled(rng, n, 1.0, 10.0, 0.0, 0.22)
        x[:, 8] = _beta_scaled(rng, n, 2.0, 5.5, 0.05, 0.45)
        x[:, 10] = _beta_scaled(rng, n, 3.5, 2.5, 0.25, 0.85)
        x[:, 11] = _beta_scaled(rng, n, 4.5, 1.8, 0.45, 0.95)
        x[:, 12] = _beta_scaled(rng, n, 3.5, 2.5, 0.25, 0.88)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 6.0, 80.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.3, 20.0, 0.0, 0.15)
        x[:, 19] = _beta_scaled(rng, n, 0.8, 8.0, 0.0, 0.40)
        x[:, 20] = _beta_scaled(rng, n, 1.4, 5.0, 0.05, 0.65)
        x[:, 22] = _beta_scaled(rng, n, 3.2, 2.2, 0.25, 0.90)
        x[:, 23] = _beta_scaled(rng, n, 3.0, 2.2, 0.20, 0.90)
        x[:, 24] = _trunc_norm(rng, n, 0.35, 0.25, 0.05, 1.2)
        x[:, 25] = _beta_scaled(rng, n, 3.5, 2.2, 0.35, 0.90)
        x[:, 26] = _trunc_norm(rng, n, 4.5, 2.5, 1.0, 12.0)
        x[:, 27] = _beta_scaled(rng, n, 0.3, 20.0, 0.0, 0.15)
        x[:, 28] = _beta_scaled(rng, n, 5.0, 1.6, 0.50, 0.98)
        x[:, 29] = rng.choice([4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 2.8, 4.5, 0.14, 0.40)
        x[:, 31] = _beta_scaled(rng, n, 2.0, 5.5, 0.08, 0.30)
        x[:, 32] = _beta_scaled(rng, n, 3.2, 4.0, 0.16, 0.44)
        x[:, 33] = _beta_scaled(rng, n, 2.2, 5.5, 0.08, 0.30)
        x[:, 35] = _beta_scaled(rng, n, 3.0, 2.5, 0.25, 0.90)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 45] = _beta_scaled(rng, n, 5.0, 1.6, 0.48, 0.98)
        x[:, 46] = _beta_scaled(rng, n, 5.0, 1.6, 0.48, 0.98)
        x[:, 47] = _beta_scaled(rng, n, 5.8, 1.4, 0.60, 0.99)
        return _finalize_window(rng, x, events, hours, 0.92, (0.30, 0.55, 0.15), legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0)

    if family == "ood_kernel_ebpf_rootkit_beacon":
        events = _log_uniform(rng, n, 8.0, 90.0)
        hours = _log_uniform(rng, n, 12.0, 120.0)
        x[:, 3] = _trunc_norm(rng, n, 1.4, 0.6, 0.5, 3.5)
        x[:, 4] = _trunc_norm(rng, n, 2.2, 1.4, 0.0, 6.5)
        x[:, 5] = _trunc_norm(rng, n, 1.6, 0.7, 0.5, 4.0)
        x[:, 10] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.45)
        x[:, 11] = _beta_scaled(rng, n, 2.2, 4.0, 0.12, 0.65)
        x[:, 12] = _beta_scaled(rng, n, 2.0, 4.5, 0.10, 0.60)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 24.0))
        x[:, 14] = np.log1p(rng.choice([1, 2], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 17] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 24] = _trunc_norm(rng, n, 0.05, 0.03, 0.01, 0.14)
        x[:, 25] = _beta_scaled(rng, n, 7.0, 1.2, 0.78, 1.0)
        x[:, 26] = _trunc_norm(rng, n, 1.2, 0.6, 0.2, 3.5)
        x[:, 28] = _beta_scaled(rng, n, 5.5, 1.5, 0.55, 0.99)
        x[:, 29] = rng.choice([5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 32] = _beta_scaled(rng, n, 3.5, 3.2, 0.22, 0.58)
        x[:, 33] = _beta_scaled(rng, n, 3.5, 3.2, 0.22, 0.58)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 36] = _beta_scaled(rng, n, 7.5, 1.2, 0.80, 1.0)
        x[:, 37] = _beta_scaled(rng, n, 1.0, 8.0, 0.01, 0.18)
        x[:, 41] = _trunc_norm(rng, n, 6.5, 2.0, 2.5, 10.0)
        x[:, 42] = _beta_scaled(rng, n, 7.0, 1.2, 0.72, 1.0)
        x[:, 47] = _beta_scaled(rng, n, 6.5, 1.3, 0.68, 1.0)
        return _finalize_window(rng, x, events, hours, 0.90, (0.05, 0.65, 0.30), legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0)

    if family == "ood_cross_tenant_sidechannel_oracle":
        events = _log_uniform(rng, n, 180.0, 4000.0)
        hours = _log_uniform(rng, n, 0.5, 18.0)
        x[:, 3] = _log_uniform(rng, n, 3.0, 26.0)
        x[:, 4] = _trunc_norm(rng, n, 8.5, 4.0, 2.5, 20.0)
        x[:, 5] = _log_uniform(rng, n, 3.5, 28.0)
        x[:, 7] = _beta_scaled(rng, n, 0.3, 25.0, 0.0, 0.06)
        x[:, 8] = _beta_scaled(rng, n, 0.3, 25.0, 0.0, 0.06)
        x[:, 10] = _beta_scaled(rng, n, 1.0, 12.0, 0.01, 0.18)
        x[:, 11] = _beta_scaled(rng, n, 1.0, 10.0, 0.02, 0.25)
        x[:, 12] = _beta_scaled(rng, n, 7.0, 1.2, 0.78, 1.0)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 80.0, 2400.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 8.0, 90.0))
        x[:, 15] = np.log1p(_log_uniform(rng, n, 2.0, 12.0))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 5.0, 40.0))
        x[:, 17] = np.log1p(_log_uniform(rng, n, 10.0, 80.0))
        x[:, 18] = _beta_scaled(rng, n, 3.5, 2.0, 0.30, 0.96)
        x[:, 19] = _beta_scaled(rng, n, 4.2, 1.8, 0.40, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 4.8, 1.5, 0.50, 1.0)
        x[:, 24] = _trunc_norm(rng, n, 0.08, 0.05, 0.01, 0.22)
        x[:, 25] = _beta_scaled(rng, n, 6.2, 1.4, 0.68, 1.0)
        x[:, 26] = _trunc_norm(rng, n, 14.0, 4.5, 4.5, 26.0)
        x[:, 28] = _beta_scaled(rng, n, 4.5, 1.8, 0.42, 0.98)
        x[:, 29] = rng.choice([3.0 / 6.0, 4.0 / 6.0], size=n).astype(np.float32)
        x[:, 35] = _beta_scaled(rng, n, 5.2, 1.5, 0.55, 1.0)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 36] = _beta_scaled(rng, n, 6.8, 1.2, 0.72, 1.0)
        x[:, 37] = _beta_scaled(rng, n, 1.0, 6.5, 0.02, 0.22)
        x[:, 39] = _beta_scaled(rng, n, 6.4, 1.2, 0.68, 1.0)
        x[:, 40] = _beta_scaled(rng, n, 4.8, 1.8, 0.42, 0.96)
        x[:, 45] = _beta_scaled(rng, n, 5.8, 1.4, 0.58, 1.0)
        x[:, 46] = _beta_scaled(rng, n, 5.8, 1.4, 0.58, 1.0)
        return _finalize_window(rng, x, events, hours, 0.80, (0.50, 0.50, 0.0), legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0)

    if family == "ood_ci_artifact_poisoning_sleeper":
        events = _log_uniform(rng, n, 24.0, 260.0)
        hours = _log_uniform(rng, n, 48.0, 168.0)
        x[:, 3] = _trunc_norm(rng, n, 2.2, 0.9, 0.9, 5.5)
        x[:, 4] = _trunc_norm(rng, n, 4.5, 2.2, 1.0, 11.0)
        x[:, 5] = _trunc_norm(rng, n, 2.6, 1.2, 0.9, 6.5)
        x[:, 10] = _beta_scaled(rng, n, 4.2, 2.0, 0.35, 0.92)
        x[:, 11] = _beta_scaled(rng, n, 5.4, 1.6, 0.55, 0.98)
        x[:, 12] = _beta_scaled(rng, n, 4.8, 1.8, 0.45, 0.96)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 12.0, 160.0))
        x[:, 14] = np.log1p(rng.choice([1, 2], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 17] = np.log1p(rng.choice([2, 3, 4], size=n).astype(np.float32))
        x[:, 22] = _beta_scaled(rng, n, 4.5, 1.6, 0.45, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 4.8, 1.5, 0.50, 1.0)
        x[:, 28] = _beta_scaled(rng, n, 5.8, 1.4, 0.62, 1.0)
        x[:, 29] = rng.choice([5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 2.5, 4.2, 0.12, 0.36)
        x[:, 32] = _beta_scaled(rng, n, 3.0, 3.6, 0.16, 0.44)
        x[:, 33] = _beta_scaled(rng, n, 2.6, 4.0, 0.12, 0.38)
        x[:, 35] = _beta_scaled(rng, n, 3.8, 2.0, 0.32, 0.92)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 38] = _trunc_norm(rng, n, 11.0, 3.8, 4.0, 19.5)
        x[:, 44] = _beta_scaled(rng, n, 5.2, 1.6, 0.48, 0.96)
        x[:, 45] = _beta_scaled(rng, n, 5.6, 1.5, 0.55, 0.99)
        x[:, 46] = _beta_scaled(rng, n, 5.4, 1.5, 0.52, 0.99)
        x[:, 47] = _beta_scaled(rng, n, 6.5, 1.3, 0.68, 1.0)
        return _finalize_window(rng, x, events, hours, 0.94, (0.05, 0.75, 0.20), legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0)

    if family == "ood_dns_tunneling_slow_exfil_mesh":
        events = _log_uniform(rng, n, 140.0, 2200.0)
        hours = _log_uniform(rng, n, 24.0, 168.0)
        x[:, 3] = _trunc_norm(rng, n, 2.4, 1.0, 0.9, 6.0)
        x[:, 4] = _trunc_norm(rng, n, 4.2, 2.0, 1.0, 10.5)
        x[:, 5] = _trunc_norm(rng, n, 2.8, 1.3, 1.0, 7.0)
        x[:, 7] = _beta_scaled(rng, n, 0.5, 20.0, 0.0, 0.10)
        x[:, 8] = _beta_scaled(rng, n, 0.5, 20.0, 0.0, 0.10)
        x[:, 10] = _beta_scaled(rng, n, 0.8, 14.0, 0.005, 0.15)
        x[:, 11] = _beta_scaled(rng, n, 0.9, 12.0, 0.01, 0.22)
        x[:, 12] = _beta_scaled(rng, n, 6.8, 1.2, 0.72, 1.0)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 120.0, 1800.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 21] = _beta_scaled(rng, n, 4.8, 1.6, 0.45, 0.99)
        x[:, 24] = _trunc_norm(rng, n, 0.06, 0.04, 0.01, 0.16)
        x[:, 25] = _beta_scaled(rng, n, 7.2, 1.2, 0.78, 1.0)
        x[:, 26] = _trunc_norm(rng, n, 1.5, 0.8, 0.2, 4.5)
        x[:, 28] = _beta_scaled(rng, n, 4.2, 1.8, 0.38, 0.96)
        x[:, 29] = rng.choice([3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0], size=n).astype(np.float32)
        x[:, 31] = _beta_scaled(rng, n, 4.2, 2.2, 0.30, 0.86)
        x[:, 35] = _beta_scaled(rng, n, 5.8, 1.4, 0.62, 1.0)
        _fill_default_v2_signals(rng, x, is_benign=False)
        x[:, 36] = _beta_scaled(rng, n, 7.8, 1.2, 0.82, 1.0)
        x[:, 37] = _beta_scaled(rng, n, 0.9, 8.5, 0.01, 0.16)
        x[:, 43] = _beta_scaled(rng, n, 5.8, 1.4, 0.56, 1.0)
        x[:, 45] = _beta_scaled(rng, n, 5.2, 1.6, 0.48, 0.98)
        x[:, 47] = _beta_scaled(rng, n, 6.2, 1.4, 0.65, 1.0)
        return _finalize_window(rng, x, events, hours, 0.88, (0.20, 0.65, 0.15), legacy36_dropout_prob=0.0, partial_sensor_dropout_prob=0.0)

    raise ValueError(f"Unknown OOD family: {family}")


def generate_datasets(seed: int, scale: float = 1.0) -> dict[str, Any]:
    """Generate stratified train/val/test datasets (>= 320,000 windows) + 8,000 OOD windows."""
    rng = np.random.default_rng(seed)

    # Default scale=1.0:
    #   Benign: 42,000 ordinary + 14 * 6,000 hard-negatives = 126,000 benign windows
    #   Attacks: 15 * 13,600 = 204,000 malicious windows
    #   Total labeled: 330,000 windows (>= 320,000 target!)
    #   OOD zero-days: 8 * 1,000 = 8,000 unseen zero-day windows
    n_ordinary = int(round(42_000 * scale))
    n_hard_neg_each = int(round(6_000 * scale))
    n_attack_each = int(round(13_600 * scale))
    n_ood_each = int(round(1_000 * scale))

    splits: dict[str, list[np.ndarray]] = {
        "X_train": [],
        "y_train": [],
        "sub_train": [],
        "X_val": [],
        "y_val": [],
        "sub_val": [],
        "X_test": [],
        "y_test": [],
        "sub_test": [],
    }

    def split_array(features: np.ndarray) -> dict[str, np.ndarray]:
        m = len(features)
        perm = rng.permutation(m)
        shuffled = features[perm]
        n_train = int(m * 0.70)
        n_val = int(m * 0.15)
        return {
            "train": shuffled[:n_train],
            "val": shuffled[n_train : n_train + n_val],
            "test": shuffled[n_train + n_val :],
        }

    def append_split(split_name: str, arr: np.ndarray, label: int, sub_name: str) -> None:
        splits[f"X_{split_name}"].append(arr)
        splits[f"y_{split_name}"].append(np.full(len(arr), label, dtype=np.int64))
        splits[f"sub_{split_name}"].append(np.full(len(arr), sub_name, dtype=object))

    # 1) Partition ALL benign source windows (ordinary + 14 hard-negative archetypes)
    #    into disjoint train/val/test splits BEFORE selecting any blend donors.
    benign_ordinary_splits = split_array(_sample_benign_ordinary(rng, n_ordinary))
    for split_name in ("train", "val", "test"):
        append_split(split_name, benign_ordinary_splits[split_name], 0, "ordinary_routine_user")

    hard_neg_splits: dict[str, list[np.ndarray]] = {"train": [], "val": [], "test": []}
    for arch in HARD_NEGATIVE_ARCHETYPES:
        arch_splits = split_array(_sample_hard_negative(rng, arch, n_hard_neg_each))
        for split_name in ("train", "val", "test"):
            hard_neg_splits[split_name].append(arch_splits[split_name])
            append_split(split_name, arch_splits[split_name], 0, arch)

    # 2) Partition ALL 15 base attack pools into disjoint train/val/test splits
    #    BEFORE generating stealthy or multi-tactic blended mixtures.
    attack_splits: dict[int, dict[str, np.ndarray]] = {}
    for class_idx in range(1, NUM_CLASSES):
        cname = BEHAVIORAL_PATTERN_CLASSES[class_idx]
        attack_splits[class_idx] = split_array(_sample_attack_class(rng, cname, n_attack_each))

    # Neighboring attack pairs that legitimately co-occur in real multi-stage incidents.
    neighbors: dict[int, tuple[int, ...]] = {
        1: (8, 10, 12),    # credential_stuffing <-> scraping, webhook_replay, waf_evasion
        2: (5, 3, 14),     # impossible_travel <-> lateral_token, priv_esc, cloud_iam
        3: (6, 7, 13, 14), # priv_esc <-> persistence, evasion, container_escape, cloud_iam
        4: (11, 8, 15),    # data_exfil <-> insider_slow_burn, scraping, ai_agent_mcp
        5: (2, 8, 9, 12),  # lateral_token <-> impossible_travel, scraping, supply_chain, waf
        6: (3, 7, 9, 14),  # persistence <-> priv_esc, evasion, supply_chain, cloud_iam
        7: (3, 6, 13, 14), # defense_evasion <-> priv_esc, persistence, container_escape, cloud_iam
        8: (1, 4, 12, 15), # scraping <-> stuffing, exfil, waf_evasion, ai_agent_mcp
        9: (3, 6, 7, 14),  # supply_chain <-> priv_esc, persistence, evasion, cloud_iam
        10: (1, 8, 12),    # webhook_replay <-> stuffing, scraping, waf_evasion
        11: (4, 3, 14),    # insider_slow_burn <-> data_exfil, priv_esc, cloud_iam
        12: (1, 8, 10),    # waf_evasion <-> stuffing, scraping, webhook_replay
        13: (3, 7, 14),    # container_escape <-> priv_esc, defense_evasion, cloud_iam
        14: (3, 6, 7, 13), # cloud_iam <-> priv_esc, persistence, defense_evasion, container_escape
        15: (4, 8, 9),     # ai_agent_mcp <-> data_exfil, scraping, supply_chain
    }

    # Build split-isolated benign donor pools strictly from each split's own windows
    # (~47% ordinary routine, ~53% hard-negative archetypes, zero cross-split reuse).
    benign_mix_ref_by_split: dict[str, np.ndarray] = {}
    for split_name in ("train", "val", "test"):
        ord_part = benign_ordinary_splits[split_name]
        hn_parts = []
        for p in hard_neg_splits[split_name]:
            hn_take = min(len(p), max(1, int(round(len(p) * 0.56))))
            hn_parts.append(p[:hn_take])
        benign_mix_ref_by_split[split_name] = np.concatenate([ord_part, *hn_parts], axis=0)

    # 3) Generate train mixtures strictly from train donors, val mixtures strictly from
    #    val donors, and test mixtures strictly from test donors.
    for split_name in ("train", "val", "test"):
        benign_mix_ref = benign_mix_ref_by_split[split_name]
        for class_idx in range(1, NUM_CLASSES):
            cname = BEHAVIORAL_PATTERN_CLASSES[class_idx]
            arr = attack_splits[class_idx][split_name].copy()
            m_split = len(arr)

            # 1) 12% attenuated/stealthy samples blended partially toward same-split benign telemetry.
            n_stealth = int(0.12 * m_split)
            if n_stealth > 0 and len(benign_mix_ref) > 0:
                b_idx = rng.integers(0, len(benign_mix_ref), size=n_stealth)
                alpha = rng.uniform(0.15, 0.36, size=(n_stealth, 1)).astype(np.float32)
                blended = (1.0 - alpha) * arr[:n_stealth] + alpha * benign_mix_ref[b_idx]
                blended[:, 6] = arr[:n_stealth, 6]
                blended[:, 34] = arr[:n_stealth, 34]
                blended[:, 29] = np.round(np.clip(blended[:, 29], 0.0, 1.0) * 6.0) / 6.0
                arr[:n_stealth] = np.clip(blended, FEATURE_MIN, FEATURE_MAX)

            # 2) 10% multi-tactic blended samples sharing secondary signals with same-split neighbors.
            n_multi = int(0.10 * m_split)
            if n_multi > 0:
                start = n_stealth
                end = min(m_split, n_stealth + n_multi)
                count = end - start
                nbr_choices = neighbors[class_idx]
                nbr_cls = rng.choice(nbr_choices, size=count)
                nbr_rows = np.empty((count, NUM_FEATURES), dtype=np.float32)
                for idx_k, c_nbr in enumerate(nbr_cls):
                    nbr_pool = attack_splits[int(c_nbr)][split_name]
                    r_idx = int(rng.integers(0, len(nbr_pool)))
                    nbr_rows[idx_k] = nbr_pool[r_idx]
                beta = rng.uniform(0.15, 0.34, size=(count, 1)).astype(np.float32)
                multi = (1.0 - beta) * arr[start:end] + beta * nbr_rows
                multi[:, 6] = arr[start:end, 6]
                multi[:, 34] = arr[start:end, 34]
                multi[:, 29] = np.round(np.clip(multi[:, 29], 0.0, 1.0) * 6.0) / 6.0
                arr[start:end] = np.clip(multi, FEATURE_MIN, FEATURE_MAX)

            append_split(split_name, arr, class_idx, cname)

    out: dict[str, Any] = {}
    for split_name in ("train", "val", "test"):
        X = np.concatenate(splits[f"X_{split_name}"], axis=0)
        y = np.concatenate(splits[f"y_{split_name}"], axis=0)
        sub = np.concatenate(splits[f"sub_{split_name}"], axis=0)
        perm = rng.permutation(len(X))
        out[f"X_{split_name}"] = X[perm]
        out[f"y_{split_name}"] = y[perm]
        out[f"sub_{split_name}"] = sub[perm]

    ood_X_list = []
    ood_sub_list = []
    for fam in OOD_ZERO_DAY_FAMILIES:
        arr = _sample_ood_zero_day(rng, fam, n_ood_each)
        ood_X_list.append(arr)
        ood_sub_list.append(np.full(len(arr), fam, dtype=object))
    out["X_ood"] = np.concatenate(ood_X_list, axis=0)
    out["sub_ood"] = np.concatenate(ood_sub_list, axis=0)
    return out


# ---------------------------------------------------------------------------
# Head A: 3-Member Diverse Calibrated Deep Ensemble Architectures
# ---------------------------------------------------------------------------


class SEResMLPClassifier(nn.Module):
    """Member 0 (se_resmlp): Bottleneck Residual + Squeeze-Excitation channel gate."""

    def __init__(self, in_dim: int = NUM_FEATURES, num_classes: int = NUM_CLASSES) -> None:
        super().__init__()
        self.fc_in = nn.Linear(in_dim, 128)
        self.ln_in = nn.LayerNorm(128, eps=LAYERNORM_EPS)
        self.drop_in = nn.Dropout(0.10)

        self.fc_res1 = nn.Linear(128, 32)
        self.ln_res1 = nn.LayerNorm(32, eps=LAYERNORM_EPS)
        self.drop_res = nn.Dropout(0.10)
        self.fc_res2 = nn.Linear(32, 128)

        self.se_fc1 = nn.Linear(128, 32)
        self.se_fc2 = nn.Linear(32, 128)
        self.ln_res2 = nn.LayerNorm(128, eps=LAYERNORM_EPS)

        self.fc_mid = nn.Linear(128, 64)
        self.ln_mid = nn.LayerNorm(64, eps=LAYERNORM_EPS)
        self.drop_mid = nn.Dropout(0.08)

        self.fc_out = nn.Linear(64, num_classes)
        self.gelu = nn.GELU(approximate="tanh")

    def forward(self, z: torch.Tensor) -> torch.Tensor:
        h0 = self.drop_in(self.gelu(self.ln_in(self.fc_in(z))))
        r = self.drop_res(self.gelu(self.ln_res1(self.fc_res1(h0))))
        u2 = self.fc_res2(r)
        se_gate = torch.sigmoid(self.se_fc2(self.gelu(self.se_fc1(u2))))
        h1 = self.ln_res2(h0 + u2 * se_gate)
        h2 = self.drop_mid(self.gelu(self.ln_mid(self.fc_mid(h1))))
        return self.fc_out(h2)


class GatedResMLPClassifier(nn.Module):
    """Member 1 (gated_resmlp): Gated Residual Block (value * sigmoid(gate) + skip) -> LN."""

    def __init__(self, in_dim: int = NUM_FEATURES, num_classes: int = NUM_CLASSES) -> None:
        super().__init__()
        self.fc_in = nn.Linear(in_dim, 112)
        self.ln_in = nn.LayerNorm(112, eps=LAYERNORM_EPS)
        self.drop_in = nn.Dropout(0.10)

        self.fc_val = nn.Linear(112, 112)
        self.ln_val = nn.LayerNorm(112, eps=LAYERNORM_EPS)
        self.drop_val = nn.Dropout(0.10)
        self.fc_gate = nn.Linear(112, 112)
        self.ln_res = nn.LayerNorm(112, eps=LAYERNORM_EPS)

        self.fc_mid = nn.Linear(112, 64)
        self.ln_mid = nn.LayerNorm(64, eps=LAYERNORM_EPS)
        self.drop_mid = nn.Dropout(0.08)

        self.fc_out = nn.Linear(64, num_classes)
        self.gelu = nn.GELU(approximate="tanh")

    def forward(self, z: torch.Tensor) -> torch.Tensor:
        h0 = self.drop_in(self.gelu(self.ln_in(self.fc_in(z))))
        val = self.drop_val(self.gelu(self.ln_val(self.fc_val(h0))))
        gate = torch.sigmoid(self.fc_gate(h0))
        h1 = self.ln_res(h0 + val * gate)
        h2 = self.drop_mid(self.gelu(self.ln_mid(self.fc_mid(h1))))
        return self.fc_out(h2)


class FeatureAttnMLPClassifier(nn.Module):
    """Member 2 (feature_attn_mlp): Learned Feature-Attention Gate + Residual MLP."""

    def __init__(self, in_dim: int = NUM_FEATURES, num_classes: int = NUM_CLASSES) -> None:
        super().__init__()
        self.fc_attn = nn.Linear(in_dim, in_dim)
        self.fc_in = nn.Linear(in_dim, 96)
        self.ln_in = nn.LayerNorm(96, eps=LAYERNORM_EPS)
        self.drop_in = nn.Dropout(0.10)

        self.fc_res = nn.Linear(96, 96)
        self.ln_res1 = nn.LayerNorm(96, eps=LAYERNORM_EPS)
        self.drop_res = nn.Dropout(0.10)
        self.ln_res2 = nn.LayerNorm(96, eps=LAYERNORM_EPS)

        self.fc_mid = nn.Linear(96, 64)
        self.ln_mid = nn.LayerNorm(64, eps=LAYERNORM_EPS)
        self.drop_mid = nn.Dropout(0.08)

        self.fc_out = nn.Linear(64, num_classes)
        self.gelu = nn.GELU(approximate="tanh")

    def forward(self, z: torch.Tensor) -> torch.Tensor:
        z_attn = z * (0.5 + torch.sigmoid(self.fc_attn(z)))
        h0 = self.drop_in(self.gelu(self.ln_in(self.fc_in(z_attn))))
        r = self.drop_res(self.gelu(self.ln_res1(self.fc_res(h0))))
        h1 = self.ln_res2(h0 + r)
        h2 = self.drop_mid(self.gelu(self.ln_mid(self.fc_mid(h1))))
        return self.fc_out(h2)


# ---------------------------------------------------------------------------
# Head B: Benign-Only Denoising Autoencoder (48 -> 64 -> 24 -> 64 -> 48)
# ---------------------------------------------------------------------------


class BenignDenoisingAutoencoder(nn.Module):
    """Head B: 48 -> 64 -> 24 -> 64 -> 48 with LayerNorm + GELU(tanh)."""

    def __init__(self, in_dim: int = NUM_FEATURES, latent_dim: int = LATENT_DIM) -> None:
        super().__init__()
        self.enc1 = nn.Linear(in_dim, 64)
        self.enc1_ln = nn.LayerNorm(64, eps=LAYERNORM_EPS)
        self.enc2 = nn.Linear(64, latent_dim)
        self.enc2_ln = nn.LayerNorm(latent_dim, eps=LAYERNORM_EPS)

        self.dec1 = nn.Linear(latent_dim, 64)
        self.dec1_ln = nn.LayerNorm(64, eps=LAYERNORM_EPS)
        self.dec2 = nn.Linear(64, in_dim)
        self.gelu = nn.GELU(approximate="tanh")

    def encode(self, z: torch.Tensor) -> torch.Tensor:
        h = self.gelu(self.enc1_ln(self.enc1(z)))
        return self.gelu(self.enc2_ln(self.enc2(h)))

    def decode(self, latent: torch.Tensor) -> torch.Tensor:
        h = self.gelu(self.dec1_ln(self.dec1(latent)))
        return self.dec2(h)

    def forward(self, z: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        latent = self.encode(z)
        recon = self.decode(latent)
        return recon, latent


# ---------------------------------------------------------------------------
# Standardization, Uncertainty, Mahalanobis, Calibration & Composite Scoring
# ---------------------------------------------------------------------------


def standardize_np(
    x: np.ndarray, mean: np.ndarray, std: np.ndarray, z_clip: float
) -> np.ndarray:
    clamped = np.clip(x, FEATURE_MIN, FEATURE_MAX)
    return np.clip((clamped - mean) / std, -z_clip, z_clip).astype(np.float32)


def normalized_jsd_np(member_probs: np.ndarray) -> np.ndarray:
    """Compute exact normalized Jensen-Shannon Divergence across M=3 members in [0, 1].

    member_probs: shape (M, N, C)
    """
    p_ens = np.mean(member_probs, axis=0)  # (N, C)

    def entropy(p: np.ndarray) -> np.ndarray:
        safe = np.where(p > 1e-30, p, 1.0)
        return -np.sum(np.where(p > 1e-30, p * np.log(safe), 0.0), axis=-1)

    h_ens = entropy(p_ens)
    h_mean = np.mean([entropy(member_probs[m]) for m in range(member_probs.shape[0])], axis=0)
    jsd = np.maximum(0.0, h_ens - h_mean)
    return np.clip(jsd / LN3, 0.0, 1.0)


def uncertainty_band_scalar(epistemic_uncertainty: float) -> str:
    if epistemic_uncertainty >= UNCERTAINTY_HIGH_THRESHOLD:
        return "high"
    if epistemic_uncertainty >= UNCERTAINTY_MEDIUM_THRESHOLD:
        return "medium"
    return "low"


def compute_mahalanobis_np(
    latent: np.ndarray, mean: np.ndarray, precision: np.ndarray
) -> np.ndarray:
    """Exact Mahalanobis distance sqrt(max(0, (z - mu)^T P (z - mu))) in float64."""
    diff = latent.astype(np.float64) - mean.astype(np.float64)
    prec = precision.astype(np.float64)
    quad = np.einsum("ni,ij,nj->n", diff, prec, diff)
    return np.sqrt(np.maximum(0.0, quad))


def calibrate_percentile_score_scalar(
    val: float, p95: float, p99: float, p999: float, min_scale: float = 0.25
) -> float:
    """Monotonic [0, 100] score calibrated on benign validation percentiles."""
    m = max(0.0, float(val))
    eps = 1e-9
    if m <= p95:
        return 30.0 * (m / max(p95, eps))
    if m <= p99:
        return 30.0 + 20.0 * ((m - p95) / max(p99 - p95, eps))
    if m <= p999:
        return 50.0 + 25.0 * ((m - p99) / max(p999 - p99, eps))
    scale = max(p999 - p95, min_scale)
    return 75.0 + 25.0 * (1.0 - math.exp(-(m - p999) / scale))


def calibrate_percentile_score_vec(
    vals: np.ndarray, p95: float, p99: float, p999: float, min_scale: float = 0.25
) -> np.ndarray:
    return np.array(
        [calibrate_percentile_score_scalar(float(v), p95, p99, p999, min_scale) for v in vals],
        dtype=np.float64,
    )


def composite_anomaly_score_scalar(
    benign_prob: float, ae_score: float, mahal_score: float
) -> tuple[float, int]:
    """Combine calibrated 1 - P_ens(benign) with union Head B OOD score (max(AE, Mahalanobis))."""
    p_cls = max(0.0, min(1.0, 1.0 - float(benign_prob)))
    head_b_score = max(
        max(0.0, min(100.0, float(ae_score))),
        max(0.0, min(100.0, float(mahal_score))),
    )
    p_ood_excess = max(0.0, min(1.0, (head_b_score - 50.0) / 50.0))
    noisy_or = 1.0 - (1.0 - p_cls) * (1.0 - 0.90 * p_ood_excess)
    raw = 100.0 * (0.88 * noisy_or + 0.12 * (head_b_score / 100.0))
    raw = max(0.0, min(100.0, raw))
    return raw, int(math.floor(raw + 0.5))


def expected_calibration_error(
    probs: np.ndarray, labels: np.ndarray, n_bins: int = 15
) -> float:
    """Compute top-label Expected Calibration Error (ECE) over equal-width bins."""
    confidences = np.max(probs, axis=1)
    predictions = np.argmax(probs, axis=1)
    accuracies = (predictions == labels).astype(np.float64)

    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(labels)
    for b in range(n_bins):
        lo, hi = bin_edges[b], bin_edges[b + 1]
        if b == 0:
            mask = (confidences >= lo) & (confidences <= hi)
        else:
            mask = (confidences > lo) & (confidences <= hi)
        count = int(np.sum(mask))
        if count > 0:
            avg_conf = float(np.mean(confidences[mask]))
            avg_acc = float(np.mean(accuracies[mask]))
            ece += (count / n) * abs(avg_acc - avg_conf)
    return float(ece)


def make_stratified_folds(y: np.ndarray, n_folds: int, seed: int) -> np.ndarray:
    """Assign stratified fold IDs 0..n_folds-1 deterministically per class."""
    rng = np.random.default_rng(seed)
    folds = np.zeros(len(y), dtype=np.int64)
    for cls in range(NUM_CLASSES):
        idx = np.where(y == cls)[0]
        rng.shuffle(idx)
        for i, pos in enumerate(idx):
            folds[pos] = i % n_folds
    return folds


# ---------------------------------------------------------------------------
# Training Loops (Head A 3-Member Ensemble + Head B AE & Latent Mahalanobis)
# ---------------------------------------------------------------------------


def train_ensemble_member(
    member_name: str,
    model: nn.Module,
    member_seed: int,
    X_fit_z: np.ndarray,
    y_fit: np.ndarray,
    X_oof_z: np.ndarray,
    y_oof: np.ndarray,
    X_val_z: np.ndarray,
    y_val: np.ndarray,
    sub_val: np.ndarray,
    device: torch.device,
    epochs: int = 50,
    batch_size: int = 1024,
) -> tuple[nn.Module, float, dict[str, Any]]:
    torch.manual_seed(member_seed)
    if device.type == "cuda":
        torch.cuda.manual_seed_all(member_seed)

    model = model.to(device)
    # Benign priority keeps hard-negative FPR strictly <= 0.5%.
    class_weights = torch.ones(NUM_CLASSES, dtype=torch.float32, device=device)
    class_weights[0] = 1.55
    criterion = nn.CrossEntropyLoss(weight=class_weights, label_smoothing=0.008)

    optimizer = torch.optim.AdamW(model.parameters(), lr=2.5e-3, weight_decay=3e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
        optimizer, T_max=epochs, eta_min=1e-5
    )

    gen = torch.Generator()
    gen.manual_seed(member_seed)
    train_ds = TensorDataset(torch.from_numpy(X_fit_z), torch.from_numpy(y_fit))
    train_loader = DataLoader(
        train_ds, batch_size=batch_size, shuffle=True, drop_last=False, generator=gen
    )

    val_x_t = torch.from_numpy(X_val_z).to(device)
    hard_neg_set = set(HARD_NEGATIVE_ARCHETYPES)
    val_hard_neg_mask = np.array([s in hard_neg_set for s in sub_val], dtype=bool)

    best_score = -1.0
    best_state = None
    best_epoch = 0

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        total_seen = 0
        for bx, by in train_loader:
            bx = bx.to(device, non_blocking=True)
            by = by.to(device, non_blocking=True)
            optimizer.zero_grad(set_to_none=True)
            logits = model(bx)
            loss = criterion(logits, by)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            total_loss += float(loss.item()) * len(by)
            total_seen += len(by)
        scheduler.step()

        model.eval()
        with torch.no_grad():
            val_logits = model(val_x_t).cpu().numpy()
        val_preds = np.argmax(val_logits, axis=1)
        val_metrics = classification_metrics_np(y_val, val_preds)
        val_macro_f1 = val_metrics["macro_f1"]
        val_hn_fpr = float(np.mean(val_preds[val_hard_neg_mask] != 0))
        objective = val_macro_f1 - max(0.0, val_hn_fpr - 0.004) * 3.0

        if objective > best_score:
            best_score = objective
            best_epoch = epoch
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

        if epoch == 1 or epoch % 10 == 0 or epoch == epochs:
            print(
                f"[Head A:{member_name}] epoch {epoch:02d}/{epochs} "
                f"loss={total_loss / max(1, total_seen):.4f} "
                f"val_macro_f1={val_macro_f1:.4f} "
                f"val_hn_fpr={val_hn_fpr * 100:.3f}%"
            )

    assert best_state is not None
    model.load_state_dict(best_state)
    model.eval()

    # Out-of-fold post-hoc temperature calibration minimizing exact NLL on held-out OOF fold.
    oof_logits_chunks = []
    with torch.no_grad():
        for start in range(0, len(X_oof_z), 4096):
            chunk = torch.from_numpy(X_oof_z[start : start + 4096]).to(device)
            oof_logits_chunks.append(model(chunk).detach().cpu())
    oof_logits_t = torch.cat(oof_logits_chunks, dim=0)
    oof_y_t = torch.from_numpy(y_oof)

    raw_probs_oof = F.softmax(oof_logits_t, dim=-1).numpy()
    ece_oof_before = expected_calibration_error(raw_probs_oof, y_oof)

    log_temp = torch.zeros(1, dtype=torch.float32, requires_grad=True)
    nll_criterion = nn.CrossEntropyLoss()
    lbfgs = torch.optim.LBFGS(
        [log_temp], lr=0.1, max_iter=100, line_search_fn="strong_wolfe"
    )

    def closure() -> torch.Tensor:
        lbfgs.zero_grad()
        temp = torch.exp(log_temp).clamp(0.25, 5.0)
        loss = nll_criterion(oof_logits_t / temp, oof_y_t)
        loss.backward()
        return loss

    lbfgs.step(closure)
    temperature = float(torch.exp(log_temp).clamp(0.25, 5.0).item())

    cal_probs_oof = F.softmax(oof_logits_t / temperature, dim=-1).numpy()
    ece_oof_after = expected_calibration_error(cal_probs_oof, y_oof)
    print(
        f"[Head A:{member_name} OOF Calibration] best_epoch={best_epoch} "
        f"T={temperature:.5f} oof_ece={ece_oof_before:.5f} -> {ece_oof_after:.5f}"
    )

    info = {
        "name": member_name,
        "seed": member_seed,
        "best_epoch": best_epoch,
        "temperature": temperature,
        "oof_ece_before": ece_oof_before,
        "oof_ece_after": ece_oof_after,
    }
    return model.cpu(), temperature, info


def train_autoencoder_and_mahalanobis(
    X_benign_train_z: np.ndarray,
    X_benign_val_z: np.ndarray,
    device: torch.device,
    seed: int,
    epochs: int = 75,
    batch_size: int = 1024,
) -> tuple[
    BenignDenoisingAutoencoder,
    dict[str, float],
    np.ndarray,
    np.ndarray,
    dict[str, float],
]:
    torch.manual_seed(seed + 909)
    if device.type == "cuda":
        torch.cuda.manual_seed_all(seed + 909)

    model = BenignDenoisingAutoencoder().to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=3.0e-3, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
        optimizer, T_max=epochs, eta_min=1e-5
    )

    gen = torch.Generator()
    gen.manual_seed(seed + 909)
    train_ds = TensorDataset(torch.from_numpy(X_benign_train_z))
    train_loader = DataLoader(
        train_ds, batch_size=batch_size, shuffle=True, drop_last=False, generator=gen
    )
    val_x_t = torch.from_numpy(X_benign_val_z).to(device)

    best_val_mse = float("inf")
    best_state = None
    best_epoch = 0

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        total_seen = 0
        for (bx,) in train_loader:
            bx = bx.to(device, non_blocking=True)
            noise = torch.randn_like(bx) * 0.15
            mask = (torch.rand_like(bx) > 0.06).to(bx.dtype)
            corrupted = (bx + noise) * mask
            optimizer.zero_grad(set_to_none=True)
            recon, _ = model(corrupted)
            loss = F.mse_loss(recon, bx)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            total_loss += float(loss.item()) * len(bx)
            total_seen += len(bx)
        scheduler.step()

        model.eval()
        with torch.no_grad():
            val_recon, _ = model(val_x_t)
            val_mse = float(F.mse_loss(val_recon, val_x_t).item())

        if val_mse < best_val_mse:
            best_val_mse = val_mse
            best_epoch = epoch
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

        if epoch == 1 or epoch % 15 == 0 or epoch == epochs:
            print(
                f"[Head B] epoch {epoch:02d}/{epochs} "
                f"train_mse={total_loss / max(1, total_seen):.5f} "
                f"val_benign_mse={val_mse:.5f}"
            )

    assert best_state is not None
    model.load_state_dict(best_state)
    model.eval()

    # Fit 24-dim latent Mahalanobis mean & regularized precision strictly on benign train split.
    train_latents_list = []
    with torch.no_grad():
        for start in range(0, len(X_benign_train_z), 4096):
            chunk = torch.from_numpy(X_benign_train_z[start : start + 4096]).to(device)
            train_latents_list.append(model.encode(chunk).cpu().numpy())
    train_latents = np.concatenate(train_latents_list, axis=0).astype(np.float64)

    latent_mean_f64 = np.mean(train_latents, axis=0)
    centered = train_latents - latent_mean_f64
    cov = (centered.T @ centered) / max(1, len(train_latents) - 1)
    avg_var = float(np.trace(cov) / LATENT_DIM)
    cov_reg = (
        (1.0 - MAHAL_SHRINKAGE) * cov
        + MAHAL_SHRINKAGE * avg_var * np.eye(LATENT_DIM, dtype=np.float64)
        + MAHAL_DIAG_EPS * np.eye(LATENT_DIM, dtype=np.float64)
    )
    precision_f64 = np.linalg.inv(cov_reg)
    precision_f64 = 0.5 * (precision_f64 + precision_f64.T)

    # Quantize to float32 now so calibration percentiles & PyTorch parity use exact runtime tensors.
    latent_mean = latent_mean_f64.astype(np.float32)
    latent_precision = precision_f64.astype(np.float32)
    latent_precision = (0.5 * (latent_precision + latent_precision.T)).astype(np.float32)

    # Calibrate both reconstruction MSE and latent Mahalanobis percentiles on benign validation split.
    with torch.no_grad():
        val_recon, val_latent = model(val_x_t)
        per_sample_mse = torch.mean((val_x_t - val_recon) ** 2, dim=1).cpu().numpy()
        val_latent_np = val_latent.cpu().numpy()

    val_mahal = compute_mahalanobis_np(val_latent_np, latent_mean, latent_precision)

    ae_thresholds = {
        "p50": float(np.percentile(per_sample_mse, 50.0)),
        "p95": float(np.percentile(per_sample_mse, 95.0)),
        "p99": float(np.percentile(per_sample_mse, 99.0)),
        "p999": float(np.percentile(per_sample_mse, 99.9)),
        "val_mean_mse": float(np.mean(per_sample_mse)),
        "best_epoch": float(best_epoch),
    }
    mahal_thresholds = {
        "p50": float(np.percentile(val_mahal, 50.0)),
        "p95": float(np.percentile(val_mahal, 95.0)),
        "p99": float(np.percentile(val_mahal, 99.0)),
        "p999": float(np.percentile(val_mahal, 99.9)),
        "val_mean_distance": float(np.mean(val_mahal)),
    }
    print(
        f"[Head B Calibration] best_epoch={best_epoch} "
        f"AE p50={ae_thresholds['p50']:.5f} p95={ae_thresholds['p95']:.5f} "
        f"p99={ae_thresholds['p99']:.5f} p999={ae_thresholds['p999']:.5f} | "
        f"Mahal p50={mahal_thresholds['p50']:.3f} p95={mahal_thresholds['p95']:.3f} "
        f"p99={mahal_thresholds['p99']:.3f} p999={mahal_thresholds['p999']:.3f}"
    )
    return model.cpu(), ae_thresholds, latent_mean, latent_precision, mahal_thresholds


# ---------------------------------------------------------------------------
# Weight Serialization (Compact Pure-ASCII IEEE-754 Float32 LE Base64)
# ---------------------------------------------------------------------------


def encode_array_f32_b64(arr_in: np.ndarray) -> tuple[dict[str, Any], bytes]:
    arr = np.ascontiguousarray(arr_in, dtype="<f4")
    raw_bytes = arr.tobytes()
    return (
        {
            "shape": list(arr.shape),
            "b64": base64.b64encode(raw_bytes).decode("ascii"),
        },
        raw_bytes,
    )


def encode_tensor_f32_b64(tensor: torch.Tensor) -> tuple[dict[str, Any], bytes]:
    return encode_array_f32_b64(tensor.detach().cpu().numpy())


def export_model_bundle(
    member0: SEResMLPClassifier,
    member1: GatedResMLPClassifier,
    member2: FeatureAttnMLPClassifier,
    autoencoder: BenignDenoisingAutoencoder,
    latent_mean: np.ndarray,
    latent_precision: np.ndarray,
    cls_mean: np.ndarray,
    cls_std: np.ndarray,
    ae_mean: np.ndarray,
    ae_std: np.ndarray,
    benign_medians: np.ndarray,
    temperatures: tuple[float, float, float],
    ae_thresholds: dict[str, float],
    mahal_thresholds: dict[str, float],
    metrics_summary: dict[str, Any],
) -> dict[str, Any]:
    m0_keys = [
        ("fc_in_w", member0.fc_in.weight),
        ("fc_in_b", member0.fc_in.bias),
        ("ln_in_w", member0.ln_in.weight),
        ("ln_in_b", member0.ln_in.bias),
        ("fc_res1_w", member0.fc_res1.weight),
        ("fc_res1_b", member0.fc_res1.bias),
        ("ln_res1_w", member0.ln_res1.weight),
        ("ln_res1_b", member0.ln_res1.bias),
        ("fc_res2_w", member0.fc_res2.weight),
        ("fc_res2_b", member0.fc_res2.bias),
        ("se_fc1_w", member0.se_fc1.weight),
        ("se_fc1_b", member0.se_fc1.bias),
        ("se_fc2_w", member0.se_fc2.weight),
        ("se_fc2_b", member0.se_fc2.bias),
        ("ln_res2_w", member0.ln_res2.weight),
        ("ln_res2_b", member0.ln_res2.bias),
        ("fc_mid_w", member0.fc_mid.weight),
        ("fc_mid_b", member0.fc_mid.bias),
        ("ln_mid_w", member0.ln_mid.weight),
        ("ln_mid_b", member0.ln_mid.bias),
        ("fc_out_w", member0.fc_out.weight),
        ("fc_out_b", member0.fc_out.bias),
    ]
    m1_keys = [
        ("fc_in_w", member1.fc_in.weight),
        ("fc_in_b", member1.fc_in.bias),
        ("ln_in_w", member1.ln_in.weight),
        ("ln_in_b", member1.ln_in.bias),
        ("fc_val_w", member1.fc_val.weight),
        ("fc_val_b", member1.fc_val.bias),
        ("ln_val_w", member1.ln_val.weight),
        ("ln_val_b", member1.ln_val.bias),
        ("fc_gate_w", member1.fc_gate.weight),
        ("fc_gate_b", member1.fc_gate.bias),
        ("ln_res_w", member1.ln_res.weight),
        ("ln_res_b", member1.ln_res.bias),
        ("fc_mid_w", member1.fc_mid.weight),
        ("fc_mid_b", member1.fc_mid.bias),
        ("ln_mid_w", member1.ln_mid.weight),
        ("ln_mid_b", member1.ln_mid.bias),
        ("fc_out_w", member1.fc_out.weight),
        ("fc_out_b", member1.fc_out.bias),
    ]
    m2_keys = [
        ("fc_attn_w", member2.fc_attn.weight),
        ("fc_attn_b", member2.fc_attn.bias),
        ("fc_in_w", member2.fc_in.weight),
        ("fc_in_b", member2.fc_in.bias),
        ("ln_in_w", member2.ln_in.weight),
        ("ln_in_b", member2.ln_in.bias),
        ("fc_res_w", member2.fc_res.weight),
        ("fc_res_b", member2.fc_res.bias),
        ("ln_res1_w", member2.ln_res1.weight),
        ("ln_res1_b", member2.ln_res1.bias),
        ("ln_res2_w", member2.ln_res2.weight),
        ("ln_res2_b", member2.ln_res2.bias),
        ("fc_mid_w", member2.fc_mid.weight),
        ("fc_mid_b", member2.fc_mid.bias),
        ("ln_mid_w", member2.ln_mid.weight),
        ("ln_mid_b", member2.ln_mid.bias),
        ("fc_out_w", member2.fc_out.weight),
        ("fc_out_b", member2.fc_out.bias),
    ]
    ae_keys = [
        ("enc1_w", autoencoder.enc1.weight),
        ("enc1_b", autoencoder.enc1.bias),
        ("enc1_ln_w", autoencoder.enc1_ln.weight),
        ("enc1_ln_b", autoencoder.enc1_ln.bias),
        ("enc2_w", autoencoder.enc2.weight),
        ("enc2_b", autoencoder.enc2.bias),
        ("enc2_ln_w", autoencoder.enc2_ln.weight),
        ("enc2_ln_b", autoencoder.enc2_ln.bias),
        ("dec1_w", autoencoder.dec1.weight),
        ("dec1_b", autoencoder.dec1.bias),
        ("dec1_ln_w", autoencoder.dec1_ln.weight),
        ("dec1_ln_b", autoencoder.dec1_ln.bias),
        ("dec2_w", autoencoder.dec2.weight),
        ("dec2_b", autoencoder.dec2.bias),
    ]

    hasher = hashlib.sha256()

    def encode_group(prefix: str, pairs: list[tuple[str, torch.Tensor]]) -> tuple[dict[str, Any], int]:
        out_map: dict[str, Any] = {}
        count = 0
        for name, tensor in pairs:
            encoded, raw = encode_tensor_f32_b64(tensor)
            out_map[name] = encoded
            hasher.update(f"{prefix}.{name}:".encode("ascii"))
            hasher.update(raw)
            count += int(tensor.numel())
        return out_map, count

    m0_tensors, m0_count = encode_group("member0", m0_keys)
    m1_tensors, m1_count = encode_group("member1", m1_keys)
    m2_tensors, m2_count = encode_group("member2", m2_keys)
    ae_tensors, ae_count = encode_group("autoencoder", ae_keys)

    mahal_mean_enc, mahal_mean_raw = encode_array_f32_b64(latent_mean)
    hasher.update(b"mahalanobis.latent_mean:")
    hasher.update(mahal_mean_raw)
    mahal_prec_enc, mahal_prec_raw = encode_array_f32_b64(latent_precision)
    hasher.update(b"mahalanobis.latent_precision:")
    hasher.update(mahal_prec_raw)
    mahal_count = int(latent_mean.size + latent_precision.size)

    cls_total_params = m0_count + m1_count + m2_count
    total_params = cls_total_params + ae_count + mahal_count
    weights_sha256 = hasher.hexdigest()

    member_arch_list = [
        "se_resmlp: 48->128->BottleneckRes(32)*SE(128->32->128)->64->16",
        "gated_resmlp: 48->112->GatedRes(112)->64->16",
        "feature_attn_mlp: FeatAttn(48)->96->Residual(96)->64->16",
    ]

    bundle = {
        "schema_version": SCHEMA_VERSION,
        "model_version": MODEL_VERSION,
        "dtype": "float32_le_base64",
        "layernorm_eps": LAYERNORM_EPS,
        "activation": "gelu_tanh",
        "architecture": {
            "classifier": "3-member diverse calibrated deep ensemble (se_resmlp + gated_resmlp + feature_attn_mlp)",
            "member_architectures": member_arch_list,
            "autoencoder": "48->64->24->64->48 (LayerNorm+GELU, benign-only denoising + 24d latent Mahalanobis)",
            "ensemble_members": 3,
            "latent_dim": LATENT_DIM,
            "parameter_count": total_params,
            "classifier_parameters": cls_total_params,
            "member_parameters": [m0_count, m1_count, m2_count],
            "autoencoder_parameters": ae_count,
            "mahalanobis_parameters": mahal_count,
        },
        "weights_sha256": weights_sha256,
        "trained_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "feature_names": list(BEHAVIORAL_FEATURE_NAMES),
        "pattern_classes": list(BEHAVIORAL_PATTERN_CLASSES),
        "feature_bounds": {
            "min": [round(float(v), 6) for v in FEATURE_MIN],
            "max": [round(float(v), 6) for v in FEATURE_MAX],
            "default": [round(float(v), 6) for v in FEATURE_DEFAULT],
        },
        "benign_medians": [round(float(v), 6) for v in benign_medians],
        "normalization": {
            "classifier": {
                "mean": [float(v) for v in cls_mean],
                "std": [float(v) for v in cls_std],
                "z_clip": CLASSIFIER_Z_CLIP,
            },
            "autoencoder": {
                "mean": [float(v) for v in ae_mean],
                "std": [float(v) for v in ae_std],
                "z_clip": AUTOENCODER_Z_CLIP,
            },
        },
        "calibration": {
            "temperature": float(np.mean(temperatures)),
            "member_temperatures": [float(t) for t in temperatures],
            "uncertainty_medium_threshold": UNCERTAINTY_MEDIUM_THRESHOLD,
            "uncertainty_high_threshold": UNCERTAINTY_HIGH_THRESHOLD,
            "autoencoder_p50": float(ae_thresholds["p50"]),
            "autoencoder_p95": float(ae_thresholds["p95"]),
            "autoencoder_p99": float(ae_thresholds["p99"]),
            "autoencoder_p999": float(ae_thresholds["p999"]),
            "mahalanobis_p50": float(mahal_thresholds["p50"]),
            "mahalanobis_p95": float(mahal_thresholds["p95"]),
            "mahalanobis_p99": float(mahal_thresholds["p99"]),
            "mahalanobis_p999": float(mahal_thresholds["p999"]),
            "composite_noisy_or_ae_weight": 0.90,
            "composite_noisy_or_blend": 0.88,
            "composite_ae_base_blend": 0.12,
        },
        "evaluation_summary": {
            "test_macro_f1": round(metrics_summary["test_macro_f1"], 5),
            "test_accuracy": round(metrics_summary["test_accuracy"], 5),
            "test_ece_calibrated": round(metrics_summary["test_ece_calibrated"], 5),
            "hard_negative_fpr": round(metrics_summary["hard_negative_fpr"], 5),
            "ood_autoencoder_auroc": round(metrics_summary["ood_autoencoder_auroc"], 5),
            "ood_mahalanobis_auroc": round(metrics_summary["ood_mahalanobis_auroc"], 5),
            "ood_combined_head_b_auroc": round(metrics_summary["ood_combined_head_b_auroc"], 5),
            "ood_composite_auroc": round(metrics_summary["ood_composite_auroc"], 5),
            "known_attack_autoencoder_auroc": round(
                metrics_summary["known_attack_autoencoder_auroc"], 5
            ),
        },
        "weights": {
            "ensemble": {
                "se_resmlp": m0_tensors,
                "gated_resmlp": m1_tensors,
                "feature_attn_mlp": m2_tensors,
            },
            "autoencoder": ae_tensors,
            "mahalanobis": {
                "latent_mean": mahal_mean_enc,
                "latent_precision": mahal_prec_enc,
            },
        },
    }
    return bundle


# ---------------------------------------------------------------------------
# Evaluation & PyTorch Reference Parity Vector Export
# ---------------------------------------------------------------------------


def compute_single_pytorch_reference(
    members: tuple[nn.Module, nn.Module, nn.Module],
    temperatures: tuple[float, float, float],
    autoencoder: BenignDenoisingAutoencoder,
    latent_mean: np.ndarray,
    latent_precision: np.ndarray,
    raw_features: np.ndarray,
    cls_mean: np.ndarray,
    cls_std: np.ndarray,
    ae_mean: np.ndarray,
    ae_std: np.ndarray,
    ae_thresholds: dict[str, float],
    mahal_thresholds: dict[str, float],
) -> dict[str, Any]:
    """Compute exact PyTorch eval outputs + autograd Input x Gradient across all 3 members."""
    clamped = np.clip(raw_features.astype(np.float32), FEATURE_MIN, FEATURE_MAX)
    z_cls_np = np.clip((clamped - cls_mean) / cls_std, -CLASSIFIER_Z_CLIP, CLASSIFIER_Z_CLIP).astype(
        np.float32
    )
    z_ae_np = np.clip((clamped - ae_mean) / ae_std, -AUTOENCODER_Z_CLIP, AUTOENCODER_Z_CLIP).astype(
        np.float32
    )

    for m in members:
        m.eval()
    autoencoder.eval()

    z_cls = torch.tensor(z_cls_np, dtype=torch.float32, requires_grad=True)
    member_probs_t = []
    for m, temp in zip(members, temperatures):
        logits = m(z_cls.unsqueeze(0)).squeeze(0)
        member_probs_t.append(F.softmax(logits / float(temp), dim=-1))

    probs_stack = torch.stack(member_probs_t, dim=0)  # (3, 16)
    probs_ens = torch.mean(probs_stack, dim=0)  # (16,)
    pred_idx = int(torch.argmax(probs_ens).item())

    for m in members:
        m.zero_grad(set_to_none=True)
    log_p_ens = torch.log(probs_ens[pred_idx].clamp_min(1e-30))
    log_p_ens.backward()
    assert z_cls.grad is not None
    grad_z = z_cls.grad.detach().numpy()
    attributions = (grad_z * z_cls_np).tolist()

    member_probs_np = probs_stack.detach().numpy()  # (3, 16)
    probs_list = probs_ens.detach().numpy().tolist()
    ep_unc = float(normalized_jsd_np(member_probs_np[:, None, :])[0])
    unc_band = uncertainty_band_scalar(ep_unc)
    member_preds = np.argmax(member_probs_np, axis=1)
    agreement = float(np.mean(member_preds == pred_idx))

    with torch.no_grad():
        z_ae = torch.tensor(z_ae_np, dtype=torch.float32)
        recon_t, latent_t = autoencoder(z_ae.unsqueeze(0))
        recon = recon_t.squeeze(0).numpy()
        latent_np = latent_t.squeeze(0).numpy()

    signed_residuals = (z_ae_np - recon).tolist()
    sq_residuals = ((z_ae_np - recon) ** 2).tolist()
    ae_mse = float(np.mean((z_ae_np - recon) ** 2))
    ae_score = calibrate_percentile_score_scalar(
        ae_mse, ae_thresholds["p95"], ae_thresholds["p99"], ae_thresholds["p999"], min_scale=0.25
    )

    mahal_dist = float(compute_mahalanobis_np(latent_np[None, :], latent_mean, latent_precision)[0])
    mahal_score = calibrate_percentile_score_scalar(
        mahal_dist,
        mahal_thresholds["p95"],
        mahal_thresholds["p99"],
        mahal_thresholds["p999"],
        min_scale=0.50,
    )

    raw_anom, int_anom = composite_anomaly_score_scalar(probs_list[0], ae_score, mahal_score)
    is_ood = bool(ae_mse >= ae_thresholds["p999"] or mahal_dist >= mahal_thresholds["p999"])

    return {
        "features": [float(v) for v in clamped],
        "predicted_class": BEHAVIORAL_PATTERN_CLASSES[pred_idx],
        "predicted_index": pred_idx,
        "confidence": float(probs_list[pred_idx]),
        "benign_probability": float(probs_list[0]),
        "probabilities": [float(p) for p in probs_list],
        "epistemic_uncertainty": ep_unc,
        "uncertainty_band": unc_band,
        "ensemble_agreement": agreement,
        "attributions": [float(a) for a in attributions],
        "autoencoder_error": float(ae_mse),
        "autoencoder_anomaly_score": float(ae_score),
        "autoencoder_signed_residuals": [float(r) for r in signed_residuals],
        "autoencoder_squared_residuals": [float(r) for r in sq_residuals],
        "mahalanobis_distance": mahal_dist,
        "mahalanobis_score": float(mahal_score),
        "raw_anomaly_score": float(raw_anom),
        "anomaly_score": int_anom,
        "is_ood_anomaly": is_ood,
    }


def _predict_ensemble_batched(
    members: tuple[nn.Module, nn.Module, nn.Module],
    temperatures: tuple[float, float, float],
    X_z: np.ndarray,
    device: torch.device,
    batch_size: int = 4096,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return (member_probs_cal (3,N,C), probs_raw_ens (N,C), probs_cal_ens (N,C))."""
    n = len(X_z)
    member_raw_all = np.empty((3, n, NUM_CLASSES), dtype=np.float64)
    member_cal_all = np.empty((3, n, NUM_CLASSES), dtype=np.float64)
    with torch.no_grad():
        for m_idx, (model, temp) in enumerate(zip(members, temperatures)):
            model = model.to(device).eval()
            for start in range(0, n, batch_size):
                end = min(n, start + batch_size)
                chunk = torch.from_numpy(X_z[start:end]).to(device)
                logits = model(chunk).cpu()
                member_raw_all[m_idx, start:end] = F.softmax(logits, dim=-1).numpy()
                member_cal_all[m_idx, start:end] = F.softmax(logits / float(temp), dim=-1).numpy()
    return member_cal_all, np.mean(member_raw_all, axis=0), np.mean(member_cal_all, axis=0)


def _predict_head_b_batched(
    autoencoder: BenignDenoisingAutoencoder,
    latent_mean: np.ndarray,
    latent_precision: np.ndarray,
    X_ae_z: np.ndarray,
    device: torch.device,
    batch_size: int = 4096,
) -> tuple[np.ndarray, np.ndarray]:
    """Return (ae_mse (N,), mahal_dist (N,))."""
    n = len(X_ae_z)
    mse_out = np.empty(n, dtype=np.float64)
    lat_out = np.empty((n, LATENT_DIM), dtype=np.float32)
    autoencoder = autoencoder.to(device).eval()
    with torch.no_grad():
        for start in range(0, n, batch_size):
            end = min(n, start + batch_size)
            chunk = torch.from_numpy(X_ae_z[start:end]).to(device)
            recon, lat = autoencoder(chunk)
            mse_out[start:end] = torch.mean((chunk - recon) ** 2, dim=1).cpu().numpy()
            lat_out[start:end] = lat.cpu().numpy()
    mahal_out = compute_mahalanobis_np(lat_out, latent_mean, latent_precision)
    return mse_out, mahal_out


def evaluate_all(
    members: tuple[nn.Module, nn.Module, nn.Module],
    temperatures: tuple[float, float, float],
    autoencoder: BenignDenoisingAutoencoder,
    latent_mean: np.ndarray,
    latent_precision: np.ndarray,
    data: dict[str, Any],
    cls_mean: np.ndarray,
    cls_std: np.ndarray,
    ae_mean: np.ndarray,
    ae_std: np.ndarray,
    ae_thresholds: dict[str, float],
    mahal_thresholds: dict[str, float],
    device: torch.device,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    X_test = data["X_test"]
    y_test = data["y_test"]
    sub_test = data["sub_test"]
    X_ood = data["X_ood"]
    sub_ood = data["sub_ood"]

    X_test_cls_z = standardize_np(X_test, cls_mean, cls_std, CLASSIFIER_Z_CLIP)
    X_test_ae_z = standardize_np(X_test, ae_mean, ae_std, AUTOENCODER_Z_CLIP)
    X_ood_cls_z = standardize_np(X_ood, cls_mean, cls_std, CLASSIFIER_Z_CLIP)
    X_ood_ae_z = standardize_np(X_ood, ae_mean, ae_std, AUTOENCODER_Z_CLIP)

    test_member_probs, test_probs_raw, test_probs_cal = _predict_ensemble_batched(
        members, temperatures, X_test_cls_z, device
    )
    ood_member_probs, _, ood_probs_cal = _predict_ensemble_batched(
        members, temperatures, X_ood_cls_z, device
    )

    test_ae_mse, test_mahal = _predict_head_b_batched(
        autoencoder, latent_mean, latent_precision, X_test_ae_z, device
    )
    ood_ae_mse, ood_mahal = _predict_head_b_batched(
        autoencoder, latent_mean, latent_precision, X_ood_ae_z, device
    )

    test_preds = np.argmax(test_probs_cal, axis=1)
    cls_res = classification_metrics_np(y_test, test_preds)
    test_macro_f1 = cls_res["macro_f1"]
    test_weighted_f1 = cls_res["weighted_f1"]
    test_acc = cls_res["accuracy"]
    test_ece_raw = expected_calibration_error(test_probs_raw, y_test)
    test_ece_cal = expected_calibration_error(test_probs_cal, y_test)

    # Individual member macro-F1 on test set to verify diversity & ensemble lift.
    member_test_f1s = [
        classification_metrics_np(y_test, np.argmax(test_member_probs[m], axis=1))["macro_f1"]
        for m in range(3)
    ]

    test_ep_unc = normalized_jsd_np(test_member_probs)
    ood_ep_unc = normalized_jsd_np(ood_member_probs)

    test_ae_scores = calibrate_percentile_score_vec(
        test_ae_mse, ae_thresholds["p95"], ae_thresholds["p99"], ae_thresholds["p999"], 0.25
    )
    test_mahal_scores = calibrate_percentile_score_vec(
        test_mahal, mahal_thresholds["p95"], mahal_thresholds["p99"], mahal_thresholds["p999"], 0.50
    )
    test_head_b_scores = np.maximum(test_ae_scores, test_mahal_scores)
    test_comp_raw = np.array(
        [
            composite_anomaly_score_scalar(
                float(test_probs_cal[i, 0]), float(test_ae_scores[i]), float(test_mahal_scores[i])
            )[0]
            for i in range(len(y_test))
        ],
        dtype=np.float64,
    )

    hard_neg_breakdown: dict[str, dict[str, float]] = {}
    hn_mask_all = np.zeros(len(sub_test), dtype=bool)
    for arch in HARD_NEGATIVE_ARCHETYPES:
        m = sub_test == arch
        hn_mask_all |= m
        hard_neg_breakdown[arch] = {
            "count": int(np.sum(m)),
            "classifier_fpr": float(np.mean(test_preds[m] != 0)),
            "composite_ge_50_fpr": float(np.mean(test_comp_raw[m] >= 50.0)),
            "mean_anomaly_score": float(np.mean(test_comp_raw[m])),
            "mean_ae_mse": float(np.mean(test_ae_mse[m])),
            "mean_mahalanobis": float(np.mean(test_mahal[m])),
        }

    overall_hn_fpr = float(np.mean(test_preds[hn_mask_all] != 0))
    overall_hn_comp_fpr = float(np.mean(test_comp_raw[hn_mask_all] >= 50.0))
    overall_benign_mask = y_test == 0
    overall_benign_fpr = float(np.mean(test_preds[overall_benign_mask] != 0))
    ordinary_mask = sub_test == "ordinary_routine_user"
    ordinary_fpr = float(np.mean(test_preds[ordinary_mask] != 0))

    known_attack_mask = y_test > 0
    y_bin_known = (y_test > 0).astype(np.int32)
    known_ae_auroc = roc_auc_score_np(y_bin_known, test_ae_mse)
    known_mahal_auroc = roc_auc_score_np(y_bin_known, test_mahal)
    known_comp_auroc = roc_auc_score_np(y_bin_known, test_comp_raw)

    ood_ae_scores = calibrate_percentile_score_vec(
        ood_ae_mse, ae_thresholds["p95"], ae_thresholds["p99"], ae_thresholds["p999"], 0.25
    )
    ood_mahal_scores = calibrate_percentile_score_vec(
        ood_mahal, mahal_thresholds["p95"], mahal_thresholds["p99"], mahal_thresholds["p999"], 0.50
    )
    ood_head_b_scores = np.maximum(ood_ae_scores, ood_mahal_scores)
    ood_comp_raw = np.array(
        [
            composite_anomaly_score_scalar(
                float(ood_probs_cal[i, 0]), float(ood_ae_scores[i]), float(ood_mahal_scores[i])
            )[0]
            for i in range(len(X_ood))
        ],
        dtype=np.float64,
    )

    benign_ae_mse = test_ae_mse[overall_benign_mask]
    benign_mahal = test_mahal[overall_benign_mask]
    benign_head_b = test_head_b_scores[overall_benign_mask]
    benign_comp_raw = test_comp_raw[overall_benign_mask]

    y_bin_ood = np.concatenate(
        [np.zeros(len(benign_ae_mse), dtype=np.int32), np.ones(len(ood_ae_mse), dtype=np.int32)]
    )
    ood_ae_auroc = roc_auc_score_np(y_bin_ood, np.concatenate([benign_ae_mse, ood_ae_mse]))
    ood_mahal_auroc = roc_auc_score_np(y_bin_ood, np.concatenate([benign_mahal, ood_mahal]))
    ood_head_b_auroc = roc_auc_score_np(y_bin_ood, np.concatenate([benign_head_b, ood_head_b_scores]))
    ood_comp_auroc = roc_auc_score_np(y_bin_ood, np.concatenate([benign_comp_raw, ood_comp_raw]))

    ood_breakdown: dict[str, dict[str, float]] = {}
    for fam in OOD_ZERO_DAY_FAMILIES:
        m = sub_ood == fam
        y_fam = np.concatenate(
            [np.zeros(len(benign_ae_mse), dtype=np.int32), np.ones(int(np.sum(m)), dtype=np.int32)]
        )
        ood_flag_p99 = (ood_ae_mse[m] >= ae_thresholds["p99"]) | (
            ood_mahal[m] >= mahal_thresholds["p99"]
        )
        ood_flag_p999 = (ood_ae_mse[m] >= ae_thresholds["p999"]) | (
            ood_mahal[m] >= mahal_thresholds["p999"]
        )
        ood_breakdown[fam] = {
            "count": int(np.sum(m)),
            "ae_auroc": roc_auc_score_np(y_fam, np.concatenate([benign_ae_mse, ood_ae_mse[m]])),
            "mahal_auroc": roc_auc_score_np(y_fam, np.concatenate([benign_mahal, ood_mahal[m]])),
            "combined_head_b_auroc": roc_auc_score_np(
                y_fam, np.concatenate([benign_head_b, ood_head_b_scores[m]])
            ),
            "flag_rate_p99": float(np.mean(ood_flag_p99)),
            "flag_rate_p999": float(np.mean(ood_flag_p999)),
            "composite_ge_50_rate": float(np.mean(ood_comp_raw[m] >= 50.0)),
            "mean_anomaly_score": float(np.mean(ood_comp_raw[m])),
            "mean_ae_mse": float(np.mean(ood_ae_mse[m])),
            "mean_mahalanobis": float(np.mean(ood_mahal[m])),
            "mean_epistemic_uncertainty": float(np.mean(ood_ep_unc[m])),
        }

    # Build 22 diverse parity reference vectors on CPU eval mode for TS bit-parity verification.
    members_cpu = tuple(m.cpu().eval() for m in members)
    autoencoder_cpu = autoencoder.cpu().eval()
    parity_vectors: list[dict[str, Any]] = []

    def add_parity(label: str, sample: np.ndarray) -> None:
        ref = compute_single_pytorch_reference(
            members_cpu,
            temperatures,
            autoencoder_cpu,
            latent_mean,
            latent_precision,
            sample,
            cls_mean,
            cls_std,
            ae_mean,
            ae_std,
            ae_thresholds,
            mahal_thresholds,
        )
        ref["label"] = label
        parity_vectors.append(ref)

    add_parity("ordinary_routine_user", X_test[np.where(sub_test == "ordinary_routine_user")[0][0]])
    for arch in ("ci_release_bot", "vpn_commuter", "sre_break_glass", "sdk_docs_crawler"):
        candidates = np.where((sub_test == arch) & (test_preds == 0))[0]
        idx = int(candidates[0]) if len(candidates) > 0 else int(np.where(sub_test == arch)[0][0])
        add_parity(f"hard_negative:{arch}", X_test[idx])
    for class_idx in range(1, NUM_CLASSES):
        cname = BEHAVIORAL_PATTERN_CLASSES[class_idx]
        candidates = np.where((y_test == class_idx) & (test_preds == class_idx))[0]
        idx = int(candidates[0]) if len(candidates) > 0 else int(np.where(y_test == class_idx)[0][0])
        add_parity(f"attack:{cname}", X_test[idx])
    add_parity(
        "ood:kernel_ebpf_rootkit_beacon",
        X_ood[np.where(sub_ood == "ood_kernel_ebpf_rootkit_beacon")[0][0]],
    )
    add_parity(
        "ood:cross_tenant_sidechannel_oracle",
        X_ood[np.where(sub_ood == "ood_cross_tenant_sidechannel_oracle")[0][0]],
    )

    summary = {
        "model_version": MODEL_VERSION,
        "dataset": {
            "train_samples": int(len(data["y_train"])),
            "val_samples": int(len(data["y_val"])),
            "test_samples": int(len(data["y_test"])),
            "total_labeled_samples": int(
                len(data["y_train"]) + len(data["y_val"]) + len(data["y_test"])
            ),
            "train_benign_samples": int(np.sum(data["y_train"] == 0)),
            "val_benign_samples": int(np.sum(data["y_val"] == 0)),
            "test_benign_samples": int(np.sum(data["y_test"] == 0)),
            "test_hard_negative_samples": int(np.sum(hn_mask_all)),
            "test_attack_samples": int(np.sum(known_attack_mask)),
            "ood_zero_day_samples": int(len(X_ood)),
        },
        "test_macro_f1": test_macro_f1,
        "test_weighted_f1": test_weighted_f1,
        "test_accuracy": test_acc,
        "member_test_macro_f1": {
            "se_resmlp": member_test_f1s[0],
            "gated_resmlp": member_test_f1s[1],
            "feature_attn_mlp": member_test_f1s[2],
        },
        "test_ece_uncalibrated": test_ece_raw,
        "test_ece_calibrated": test_ece_cal,
        "member_temperatures": [float(t) for t in temperatures],
        "mean_test_epistemic_uncertainty": float(np.mean(test_ep_unc)),
        "mean_ood_epistemic_uncertainty": float(np.mean(ood_ep_unc)),
        "ordinary_benign_fpr": ordinary_fpr,
        "overall_benign_fpr": overall_benign_fpr,
        "hard_negative_fpr": overall_hn_fpr,
        "hard_negative_composite_ge_50_fpr": overall_hn_comp_fpr,
        "hard_negative_breakdown": hard_neg_breakdown,
        "per_class_metrics": cls_res["per_class"],
        "autoencoder_thresholds": ae_thresholds,
        "mahalanobis_thresholds": mahal_thresholds,
        "known_attack_autoencoder_auroc": known_ae_auroc,
        "known_attack_mahalanobis_auroc": known_mahal_auroc,
        "known_attack_composite_auroc": known_comp_auroc,
        "ood_autoencoder_auroc": ood_ae_auroc,
        "ood_mahalanobis_auroc": ood_mahal_auroc,
        "ood_combined_head_b_auroc": ood_head_b_auroc,
        "ood_composite_auroc": ood_comp_auroc,
        "ood_breakdown": ood_breakdown,
        "confusion_matrix": cls_res["confusion_matrix"],
    }
    return summary, parity_vectors


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train Panoptes Behavioral Intelligence v2.0.0 Ensemble ML models."
    )
    parser.add_argument(
        "--device",
        choices=("auto", "cuda", "cpu"),
        default="auto",
        help="Training device (default: auto).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=20261229,
        help="Deterministic random seed (default: 20261229).",
    )
    parser.add_argument(
        "--scale",
        type=float,
        default=1.0,
        help="Dataset scale factor (1.0 = 330,000 labeled + 8,000 OOD windows).",
    )
    parser.add_argument(
        "--cls-epochs",
        type=int,
        default=50,
        help="Epochs per ensemble classifier member (default: 50).",
    )
    parser.add_argument(
        "--ae-epochs",
        type=int,
        default=75,
        help="Denoising autoencoder epochs (default: 75).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=1024,
        help="Mini-batch size (default: 1024).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="packages/core/src/behavioral-model-weights.json",
        help="Output path for exported model weights JSON.",
    )
    parser.add_argument(
        "--parity-out",
        type=str,
        default="",
        help="Optional output path for PyTorch parity test vectors JSON.",
    )
    parser.add_argument(
        "--metrics-out",
        type=str,
        default="",
        help="Optional output path for full evaluation metrics JSON.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    t0 = time.time()

    if args.device == "auto":
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    elif args.device == "cuda":
        if not torch.cuda.is_available():
            raise RuntimeError(
                "CUDA requested via --device cuda, but torch.cuda.is_available() is False."
            )
        device = torch.device("cuda")
    else:
        device = torch.device("cpu")

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    if device.type == "cuda":
        torch.cuda.manual_seed_all(args.seed)
        gpu_name = torch.cuda.get_device_name(0)
        print(f"Training on CUDA GPU: {gpu_name} (PyTorch {torch.__version__})")
    else:
        print(f"Training on CPU (PyTorch {torch.__version__})")

    print(f"Generating synthetic behavioral datasets (seed={args.seed}, scale={args.scale})...")
    data = generate_datasets(seed=args.seed, scale=args.scale)
    print(
        f"Dataset ready: train={len(data['y_train'])}, val={len(data['y_val'])}, "
        f"test={len(data['y_test'])}, ood={len(data['X_ood'])}"
    )

    X_train_clamped = np.clip(data["X_train"], FEATURE_MIN, FEATURE_MAX)
    cls_mean = np.mean(X_train_clamped, axis=0).astype(np.float32)
    cls_std = np.maximum(np.std(X_train_clamped, axis=0), 1e-3).astype(np.float32)

    benign_train_mask = data["y_train"] == 0
    benign_val_mask = data["y_val"] == 0
    X_benign_train = X_train_clamped[benign_train_mask]
    ae_mean = np.mean(X_benign_train, axis=0).astype(np.float32)
    ae_std = np.maximum(np.std(X_benign_train, axis=0), 0.08).astype(np.float32)
    benign_medians = np.median(X_benign_train, axis=0).astype(np.float32)

    X_train_cls_z = standardize_np(data["X_train"], cls_mean, cls_std, CLASSIFIER_Z_CLIP)
    X_val_cls_z = standardize_np(data["X_val"], cls_mean, cls_std, CLASSIFIER_Z_CLIP)
    X_benign_train_ae_z = standardize_np(
        data["X_train"][benign_train_mask], ae_mean, ae_std, AUTOENCODER_Z_CLIP
    )
    X_benign_val_ae_z = standardize_np(
        data["X_val"][benign_val_mask], ae_mean, ae_std, AUTOENCODER_Z_CLIP
    )

    # 3-fold stratified split on train for out-of-fold per-member temperature calibration
    # and genuine data diversity across the 3 architectural ensemble members.
    folds = make_stratified_folds(data["y_train"], n_folds=3, seed=args.seed + 7)
    member_specs: list[tuple[str, nn.Module, int, int]] = [
        ("se_resmlp", SEResMLPClassifier(), args.seed + 101, 0),
        ("gated_resmlp", GatedResMLPClassifier(), args.seed + 202, 1),
        ("feature_attn_mlp", FeatureAttnMLPClassifier(), args.seed + 303, 2),
    ]

    trained_members: list[nn.Module] = []
    member_temps: list[float] = []
    member_infos: list[dict[str, Any]] = []

    print("Training Head A: 3-Member Diverse Calibrated Deep Ensemble...")
    for name, arch_mod, m_seed, oof_fold in member_specs:
        fit_mask = folds != oof_fold
        oof_mask = folds == oof_fold
        m_trained, m_temp, m_info = train_ensemble_member(
            name,
            arch_mod,
            m_seed,
            X_train_cls_z[fit_mask],
            data["y_train"][fit_mask],
            X_train_cls_z[oof_mask],
            data["y_train"][oof_mask],
            X_val_cls_z,
            data["y_val"],
            data["sub_val"],
            device=device,
            epochs=args.cls_epochs,
            batch_size=args.batch_size,
        )
        trained_members.append(m_trained)
        member_temps.append(m_temp)
        member_infos.append(m_info)

    members_tuple = (trained_members[0], trained_members[1], trained_members[2])
    temps_tuple = (member_temps[0], member_temps[1], member_temps[2])

    print("Training Head B: Benign-Only Denoising Autoencoder + 24-dim Latent Mahalanobis...")
    autoencoder, ae_thresholds, latent_mean, latent_precision, mahal_thresholds = (
        train_autoencoder_and_mahalanobis(
            X_benign_train_ae_z,
            X_benign_val_ae_z,
            device=device,
            seed=args.seed,
            epochs=args.ae_epochs,
            batch_size=args.batch_size,
        )
    )

    print("Running full held-out test and 8,000-window OOD zero-day evaluation...")
    metrics_summary, parity_vectors = evaluate_all(
        members_tuple,
        temps_tuple,
        autoencoder,
        latent_mean,
        latent_precision,
        data,
        cls_mean,
        cls_std,
        ae_mean,
        ae_std,
        ae_thresholds,
        mahal_thresholds,
        device=device,
    )
    metrics_summary["training"] = {
        "device_type": device.type,
        "torch_version": torch.__version__,
        "seed": args.seed,
        "scale": args.scale,
        "cls_epochs": args.cls_epochs,
        "ae_epochs": args.ae_epochs,
        "batch_size": args.batch_size,
        "ensemble_members": member_infos,
        "elapsed_seconds": round(time.time() - t0, 2),
    }

    bundle = export_model_bundle(
        trained_members[0],  # type: ignore[arg-type]
        trained_members[1],  # type: ignore[arg-type]
        trained_members[2],  # type: ignore[arg-type]
        autoencoder,
        latent_mean,
        latent_precision,
        cls_mean,
        cls_std,
        ae_mean,
        ae_std,
        benign_medians,
        temps_tuple,
        ae_thresholds,
        mahal_thresholds,
        metrics_summary,
    )

    out_dir = os.path.dirname(os.path.abspath(args.output))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    serialized = json.dumps(bundle, indent=2, ensure_ascii=True) + "\n"
    with open(args.output, "w", encoding="ascii") as f:
        f.write(serialized)
    size_bytes = len(serialized.encode("ascii"))
    size_kb = size_bytes / 1024.0
    metrics_summary["artifact_bytes"] = size_bytes
    metrics_summary["artifact_kb"] = round(size_kb, 2)
    metrics_summary["weights_sha256"] = bundle["weights_sha256"]
    metrics_summary["parameter_count"] = bundle["architecture"]["parameter_count"]

    if args.parity_out:
        with open(args.parity_out, "w", encoding="ascii") as f:
            json.dump(parity_vectors, f, indent=2, ensure_ascii=True)
            f.write("\n")

    if args.metrics_out:
        with open(args.metrics_out, "w", encoding="ascii") as f:
            json.dump(metrics_summary, f, indent=2, ensure_ascii=True)
            f.write("\n")

    print("\n=== Evaluation Summary (v2.0.0) ===")
    print(f"Model version:                   {MODEL_VERSION}")
    print(f"Weights SHA-256:                 {bundle['weights_sha256']}")
    print(f"Total parameters:                {bundle['architecture']['parameter_count']:,}")
    print(f"Exported JSON size:              {size_kb:.1f} KB ({size_bytes:,} bytes, gate <= 600 KB)")
    print(f"Test Macro-F1 (16 classes):      {metrics_summary['test_macro_f1']:.4f} (target >= 0.990)")
    print(
        f"Member Macro-F1s:                "
        f"se={metrics_summary['member_test_macro_f1']['se_resmlp']:.4f}, "
        f"gated={metrics_summary['member_test_macro_f1']['gated_resmlp']:.4f}, "
        f"attn={metrics_summary['member_test_macro_f1']['feature_attn_mlp']:.4f}"
    )
    print(f"Test Accuracy:                   {metrics_summary['test_accuracy']:.4f}")
    print(
        f"Test ECE (before -> after):      "
        f"{metrics_summary['test_ece_uncalibrated']:.5f} -> "
        f"{metrics_summary['test_ece_calibrated']:.5f} (target <= 0.015)"
    )
    print(
        f"Hard-Negative Classifier FPR:    "
        f"{metrics_summary['hard_negative_fpr'] * 100:.3f}% (target <= 0.5%)"
    )
    print(
        f"Hard-Negative Composite>=50 FPR: "
        f"{metrics_summary['hard_negative_composite_ge_50_fpr'] * 100:.3f}%"
    )
    print(
        f"Ordinary Benign FPR:             "
        f"{metrics_summary['ordinary_benign_fpr'] * 100:.3f}%"
    )
    print(f"OOD Zero-Day AE AUROC:           {metrics_summary['ood_autoencoder_auroc']:.5f}")
    print(f"OOD Zero-Day Mahalanobis AUROC:  {metrics_summary['ood_mahalanobis_auroc']:.5f}")
    print(f"OOD Zero-Day Head B Combined:    {metrics_summary['ood_combined_head_b_auroc']:.5f}")
    print(
        f"OOD Zero-Day Composite AUROC:    "
        f"{metrics_summary['ood_composite_auroc']:.5f} (target >= 0.995)"
    )
    print(
        f"Epistemic JSD (test -> OOD):     "
        f"{metrics_summary['mean_test_epistemic_uncertainty']:.5f} -> "
        f"{metrics_summary['mean_ood_epistemic_uncertainty']:.5f}"
    )
    print(f"Total elapsed time:              {metrics_summary['training']['elapsed_seconds']:.2f}s")


if __name__ == "__main__":
    main()
