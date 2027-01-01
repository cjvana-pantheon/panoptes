# Panoptes Behavioral Intelligence ML Model Card (v2.0.0)

## Model Overview

- **Model version**: `panoptes-behavioral-v2.0.0` (schema version `2`)
- **License**: MIT
- **Runtime artifact**: `packages/core/src/behavioral-model-weights.json` (`575 KB` / `589,180` bytes pure-ASCII JSON, IEEE-754 little-endian float32 base64 tensors; gate `<= 600 KB`)
- **Inference runtime**: `packages/core/src/behavioral-ml.ts` (zero external runtime dependencies, pure TypeScript, deterministic, 100% backward-compatible with legacy 36-feature callers)
- **Training pipeline**: `scripts/ml/train_behavioral_model.py` (portable PyTorch `--device cuda|cpu`, zero scikit-learn dependency, deterministic seed `20261229`)
- **Weights integrity SHA-256**: `6efd4d934e4a75ad29326d452ac3425e7dfcdd8b71498b920bd72f55bcbe76d0`
- **Total serialized parameters**: `107,488` (`97,168` 3-member ensemble classifier + `9,720` benign-only denoising autoencoder + `600` 24-dim latent Mahalanobis statistics)

## Intended Use & Deterministic-First Guarantees

This model powers Panoptes's local behavioral intelligence runtime alongside the deterministic statistical pattern engine (`packages/core/src/behavioral-patterns.ts`), delivering offline, sub-millisecond 16-class behavioral threat classification, calibrated ensemble probabilities, epistemic uncertainty quantification, dual reconstruction + Mahalanobis zero-day OOD detection, exact analytical ensemble attributions, and deterministic counterfactual simulation.

Non-negotiable Panoptes operating invariants:

1. **Deterministic-first, offline-only execution**: All inference runs locally inside `@panoptes/core` using pure TypeScript arithmetic over bundled static weights. Zero external network egress, zero LLM calls, zero Python runtime dependencies, and `$0.00` inference cost.
2. **Assistive signal, never an automated verdict**: Model predictions, composite anomaly scores (`0..100`), epistemic uncertainty bands, analytical attributions, and counterfactuals surface as reviewable investigative evidence alongside deterministic detection rules and statistical diagnostics. Human operators remain responsible for triage and response decisions.
3. **Untrusted data preservation**: Telemetry inputs are treated as untrusted data; feature vectors are strictly sanitized and domain-clamped before standardization so NaN, Infinity, missing fields, legacy 36-feature inputs, or adversarial out-of-range values cannot crash or destabilize scoring.
4. **Strictly defensive posture**: Covers defensive identity, session, WAF/edge, eBPF kernel/container, cloud IAM/Kubernetes, and AI-agent/MCP anomaly detection only.

## Multi-Head Ensemble Architecture

All neural heads use `LayerNorm(eps=1e-5)` and `GELU(approximate='tanh')` for exact numerical parity between PyTorch and pure TypeScript (`< 1e-5` absolute tolerance on probabilities, epistemic JSD uncertainty, reconstruction MSE, Mahalanobis distance, and exact analytical ensemble attributions).

### Head A: 3-Member Diverse Calibrated Deep Ensemble (`97,168` parameters)

Three architecturally distinct neural members trained with distinct random seeds and 3-fold stratified out-of-fold splits (`154,000` fit / `77,000` out-of-fold calibration per member):

```text
Input x (48) -> Domain Clamp -> All-Class Z-Score Standardize (clip [-10, 10]) -> z

  Member 0 (se_resmlp, 32,976 params, T_0 = 0.66734):
    Linear(48, 128) -> LN -> GELU                                      [h0]
    -> Bottleneck Residual (128 -> 32 -> LN -> GELU -> 128)            [u2]
       * Squeeze-Excitation Channel Gate (128 -> 32 -> GELU -> 128 -> Sigmoid)
       + h0 -> LN                                                      [h1]
    -> Linear(128, 64) -> LN -> GELU -> Linear(64, 16) -> Softmax(/T_0) [p0]

  Member 1 (gated_resmlp, 39,872 params, T_1 = 0.66433):
    Linear(48, 112) -> LN -> GELU                                      [h0]
    -> Gated Residual Block:
       GELU(LN(Linear(112, 112)(h0))) * Sigmoid(Linear(112, 112)(h0))
       + h0 -> LN                                                      [h1]
    -> Linear(112, 64) -> LN -> GELU -> Linear(64, 16) -> Softmax(/T_1) [p1]

  Member 2 (feature_attn_mlp, 24,320 params, T_2 = 0.66622):
    Learned Feature-Attention Gate: z * (0.5 + Sigmoid(Linear(48, 48)(z)))
    -> Linear(48, 96) -> LN -> GELU                                    [h0]
    -> Residual Block: GELU(LN(Linear(96, 96)(h0))) + h0 -> LN         [h1]
    -> Linear(96, 64) -> LN -> GELU -> Linear(64, 16) -> Softmax(/T_2) [p2]

  Ensemble Probability:   P_ens = (p0 + p1 + p2) / 3
  Epistemic Uncertainty:  JSD_norm = clamp((H(P_ens) - (H(p0)+H(p1)+H(p2))/3) / ln(3), 0, 1)
  Uncertainty Band:       'low' (< 0.08), 'medium' ([0.08, 0.25)), 'high' (>= 0.25)
  Ensemble Agreement:     fraction of members whose argmax equals argmax(P_ens)
```

### Head B: Benign-Only Denoising Autoencoder + 24-dim Latent Mahalanobis (`10,320` parameters)

```text
Input x (48) -> Domain Clamp -> Benign-Only Z-Score Standardize (std floor 0.08, clip [-10, 10])
  -> Encoder: Linear(48, 64) -> LN -> GELU -> Linear(64, 24) -> LN -> GELU   [latent h in R^24]
  -> Decoder: Linear(24, 64) -> LN -> GELU -> Linear(64, 48)                 [z_ae_hat]
  -> Reconstruction MSE = mean((z_ae - z_ae_hat)^2)
  -> Latent Mahalanobis = sqrt(max(0, (h - mu)^T * Precision_reg * (h - mu)))
```

- Trained **exclusively** on `88,199` benign operational windows (ordinary routine users plus all 14 hard-negative operational archetypes with stress tails and 36-feature legacy dropout) using denoising corruption (Gaussian jitter `sigma=0.15` + 6% random feature masking).
- The 24-dim latent mean `mu` and ridge-shrinkage regularized precision matrix (`shrinkage=0.05`, diagonal jitter `1e-4`) are fit strictly on benign training latents.
- Both OOD detectors are calibrated on `18,900` held-out benign validation windows into monotonic `[0, 100]` percentile scores (`<= 30` up to `p95`, `<= 50` up to `p99`, `<= 75` up to `p999`, exponentially saturating toward `100` above `p999`):
  - Reconstruction MSE thresholds: `p50 = 0.05369`, `p95 = 0.12393`, `p99 = 0.20042`, `p999 = 0.35493`
  - Latent Mahalanobis thresholds: `p50 = 4.328`, `p95 = 6.035`, `p99 = 7.028`, `p999 = 8.575`
- Flags `is_ood_anomaly = true` whenever EITHER reconstruction MSE OR latent Mahalanobis distance reaches or exceeds benign validation `p99.9`.

### Head C: Exact Analytical Ensemble Attributions + Counterfactual Simulator

- **Exact Ensemble Backpropagation**: Pure TypeScript computes the exact chain-rule gradient of `log P_ens(c_hat)` with respect to the standardized 48-feature vector `z` across all 3 ensemble members via member responsibility weights `w_m = p_m(c_hat) / sum_j p_j(c_hat)`, outputting `attribution[i] = (d log P_ens(c_hat) / d z[i]) * z[i]` matching PyTorch `torch.autograd` to `6.62e-8`.
- **Deterministic Counterfactual Simulator (`generateCounterfactuals(input, baselineMedians?)`)**: Uses bundled benign training medians (or caller-provided actor baseline medians) to simulate nudging top risk-increasing features toward baseline, preserves full simulation precision in `target_value` so reapplying it reproduces `projected_score`, and returns up to 3 strictly score-reducing interventions (`feature`, `current_value`, `target_value`, `projected_score`, `score_delta`, `summary`) with `score_delta < 0` (or `[]` when no intervention reduces risk).

### Composite Anomaly Score (`0..100`)

Combines calibrated ensemble non-benign probability `p_cls = 1 - P_ens(benign_routine)` with the union Head B percentile score `head_b = max(ae_score, mahalanobis_score)` and excess OOD signal `p_ood_excess = clamp((head_b - 50) / 50, 0, 1)`:

```text
noisy_or  = 1 - (1 - p_cls) * (1 - 0.90 * p_ood_excess)
raw_score = 100 * (0.88 * noisy_or + 0.12 * (head_b / 100))
score     = clamp(round(raw_score), 0, 100)
```

## Shared 48-Feature Vector Contract

Indices `0..35` are identical to `panoptes-behavioral-v1.0.0`. Legacy 36-feature callers automatically default indices `36..47` cleanly.

| Index | Feature Name                        | Domain Bounds | Safe Default | Layer / Origin |
| ----- | ----------------------------------- | ------------- | ------------ | -------------- |
| 0     | `event_count_log1p`                 | `[0, 14]`     | `0`          | v1 volume      |
| 1     | `window_duration_hours`             | `[0.01, 168]` | `1`          | v1 window      |
| 2     | `events_per_hour_log1p`             | `[0, 12]`     | `0`          | v1 rate        |
| 3     | `baseline_velocity_ratio`           | `[0, 50]`     | `1`          | v1 baseline    |
| 4     | `baseline_mad_zscore`               | `[-5, 25]`    | `0`          | v1 baseline    |
| 5     | `peer_velocity_ratio`               | `[0, 50]`     | `1`          | v1 peer        |
| 6     | `has_baseline_history`              | `[0, 1]`      | `0`          | v1 baseline    |
| 7     | `failure_ratio`                     | `[0, 1]`      | `0`          | v1 outcome     |
| 8     | `denied_ratio`                      | `[0, 1]`      | `0`          | v1 outcome     |
| 9     | `auth_failure_count_log1p`          | `[0, 12]`     | `0`          | v1 auth        |
| 10    | `distinct_actions_ratio`            | `[0, 1]`      | `0`          | v1 diversity   |
| 11    | `action_entropy`                    | `[0, 1]`      | `0`          | v1 entropy     |
| 12    | `target_entropy`                    | `[0, 1]`      | `0`          | v1 entropy     |
| 13    | `distinct_targets_log1p`            | `[0, 12]`     | `0`          | v1 diversity   |
| 14    | `distinct_networks_log1p`           | `[0, 10]`     | `0`          | v1 network     |
| 15    | `distinct_countries_log1p`          | `[0, 6]`      | `0`          | v1 geo         |
| 16    | `distinct_asns_log1p`               | `[0, 8]`      | `0`          | v1 network     |
| 17    | `distinct_user_agents_log1p`        | `[0, 8]`      | `0`          | v1 client      |
| 18    | `novel_country_ratio`               | `[0, 1]`      | `0`          | v1 novelty     |
| 19    | `novel_asn_ratio`                   | `[0, 1]`      | `0`          | v1 novelty     |
| 20    | `novel_network_ratio`               | `[0, 1]`      | `0`          | v1 novelty     |
| 21    | `threat_list_hit_ratio`             | `[0, 1]`      | `0`          | v1 intel       |
| 22    | `circadian_anomaly_score`           | `[0, 1]`      | `0`          | v1 temporal    |
| 23    | `off_hours_ratio`                   | `[0, 1]`      | `0`          | v1 temporal    |
| 24    | `inter_arrival_cv`                  | `[0, 5]`      | `1`          | v1 cadence     |
| 25    | `beaconing_regularity`              | `[0, 1]`      | `0`          | v1 cadence     |
| 26    | `burstiness_fano`                   | `[0, 30]`     | `1`          | v1 cadence     |
| 27    | `impossible_travel_score`           | `[0, 1]`      | `0`          | v1 geo         |
| 28    | `markov_transition_surprise`        | `[0, 1]`      | `0`          | v1 sequence    |
| 29    | `kill_chain_depth`                  | `[0, 1]`      | `0`          | v1 sequence    |
| 30    | `priv_action_ratio`                 | `[0, 1]`      | `0`          | v1 tactics     |
| 31    | `exfil_action_ratio`                | `[0, 1]`      | `0`          | v1 tactics     |
| 32    | `persistence_action_ratio`          | `[0, 1]`      | `0`          | v1 tactics     |
| 33    | `evasion_destructive_ratio`         | `[0, 1]`      | `0`          | v1 tactics     |
| 34    | `is_privileged_actor`               | `[0, 1]`      | `0`          | v1 identity    |
| 35    | `cross_actor_campaign_signal`       | `[0, 1]`      | `0`          | v1 campaign    |
| 36    | `fft_beaconing_power`               | `[0, 1]`      | `0`          | v2 spectral    |
| 37    | `inter_arrival_entropy`             | `[0, 1]`      | `0.5`        | v2 cadence     |
| 38    | `ewma_velocity_acceleration`        | `[-5, 20]`    | `0`          | v2 velocity    |
| 39    | `session_ja3_ua_drift`              | `[0, 1]`      | `0`          | v2 session     |
| 40    | `waf_block_to_bypass_ratio`         | `[0, 1]`      | `0`          | v2 WAF/edge    |
| 41    | `edr_runtime_alert_density`         | `[0, 10]`     | `0`          | v2 eBPF EDR    |
| 42    | `edr_priv_or_escape_signal`         | `[0, 1]`      | `0`          | v2 eBPF EDR    |
| 43    | `siem_ioc_hit_ratio`                | `[0, 1]`      | `0`          | v2 SIEM        |
| 44    | `siem_k8s_or_cloud_admin_ratio`     | `[0, 1]`      | `0`          | v2 cloud/K8s   |
| 45    | `target_sensitivity_weighted_ratio` | `[0, 1]`      | `0`          | v2 crown jewel |
| 46    | `peer_group_cosine_distance`        | `[0, 1]`      | `0`          | v2 peer cohort |
| 47    | `dwell_time_persistence_score`      | `[0, 1]`      | `0`          | v2 persistence |

## Training Dataset & Procedure

- **Hardware**: NVIDIA GeForce RTX 5070 12 GB GPU workstation (`PyTorch 2.16.0+cu132`, total wall time `98.69s`).
- **Dataset scale**: `330,000` synthetic labeled behavioral windows (`70%` train = `230,999`, `15%` val = `49,500`, `15%` held-out test = `49,501`), stratified across 30 sub-populations:
  - `126,000` `benign_routine` windows (`42,000` ordinary routine users with power-user, cold-start, and 30d/90d long-window tails + `6,000` each across 14 hard-negative operational archetypes with 15% stress tails).
  - `204,000` malicious pattern windows (`13,600` each across 15 attack classes, including `waf_evasion_origin_probe`, `container_runtime_escape`, `cloud_iam_control_plane_takeover`, and `ai_agent_mcp_abuse`), incorporating cold-start masking, partial GeoIP/ASN dropout, partial cross-layer sensor dropout, 25% legacy 36-feature dropout on benign and classes `1..11`, continuous jitter, 12% stealthy benign-boundary blends, and 10% multi-tactic neighboring-attack blends.
- **Unseen OOD evaluation benchmark**: `8,000` windows (`1,000` each across 8 novel zero-day families never seen during Head A or Head B training).
- **Zero leakage**: All base benign and attack source arrays are partitioned into disjoint train (`70%`), validation (`15%`), and test (`15%`) splits FIRST, before selecting blend donors; train mixtures draw strictly from train donors, validation mixtures strictly from validation donors, and test mixtures strictly from test donors. Observation-window duration (`events_per_hour`) is computed from the unclamped observation span while `window_duration_hours` clamps to `[0.01, 168.0]`, matching `packages/core/src/behavioral-patterns.ts`. Standardizers, benign medians, and latent Mahalanobis mean/precision were fit strictly on the training split; per-member temperatures were fit strictly on each member's held-out 1/3 out-of-fold split (`77,000` windows each); Head B percentile thresholds were fit strictly on the benign validation split (`18,900` windows); all reported metrics below are measured on the untouched held-out test (`49,501`) and unseen OOD (`8,000`) splits.
- **Optimization**:
  - Head A (each member): `AdamW(lr=2.5e-3, weight_decay=3e-4)`, cosine schedule over `50` epochs, batch size `1024`, benign class weight `1.55`, label smoothing `0.008`, out-of-fold L-BFGS temperature scaling (`T = [0.66734, 0.66433, 0.66622]`).
  - Head B: `AdamW(lr=3.0e-3, weight_decay=1e-4)`, cosine schedule over `75` epochs (best epoch `74`), trained exclusively on `88,199` benign training windows.

## Held-Out Evaluation Metrics

### Headline Summary

| Metric                                                 | Result                     | Quality Gate |
| ------------------------------------------------------ | -------------------------- | ------------ |
| Held-out Test Macro-F1 (16 classes, ensemble)          | `0.9997`                   | `>= 0.990`   |
| Individual Member Macro-F1s (`se` / `gated` / `attn`)  | `0.9994 / 0.9998 / 0.9995` | -            |
| Held-out Test Weighted F1                              | `0.9998`                   | -            |
| Held-out Test Accuracy                                 | `0.9998`                   | -            |
| Calibration ECE (uncalibrated -> OOF calibrated)       | `0.00561 -> 0.00011`       | `<= 0.015`   |
| Hard-Negative Benign Classifier FPR (`12,600` windows) | `0.000%` (`0 / 12,600`)    | `<= 0.5%`    |
| Hard-Negative Benign Composite `>= 50` FPR             | `0.198%` (`25 / 12,600`)   | `<= 0.5%`    |
| Ordinary Benign Classifier FPR (`6,301` windows)       | `0.000%`                   | `<= 0.5%`    |
| Head B Benign-Only AE Known-Attack AUROC               | `0.99984`                  | -            |
| Head B Latent Mahalanobis Known-Attack AUROC           | `0.99946`                  | -            |
| Head B Benign-Only AE OOD Zero-Day AUROC (`8,000` OOD) | `1.00000`                  | `>= 0.995`   |
| Head B Latent Mahalanobis OOD Zero-Day AUROC           | `0.99998`                  | `>= 0.995`   |
| Head B Combined (AE + Mahalanobis) OOD Zero-Day AUROC  | `1.00000`                  | `>= 0.995`   |
| Composite Anomaly Score OOD Zero-Day AUROC             | `1.00000`                  | `>= 0.995`   |
| Mean Epistemic Uncertainty JSD (in-dist test -> OOD)   | `0.00021 -> 0.07924`       | -            |

### Per-Class Held-Out Test Performance (`49,501` windows)

| Pattern Class                      | Precision | Recall   | F1       | Support  |
| ---------------------------------- | --------- | -------- | -------- | -------- |
| `benign_routine`                   | `1.0000`  | `1.0000` | `1.0000` | `18,901` |
| `credential_stuffing_spray`        | `1.0000`  | `0.9995` | `0.9998` | `2,040`  |
| `impossible_travel_hijack`         | `0.9985`  | `1.0000` | `0.9993` | `2,040`  |
| `privilege_escalation_chain`       | `1.0000`  | `0.9995` | `0.9998` | `2,040`  |
| `data_exfiltration_staging`        | `1.0000`  | `1.0000` | `1.0000` | `2,040`  |
| `lateral_token_abuse`              | `1.0000`  | `0.9980` | `0.9990` | `2,040`  |
| `persistence_backdoor_install`     | `0.9985`  | `1.0000` | `0.9993` | `2,040`  |
| `defense_evasion_tamper`           | `0.9995`  | `0.9995` | `0.9995` | `2,040`  |
| `automated_scraping_beaconing`     | `1.0000`  | `1.0000` | `1.0000` | `2,040`  |
| `supply_chain_deploy_abuse`        | `0.9995`  | `0.9990` | `0.9993` | `2,040`  |
| `webhook_replay_flood`             | `0.9995`  | `0.9995` | `0.9995` | `2,040`  |
| `insider_slow_burn_drift`          | `1.0000`  | `1.0000` | `1.0000` | `2,040`  |
| `waf_evasion_origin_probe`         | `0.9995`  | `1.0000` | `0.9998` | `2,040`  |
| `container_runtime_escape`         | `1.0000`  | `1.0000` | `1.0000` | `2,040`  |
| `cloud_iam_control_plane_takeover` | `1.0000`  | `1.0000` | `1.0000` | `2,040`  |
| `ai_agent_mcp_abuse`               | `1.0000`  | `1.0000` | `1.0000` | `2,040`  |

### Hard-Negative Benign Operational Archetypes (`12,600` held-out windows)

| Benign Operational Archetype | Count | Classifier FPR | Composite `>= 50` FPR | Mean Anomaly Score | Mean AE MSE | Mean Mahalanobis |
| ---------------------------- | ----- | -------------- | --------------------- | ------------------ | ----------- | ---------------- |
| `ci_release_bot`             | `900` | `0.00%`        | `0.22%`               | `3.24`             | `0.0680`    | `4.34`           |
| `nightly_backup`             | `900` | `0.00%`        | `0.00%`               | `2.86`             | `0.0526`    | `4.62`           |
| `load_test`                  | `900` | `0.00%`        | `0.00%`               | `3.09`             | `0.0547`    | `4.82`           |
| `blue_green_deploy`          | `900` | `0.00%`        | `0.00%`               | `2.94`             | `0.0649`    | `4.26`           |
| `sre_break_glass`            | `900` | `0.00%`        | `0.00%`               | `3.09`             | `0.0692`    | `4.81`           |
| `terraform_apply`            | `900` | `0.00%`        | `0.00%`               | `3.21`             | `0.0652`    | `4.56`           |
| `authorized_pentest_window`  | `900` | `0.00%`        | `0.00%`               | `2.89`             | `0.0638`    | `4.56`           |
| `security_scanner`           | `900` | `0.00%`        | `0.00%`               | `2.53`             | `0.0506`    | `4.15`           |
| `db_migration`               | `900` | `0.00%`        | `0.00%`               | `2.70`             | `0.0697`    | `4.13`           |
| `vpn_commuter`               | `900` | `0.00%`        | `2.56%`               | `9.04`             | `0.1269`    | `5.66`           |
| `multi_region_failover`      | `900` | `0.00%`        | `0.00%`               | `3.18`             | `0.0760`    | `4.48`           |
| `batch_etl`                  | `900` | `0.00%`        | `0.00%`               | `2.76`             | `0.0548`    | `4.47`           |
| `webhook_retries`            | `900` | `0.00%`        | `0.00%`               | `3.57`             | `0.0613`    | `5.23`           |
| `sdk_docs_crawler`           | `900` | `0.00%`        | `0.00%`               | `2.57`             | `0.0511`    | `4.22`           |

### Out-of-Distribution (OOD) Zero-Day Evaluation (`8,000` unseen windows vs `18,901` test benign)

| Unseen Zero-Day Family                  | Count   | AE AUROC | Mahal AUROC | Flag Rate (`>= p99.9`) | Mean AE MSE | Mean Mahal | Mean Epistemic JSD |
| --------------------------------------- | ------- | -------- | ----------- | ---------------------- | ----------- | ---------- | ------------------ |
| `ood_cryptomining_control_plane_hijack` | `1,000` | `1.0000` | `1.0000`    | `100.00%`              | `13.934`    | `13.03`    | `0.1565`           |
| `ood_session_fixation_shadow_admin`     | `1,000` | `1.0000` | `1.0000`    | `100.00%`              | `13.378`    | `12.75`    | `0.1161`           |
| `ood_distributed_low_rate_recon_swarm`  | `1,000` | `1.0000` | `1.0000`    | `100.00%`              | `14.111`    | `18.46`    | `0.0001`           |
| `ood_stealth_token_minting_drift`       | `1,000` | `1.0000` | `1.0000`    | `100.00%`              | `6.344`     | `11.78`    | `0.1849`           |
| `ood_kernel_ebpf_rootkit_beacon`        | `1,000` | `1.0000` | `0.9999`    | `100.00%`              | `6.959`     | `10.29`    | `0.0004`           |
| `ood_cross_tenant_sidechannel_oracle`   | `1,000` | `1.0000` | `1.0000`    | `100.00%`              | `15.517`    | `12.66`    | `0.0753`           |
| `ood_ci_artifact_poisoning_sleeper`     | `1,000` | `1.0000` | `1.0000`    | `100.00%`              | `9.255`     | `12.60`    | `0.0940`           |
| `ood_dns_tunneling_slow_exfil_mesh`     | `1,000` | `1.0000` | `1.0000`    | `100.00%`              | `10.608`    | `13.42`    | `0.0066`           |

## PyTorch-to-TypeScript Numerical Parity & Runtime Performance

Verified across 22 diverse PyTorch reference vectors covering ordinary benign, 4 hard-negative archetypes, all 15 attack classes, and 2 unseen OOD zero-days in `packages/core/src/behavioral-ml.test.ts`:

- **Predicted class agreement**: `22 / 22` (`100%`)
- **Max absolute probability difference (all 16 classes)**: `1.08e-7` (gate `< 1e-5`)
- **Max absolute epistemic uncertainty (JSD) difference**: `5.43e-8` (gate `< 1e-5`)
- **Max absolute analytical ensemble attribution difference (all 48 features vs `torch.autograd`)**: `6.62e-8` (gate `< 1e-5`)
- **Max absolute autoencoder MSE difference**: `1.36e-6` (gate `< 1e-5`)
- **Max absolute 24-dim Mahalanobis distance difference**: `1.87e-6` (gate `< 1e-5`)
- **Max absolute composite anomaly score difference (`0..100` scale)**: `2.79e-5` (gate `< 5e-5`)
- **Average pure-TypeScript inference latency** (full 3-member forward + 3-member analytical backprop + Head B AE + 24x24 Mahalanobis + counterfactual simulation):
  - Ordinary benign window: `~0.16 ms`
  - Malicious / OOD window (including counterfactual passes): `~0.50 ms` (single-feature counterfactual) to `~0.95 ms` (multi-signal progressive fallback; test gate `< 5.0 ms` local, `< 15.0 ms` under shared CI runner contention)

## Limitations & Operational Guidance

1. **Synthetic training distribution**: All training, validation, test, and OOD metrics are measured on synthetic behavioral telemetry generated from domain-modeled distributions rather than private customer logs. Real-world deployments exhibit organization-specific baselines, seasonal spikes, and custom automation patterns that differ from synthetic priors; held-out synthetic Macro-F1 (`0.9997`) must not be interpreted as a guaranteed production precision/recall rate.
2. **Legacy 36-feature callers**: Callers supplying only the original 36 features (`0..35`) have features `36..47` defaulted cleanly. Benign and v1 attack classes (`0..11`) were trained with 25% legacy 36-feature dropout to guarantee backward compatibility; full cross-layer telemetry (`36..47`) is required to maximize sensitivity on the four new v2 cross-layer classes (`waf_evasion_origin_probe`, `container_runtime_escape`, `cloud_iam_control_plane_takeover`, `ai_agent_mcp_abuse`).
3. **Cold-start windows & adversarial mimicry**: When `has_baseline_history = 0`, history-dependent features default to neutral values (`1.0` or `0.0`). A patient adversary who stays strictly inside an actor's normal hours, peer cohort, network, and velocity can evade single-window anomaly scoring. Always combine behavioral ML signals with deterministic detection rules, least-privilege IAM, MFA, and human case investigation.
4. **Generated windows are not event streams**: The metrics above use feature vectors drawn from distributions. When Panoptes extracts the features from simulated events of a whole company, routine work still opens a few false insights and some attacks go unseen, both more often during the first three active days of a subject. [When an insight opens](../../docs/behavioral-edr-siem.md#when-an-insight-opens) explains event selection and evidence thresholds. The [severity rules](../../docs/behavioral-edr-siem.md#how-to-prioritize-insights) run after inference. A critical rating requires corroboration beyond an outlier score. The model weights and training metrics are unchanged.
5. **Local retraining**: `scripts/ml/train_behavioral_model.py` currently generates and retrains on synthetic data only (it does not accept an operator telemetry input file). To reproduce the bundled synthetic weights offline without changing the TypeScript runtime, run:

```bash
python3 scripts/ml/train_behavioral_model.py \
  --device cuda \
  --output packages/core/src/behavioral-model-weights.json
```

Use `--device cpu` when training on CPU-only hosts. Retraining on internal labeled telemetry requires writing a custom dataset loader that supplies stratified, split-isolated 48-feature vectors matching `BEHAVIORAL_FEATURE_NAMES` and `BEHAVIORAL_PATTERN_CLASSES` into the training and weight-export pipeline.
