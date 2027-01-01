# Behavioral ML, smart WAF mitigations, eBPF EDR, and partitioned SIEM

[Operator handbook](README.md) / [Alerts and cases](incidents.md) / [Findings and work queues](workflow.md) / [Telemetry intake](telemetry.md) / [Operator CLI](cli.md)

Panoptes includes four tightly integrated, strictly defensive, deterministic-first security operations subsystems built on PostgreSQL and Node.js 24, validated end-to-end by an offline purple-team detection replay harness:

1. **Local Zero-Egress Behavioral ML and Pattern Intelligence (`panoptes-behavioral-v2.0.0`)** -- Sub-millisecond, `$0.00` local 3-member diverse calibrated neural ensemble + benign-only denoising autoencoder and 24-dim latent Mahalanobis OOD detector with epistemic uncertainty (Jensen-Shannon divergence), exact analytical feature attributions, counterfactual "what would normalize this?" explanations, live operator feedback calibration precision scorecard, live cross-layer telemetry fusion, Spectral DFT/FFT beaconing, EWMA acceleration, Markov kill-chain surprise, and multi-actor campaign correlation.
2. **Smart Multi-Vendor WAF Mitigations and Paired Root-Cause Remediation Follow-Ups** -- Deterministic temporary perimeter rule suggestions across 7 native WAF providers (Cloudflare, AWS WAFv2, ModSecurity/CRS, NGINX, Google Cloud Armor, Fastly VCL, and Envoy / Istio, plus `other`), deterministic dry-run payload and bypass simulation, multi-finding rule consolidation, copyable Jira / GitHub / Linear root-cause remediation tickets and 4-step post-fix WAF retirement runbooks, explicitly framed as **Temporary Mitigations (never remediations)** and atomically paired with tracked root-cause fixes.
3. **Opt-In Linux eBPF CO-RE Kernel EDR (`sensor/ebpf/`)** -- Strictly read-only, MIT-licensed Linux eBPF sensor (12 tracepoints, `CAP_BPF`/`CAP_PERFMON` only, Seccomp `RuntimeDefault`, in-agent sliding-window burst deduplication, plus Cilium Tetragon, Falco, Linux `auditd`, `/proc`, and `osquery` adapters and companion manifests under `charts/panoptes/examples/`) with 22 deterministic kernel rules, process lineage reconstruction, and runtime-to-finding correlation.
4. **High-Volume Partitioned PostgreSQL SIEM (`POST /v1/siem/ingest`)** -- Native Node 24 `Content-Encoding: zstd` and `gzip` bomb-capped ingest with memory-bounded per-token `429` rate limiting, linear-time zero-ReDoS parsing across 10 log formats (including DNS Query with Shannon-entropy tunneling/DGA scoring and SCM Audit), native daily UTC range partitions with a mandatory 7-day retention floor, atomic hourly rollups, IOC matching, 38 declarative zero-regex correlation rules, safe linear-time structured SIEM query language (`parseSiemQuery`), and cross-layer attack stories with one-click case promotion (`siem.story_promote`).

Every telemetry collector, scanner engine, and external integration starts **off** by default. All four subsystems run 100% deterministically with zero external LLM calls, zero cloud egress, and explicit human ownership over triage and closure decisions.

## Distinguish authorized test activity from detection evidence

These four subsystems remain defensive. The separate [authorized red-team workflow](redteam.md#offensive-actions) can generate real target traffic only after its own opt-in and acknowledgements. Record the authorized scope, workflow ID, test principals, and UTC test window with the test evidence so reviewers can compare resulting WAF, identity, EDR, and SIEM observations with the planned activity. Authorized traffic is not automatically excluded or dismissed by detectors.

Offline `panoptes replay` and WAF simulation send no target traffic; model drafts also cannot dispatch tests. Missing telemetry, sampling, or a rule that did not run is a coverage gap, not a pass. Keep intake tokens separate from browser administrator consent, review each match against its evidence, and preserve the existing human triage, temporary-mitigation, root-cause follow-up, and SLA boundaries.

## Local zero-egress behavioral ML and pattern intelligence

Panoptes pairs its deterministic detection rules and statistical baselines with an embedded, locally executed multi-head neural ensemble (`panoptes-behavioral-v2.0.0`) documented in the [Behavioral Intelligence Model Card](../scripts/ml/MODEL_CARD.md).

### Model architecture and invariants

| Property                         | Specification                                                                                                                                                                                                                                                                                                                                                                                                                 |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Model version**                | `panoptes-behavioral-v2.0.0` (schema version `2`, MIT-licensed, deterministic seed `20261229`)                                                                                                                                                                                                                                                                                                                                |
| **Weights artifact**             | `packages/core/src/behavioral-model-weights.json` (`575 KB` pure-ASCII JSON, IEEE-754 float32 base64 tensors; runtime loading validates JSON bundle schema/contracts and float32 tensor structure/byte lengths, while the exact SHA-256 artifact digest `6efd4d934e4a75ad29326d452ac3425e7dfcdd8b71498b920bd72f55bcbe76d0` is verified in the automated test suite `packages/core/src/behavioral-ml.test.ts`, not at runtime) |
| **Runtime engine**               | `packages/core/src/behavioral-ml.ts` (zero external runtime dependencies, zero Python runtime, `~0.17-0.49 ms` per window, `$0.00` per inference, 100% backward-compatible with legacy 36-feature callers)                                                                                                                                                                                                                    |
| **Total parameters**             | `107,488` (`97,168` 3-member diverse calibrated ensemble + `10,320` Head B: `9,720` benign-only denoising autoencoder `48->64->24->64->48` + `600` 24-dim latent Mahalanobis statistics)                                                                                                                                                                                                                                      |
| **Shared feature vector**        | 48 domain-clamped behavioral features (original 36 v1 features + 12 v2 features for Spectral DFT/FFT beaconing, inter-arrival entropy, EWMA acceleration, session JA3/UA drift, WAF bypass, EDR, SIEM, peer cosine, dwell)                                                                                                                                                                                                    |
| **Head A (3-member ensemble)**   | Diverse calibrated ensemble (`se_resmlp` + `gated_resmlp` + `feature_attn_mlp`, `97,168` params) over 16 pattern classes with out-of-fold temperature scaling (`T = [0.66734, 0.66433, 0.66622]`) and epistemic JSD uncertainty                                                                                                                                                                                               |
| **Head B (Dual OOD detector)**   | Benign-only denoising autoencoder (`48->64->24->64->48`) + 24-dim latent Mahalanobis OOD detector (`10,320` params) calibrated on held-out benign validation `p99.9` (`is_ood_anomaly = true` when either triggers)                                                                                                                                                                                                           |
| **Head C (Explainability & CF)** | Exact analytical chain-rule ensemble feature attributions (matching `torch.autograd` to `6.62e-8`), counterfactual "what would normalize this?" explanations (`generateCounterfactuals`), and live feedback calibration                                                                                                                                                                                                       |
| **Decision boundary**            | Assistive investigative signal only; never auto-closes findings, never executes automated containment, and never overrides human triage                                                                                                                                                                                                                                                                                       |

### 16 behavioral pattern classes

Head A classifies 48-feature subject windows (`24h`, `7d`, `30d`, `90d`) across `benign_routine` and 15 defensive threat classes:

- `credential_stuffing_spray`
- `impossible_travel_hijack`
- `privilege_escalation_chain`
- `data_exfiltration_staging`
- `lateral_token_abuse`
- `persistence_backdoor_install`
- `defense_evasion_tamper`
- `automated_scraping_beaconing`
- `supply_chain_deploy_abuse`
- `webhook_replay_flood`
- `insider_slow_burn_drift`
- `waf_evasion_origin_probe`
- `container_runtime_escape`
- `cloud_iam_control_plane_takeover`
- `ai_agent_mcp_abuse`

All metrics reported in the [Model Card](../scripts/ml/MODEL_CARD.md) (leak-free held-out synthetic Macro-F1 `0.9997`, temperature-scaled ECE `0.00011`, hard-negative benign classifier FPR `0.000%` across 14 operational benign archetypes / `0.198%` composite `>= 50`, and unseen synthetic OOD AUROC `1.00000` with latent Mahalanobis AUROC `0.99998`) are measured on synthetic behavioral distributions; operators should always review behavioral insights alongside deterministic alerts, epistemic uncertainty bands (`low`, `medium`, `high`), and organizational context.

### Statistical engine, live cross-layer fusion, 39 detection rules, and 40 playbooks

`packages/core/src/behavioral-patterns.ts` computes 48 statistical, spectral, sequence, and cross-layer features per subject (`user`, `api_key`, `share_link`, `network`, `target`), including:

- **90-day baseline velocity, MAD z-score, and EWMA acceleration** with explicit cold-start handling (`has_baseline_history = 0` defaults neutral rather than firing false alarms on new accounts).
- **Pure-TypeScript Spectral DFT/FFT beaconing power**, **inter-arrival entropy**, **circadian off-hours drift**, **inter-arrival coefficient of variation**, and **Haversine impossible-travel scoring**.
- **Markov action-transition surprise**, **MITRE ATT&CK kill-chain stage depth**, **session JA3/User-Agent drift**, **peer-group cosine distance**, and **dwell-time persistence**.
- **Live cross-layer telemetry fusion (`packages/capabilities/src/behavior.ts`):** Pulls live WAF block-to-bypass signals, eBPF EDR runtime alert density and container-escape/privilege signals, SIEM IOC hit ratios, and Kubernetes/cloud control-plane admin ratios into each actor's 48-feature vector during `behavior.analyze`.
- **Multi-actor campaigns** group actors from one source by shared networks, operator and browser pairs, or targets. An actor scoring at least 45 before correlation can start a campaign with enough [individual evidence](#when-an-insight-opens). Otherwise at least two actors must each reach 45 and contribute five or more events between them. Members classified as `benign_routine` with an individual score below 45 keep that score even in a campaign. Check the shared indicators before treating everyone as involved. Only qualifying actors with a nonroutine classification determine the campaign pattern and its potential for high or critical severity.
- **Read the two counts separately.** `actor_count` includes everyone connected to the campaign. `insight_count` counts linked insights across all review states. Twelve actors can share a campaign with zero individual insights. The console shows active campaigns among the latest 25 returned. Results include up to 100 actors ranked by anomaly score and up to 50 values per shared indicator. Storage limits shared operator and browser pairs to 10,000.
- **Operator feedback calibration precision scorecard (`behavior.model_info`):** Tracks live precision across operator-reviewed behavioral insights (`acknowledged` vs `dismissed`) per pattern class and overall so teams can inspect real-world signal quality directly in the console or over MCP.

Panoptes ships **39 built-in YAML detection rules** (`rules/detections/*.yaml`, including 12 behavioral and cross-layer rules: `api_key_multi_network_abuse`, `automated_target_enumeration`, `credential_stuffing_spray`, `defense_evasion_rls_and_mfa`, `impossible_travel_session_jump`, `off_hours_bulk_exfiltration`, `persistence_key_after_role_change`, `privilege_to_delete_destructive_chain`, `waf_evasion_origin_bypass`, `edr_container_escape_with_siem_exfil`, `cloud_iam_audit_tamper_chain`, and `ai_agent_mcp_runaway_enumeration`) paired with **40 playbooks** (`rules/playbooks/*.yaml`).

### When an insight opens

The model gives every active subject a score, and its profile keeps that score. An insight asks a person to look, so it needs both of these:

- **An unusual rating:** a score of 45 or more, or a pattern class other than `benign_routine` with a confidence of 60% or more.
- **Enough activity:** at least ten events, or one of the signs below. With fewer events every share is extreme: one mistyped password makes 100% failures, which says nothing about a person.
  - A threat list or IOC match, impossible travel, a WAF bypass, or an EDR, Kubernetes or cloud admin signal.
  - A successful action that turns off a protection for others, such as row-level security or MFA at the identity provider.
  - Sensitive actions of two kinds. The kinds are privileged, data export, persistence, and destructive actions.
  - Five failed sign-ins.
  - A sensitive action, or any five events, together with a country, network operator or browser that the subject does not use.

A single sensitive action does not count as sensitive activity, because everybody shares a file or changes a password now and then. It does count when it turns off a protection or comes together with an unknown country, operator or browser. Without a history, it can still get a high score because the order of the actions is unusual.

A subject has a history after three active days. From then on, its own past decides what is unusual:

- **Routine actions:** An action is routine when the subject did it on at least three days and on at least half of its active days. It counts as privileged, destructive, persistence or data export activity only from the point where it exceeds the usual daily amount. A sync key that exports every day stays quiet, and the same key with far more exports does not.
- **Known devices:** Moving between a usual laptop and phone is not session drift, and neither is a browser update. A move to or from an unknown browser counts. Even a single event can come from an unfamiliar browser when the subject or eligible peers have browser history. This evidence can qualify a small sample without a session transition. The anomaly threshold still applies.
- **Travel:** A usual browser that moves to a new network operator, for example in a hotel, is not a stranger. It becomes one when the country is new as well, when it moves more than twice in the window, or when something sensitive beyond the routine happens there. A single export or share is not enough for that, a single privileged, persistence or destructive action is.
- **Peers:** The distance to peers counts only beyond the distance that is normal among them, and only as far as the subject also moved away from its own usual mix of actions. API keys that each do another job are not suspicious for that reason.

During the first days, the surroundings of a subject stand in for its history:

- **Habits of the others:** A browser, a network operator or a sensitive action is usual when at least five others, and at least a tenth of them, have it in the same window. Panoptes compares people with people and keys with keys of the same source, and the actions of administrators only with those of other administrators. A sensitive action counts only beyond the amount that nine out of ten of the others who do it stay within. These amounts excuse nothing once an unknown operator or browser appears, and no exports next to several other unusual actions. A rare browser belongs to a subject that uses it where the others work. Somebody with a history vouches only for browsers and operators that they used before, so an intruder on many accounts does not make a tool usual.
- **Scheduled keys:** An API key that works from one client through the whole window is not a beacon, and its usual actions are no data export. This ends when its sensitive actions exceed four times the amount of the first half of the window.
- **New accounts:** Creating the account, and two password and two MFA changes, belong to setting it up.

Panoptes also scores activity from an unfamiliar client separately. When that assessment wins, its event IDs, timestamps and supporting evidence describe the selected events. The profile still counts every event in the window. Compare `scored_event_count` with `window_event_count` under baseline deviations. An empty `cross_layer` object on a partial assessment means that the score excludes whole-window telemetry.

### How to prioritize insights

Read the severity explanation in the summary or `severity_reason` in **Evidence payload**. A score measures how unusual an activity is. Severity also accounts for its potential impact.

- **Critical** requires a score of at least 75 and a successful protection change, a critical or privilege-related endpoint signal, or a high-impact class with at least 75% confidence and three matched stages.
- **High** applies when other telemetry or protection changes corroborate the anomaly, when a high-impact class has at least 75% confidence, or when a nonroutine class scores at least 65.
- **Medium** covers the remaining insights, including unusual routine activity without corroboration. Check the event history before promoting an insight to a case.

Know these limits when you review:

- **Travel and new devices can produce false positives.** Compare the location and time with known travel before drawing a conclusion.
- **Cold starts can miss unusual activity.** During the first three active days, a new subject has little history. Compare gradual changes in export volume and access rights with independent evidence. Shared client details alone cannot establish identity.
- **A new account has no past.** When only an unknown device uses an account without a history, it looks like a new colleague who works from home. The reverse also happens: somebody without a history who works at home with a browser that few colleagues have, and uses a phone in between, can look like an intruder.
- **Missing network data limits client comparisons.** Panoptes needs an autonomous system number (ASN) to select an event for separate scoring as activity from an unfamiliar client. Without an ASN, an unfamiliar browser can still contribute evidence in the full window when the subject or peers have browser history. Opening an insight still requires an [unusual rating](#when-an-insight-opens) based on score or classification confidence.
- **A campaign can name a whole company.** One unusual member is enough to list everybody who shares the office network and browser.
- **History can be taught.** The history covers 90 days and is refreshed every day, including activity that nobody has reviewed. The browser, network and amounts of an intruder who stays unnoticed become usual over time.

### Deterministic purple-team cross-layer detection replay (`panoptes replay`)

`packages/core/src/detection-replay.ts` provides an offline, zero-network, strictly defensive purple-team detection replay harness covering **10 built-in scenarios** (8 multi-layer attack chains + 2 hard-negative operational benign baselines: `ci_bot_benign_hard_negative` and `sre_break_glass_benign_hard_negative`). Each scenario executes the real SIEM parsers and correlation engine, eBPF EDR rules, `panoptes-behavioral-v2.0.0` neural ensemble + OOD detectors, cross-layer attack stories, and WAF dry-run simulator offline to validate **100% TPR / 0% FPR**:

```sh
pnpm panoptes replay --format markdown
pnpm panoptes replay --scenario sqli_waf_bypass_to_edr_shell --format json
```

See [Operator CLI](cli.md#purple-team-cross-layer-detection-replay-panoptes-replay) for the full 10-scenario list and exit codes.

### Capabilities and console views

- **Background analysis:** Worker job `behavior.analyze` (also callable via REST `behavior.analyze` with `run` scope) evaluates recent activity with live cross-layer WAF/EDR/SIEM fusion and updates `behavioral_profiles`, `behavioral_campaigns`, and `behavioral_insights`. Called over REST, it shares the API process, so it pauses often enough for other requests to be served while it matches SIEM rows, scores and correlates, and it stops once the caller has gone. Nothing from a stopped run is saved. The console stops waiting after 30 seconds, and a run over several thousand active subjects can take longer than that. If the 24-hour window is still too large, call the operation over REST for one `source` at a time.
- **Hourly schedule.** In **Jobs**, look for **Analyze behavioral activity**. With eligible activity in the last 24 hours, the worker queues one analysis at a time behind alert evaluation. It reads up to the newest 50,000 events, excluding generated risk scores. Each scheduled job has one attempt. The next run waits one hour after success or failure. A lost lease rolls back all results. Rules that become due during analysis wait for that worker to finish.
- **Review history.** Each subject can keep one open insight per source and window across midnight. For a different pattern, higher severity takes precedence over anomaly score. A weaker replacement advances the last activity time but leaves the earlier evidence and class intact. A review covers only the classes named in the insight on that UTC day. Another class or a new day can open another insight. A campaign continues when its start moves less than a day, its activity overlaps and at least half the smaller group's members match. Insights send no notifications. Panoptes retains old profiles and insights.
- **Concurrent edits.** Send the insight's `updated_at` as `expected_updated_at` on review and promotion. Review also accepts the displayed `pattern_class`. These checks are optional for older clients. A mismatch returns `409 conflict` without applying the request. The console reloads the list. Read the latest evidence before retrying, even if the pattern did not change. When a case subject lookup fails, the console keeps available links visible. Use **Retry subject matches** before concluding there are no related insights.
- **Read-only REST and MCP tools:** `behavior.model_info` (`behavior_model_info`), `behavior.insights_list` (`behavior_insights_list`), `behavior.insight_get` (`behavior_insight_get`), `behavior.profiles_list` (`behavior_profiles_list`), `behavior.profile_get` (`behavior_profile_get`), and `behavior.campaigns_list` (`behavior_campaigns_list`).
- **Triage actions (REST and browser only, `mcp: false`):** `behavior.insight_review` (`open`, `acknowledged`, `dismissed`, with the optional `pattern_class` that the reviewer saw) and `behavior.insight_promote` (creates an investigation case citing the ML pattern class, composite anomaly score, epistemic uncertainty, analytical feature attributions, counterfactuals, and MITRE techniques).
- **Reopening reviewed insights:** Each review records the severity it was made at (`reviewed_severity`). If a later analysis scores the same insight higher than that, an `acknowledged` or `dismissed` insight returns to `open` with its reviewer, note, and case link intact. A score that drops and comes back to the reviewed severity does not reopen it, and `promoted_to_case` insights stay with their case. A reopened insight leaves the precision scorecard until someone reviews it again.
- **Web console:** Embedded inside **Detection -> Detections** (`/detections`), **Detection -> Cases** (`/cases`, under **Behavioral intelligence**), and **Inventory -> Identities** (`/identities`) without adding extra sidebar routes.

## Smart multi-vendor WAF mitigations and remediation follow-ups

Panoptes generates deterministic, copy-ready temporary WAF and edge rule suggestions from finding evidence while strictly enforcing a permanent separation between **temporary perimeter mitigation** and **root-cause remediation**.

### Non-negotiable framing: temporary mitigation only, never a remediation

1. **Never closes a finding:** Recording, enabling, or enforcing a WAF rule (`mitigations.create`, `mitigations.update_mode`) never sets `findings.status = 'fixed'`, never sets `resolved_at`, and never pauses work-queue or compliance framework remediation SLA clocks.
2. **Honest non-applicable gating:** `suggestWafMitigations()` (`packages/core/src/waf-mitigations.ts`) inspects finding evidence, rule IDs, CWEs, and routes before generating rules. For non-HTTP or non-perimeter findings (such as leaked repository secrets, IaC misconfigurations, local CLI bugs, or internal batch jobs), Panoptes explicitly reports `applicable: false` with a clear technical explanation rather than inventing a misleading WAF rule -- while still producing a concrete **Root-Cause Remediation Follow-Up** blueprint.
3. **Audit-first rollout and bounded TTLs:** Every generated provider rule ships with both an **Audit / Log** expression (recommended initial rollout to observe false positives) and an **Enforce / Block** expression, explicit false-positive risk (`low`, `medium`, `high`), documented coverage gaps, and severity-tiered expiry ceilings:
   - `critical`: max **30 days**
   - `high`: max **60 days**
   - `medium`, `low`, `info`: max **90 days** (hard database constraint `finding_mitigations_ttl_check`: `expires_at <= created_at + interval '2160 hours'`)
4. **Mandatory atomic follow-up pairing:** Calling `mitigations.create` atomically pairs the temporary mitigation with either an existing open `remediation_followups` record on the same finding or a newly created root-cause follow-up inside the same PostgreSQL transaction.
5. **No WAF-only verification:** `followups.update` refuses `status = 'verified_fixed'` if `verification_evidence.waf_only` is `true` or if verification evidence is missing on an unfixed finding.
6. **Live WAF hit telemetry and post-fix WAF retirement:**
   - `mitigations.telemetry` (`mitigations_telemetry`) analyzes live `waf_http` SIEM events for a recorded rule over a bounded window to report scoped traffic volume, rule hits, estimated false positives, top source IPs, and promotion/retirement readiness.
   - When a finding is triaged to `fixed` while an `audit_only` or `enforcing` WAF mitigation remains active, Panoptes automatically flags `waf_cleanup_required = true` on linked `remediation_followups` records so operators remember to retire the temporary edge rule (`mitigations.update_mode` -> `retired` with a required `retirement_reason`) after the root-cause fix is verified in production.

7. **Controls outside the WAF:** `mitigations.create` also records a `seccomp_profile`, `host_firewall` or `k8s_network_policy`, on any finding, including one that no WAF rule fits. They use provider `other`, follow the same expiry limits and need the same paired follow-up. Panoptes doesn't deploy or remove them. `mitigations.telemetry` refuses them because web logs can't show them.
8. **Checks:** A signed-in person tests an active control and records the result with `mitigations.record_check`. Panoptes keeps who recorded the last check, when, and what the test showed. A mode change removes it, because the check was about the earlier mode, and the finding comments keep every check. API tokens can't record one. A check never closes the finding.

### Supported WAF providers and attack classes

- **7 native WAF rule generators:** **Cloudflare** (`cloudflare`), **AWS WAFv2** (`aws_waf`), **ModSecurity / OWASP CRS** (`modsecurity`), **NGINX** (`nginx`), **Google Cloud Armor** (`cloud_armor`), **Fastly VCL** (`fastly`), and **Envoy / Istio** (`envoy`), plus `other` when recording custom edge controls (`waf_rule`, `rate_limit`, `edge_block`, `feature_flag`, `network_acl`) or a control outside the WAF.
- **15 HTTP attack classes:** `sql_injection`, `cross_site_scripting`, `ssrf`, `path_traversal`, `command_injection_rce`, `xxe_xml_injection`, `auth_bypass_missing_auth`, `credential_stuffing_rate_abuse`, `open_redirect`, `graphql_abuse`, `sensitive_endpoint_exposure`, `deserialization_prototype_pollution`, `crlf_header_smuggling`, `cors_csrf_guard`, and `cve_http_virtual_patch`.

### Dry-run simulator, rule consolidation, and remediation ticket runbooks

- **Deterministic Dry-Run Payload & Bypass Simulator (`findings.waf_simulate` / `findings_waf_simulate` + `panoptes waf-simulate`):** Simulates candidate temporary WAF rules offline against a benign false-positive traffic corpus and inert attack-evasion vectors (such as double URL encoding, Unicode normalization, header casing, and body-inspection limits like Fastly VCL body-blind inspection), returning estimated attack coverage, benign false-positive checks, residual bypass risks, hardening recommendations, and provider capacity/WCU/byte budgets.
- **Multi-Finding Rule Consolidation (`mitigations.consolidate_preview` / `mitigations_consolidate_preview`):** Groups open findings sharing attack class, host, and 2-segment route prefix into minimal provider rule groups with estimated rule count and AWS WCU savings, paired with a unified root-cause remediation sprint plan so teams never lose track of underlying fixes.
- **Copyable Root-Cause Remediation Ticket & 4-Step Post-Fix WAF Retirement Runbook (`panoptes waf-suggest --ticket`):** Generates tracker-ready Markdown for **Jira**, **GitHub**, **Linear**, or generic issue trackers (`--tracker jira|github|linear|generic`) combining the temporary mitigation metadata, root-cause remediation checklist, verification criteria, and a 4-step post-fix WAF retirement runbook (verify root-cause fix in production, switch WAF rule from enforce to audit/log, observe zero legitimate impact, then retire rule and record `retirement_reason`).

### Offline CLI preview, capabilities, and console views

- **Offline CLI (`panoptes waf-suggest` and `panoptes waf-simulate`):** Preview temporary WAF rules, copyable remediation tickets, dry-run bypass simulations, and multi-finding consolidation offline from SARIF 2.1.0 or findings JSON with zero network or LLM calls (see [Operator CLI](cli.md#temporary-waf-mitigation-preview-panoptes-waf-suggest)):
  ```sh
  pnpm panoptes waf-suggest --sarif panoptes-native.sarif --provider cloudflare --ticket --tracker jira
  pnpm panoptes waf-simulate --input panoptes-native.sarif --provider envoy --format markdown
  ```
- **Read-only REST and MCP tools:** `findings.waf_suggest` (`findings_waf_suggest`), `findings.waf_simulate` (`findings_waf_simulate`), `mitigations.consolidate_preview` (`mitigations_consolidate_preview`), `mitigations.list` (`mitigations_list`), `mitigations.telemetry` (`mitigations_telemetry`), and `followups.list` (`followups_list`).
- **Triage actions (REST and browser only, `mcp: false`):** `mitigations.create`, `mitigations.update_mode`, `mitigations.record_check` (signed-in people only), `followups.create`, and `followups.update`.
- **Web console:** Rendered on every finding detail screen (`/findings/:id` with **Temporary WAF mitigation**, dry-run simulator, and **Root-cause remediation follow-up** cards including copyable ticket/retirement runbooks) and tracked queue-wide under **My work -> Follow-ups** (`/work`).

## Opt-in Linux eBPF CO-RE kernel EDR

Panoptes includes an optional, MIT-licensed, strictly defensive, read-only Linux eBPF CO-RE kernel sensor and Node.js 26 streaming userspace collector under [sensor/ebpf/](../sensor/ebpf/README.md). It is **off by default** in Docker Compose and Kubernetes.

### Kernel tracepoints, adapters, and license discipline

- **12 read-only Linux kernel tracepoints** (Linux kernel `>= 5.8` with `CONFIG_DEBUG_INFO_BTF=y`, streaming over a 4 MiB `BPF_MAP_TYPE_RINGBUF`):
  - `tracepoint/sched/sched_process_exec`
  - `tracepoint/syscalls/sys_enter_openat`
  - `tracepoint/syscalls/sys_enter_connect`
  - `tracepoint/syscalls/sys_enter_ptrace`
  - `tracepoint/syscalls/sys_enter_setns`
  - `tracepoint/syscalls/sys_enter_mount`
  - `tracepoint/syscalls/sys_enter_memfd_create`
  - `tracepoint/syscalls/sys_enter_init_module`
  - `tracepoint/syscalls/sys_enter_finit_module`
  - `tracepoint/syscalls/sys_enter_bpf`
  - `tracepoint/syscalls/sys_enter_io_uring_setup`
  - `tracepoint/syscalls/sys_enter_userfaultfd`
- **In-agent burst deduplication:** `sensor/ebpf/agent.ts` deduplicates repeated high-frequency syscall bursts inside a configurable sliding window (`PANOPTES_EDR_DEDUP_WINDOW_MS`, default `2000` ms) while preserving exact `events_deduped` and `events_dropped` telemetry counters.
- **Multi-producer external adapters and companion manifests:** When running Cilium **Tetragon**, **Falco**, Linux **`auditd`**, **`osquery`**, or **`/proc`** fallback (or on kernels without BTF), set `PANOPTES_EDR_MODE=tetragon|falco|auditd|proc|auto` to run with **zero added Linux capabilities** as non-root UID `1000`. Ready-to-deploy companion manifests ship at [charts/panoptes/examples/tetragon-tracingpolicy.yaml](../charts/panoptes/examples/tetragon-tracingpolicy.yaml) and [charts/panoptes/examples/falco-panoptes-webhook.yaml](../charts/panoptes/examples/falco-panoptes-webhook.yaml).
- **Hardened container and license posture:** Native eBPF mode drops all capabilities (`cap_drop: [ALL]`), adds only `CAP_BPF` and `CAP_PERFMON` (no `privileged: true`, no `CAP_SYS_ADMIN`), enforces Seccomp `RuntimeDefault` (`seccompProfile.type: RuntimeDefault`), mounts `/sys/kernel/btf` and `/sys/kernel/tracing` read-only, uses `readOnlyRootFilesystem: true`, and never kills processes, drops packets, or mutates kernel memory. All Panoptes sensor code is MIT-licensed (`SEC("license") = "Dual MIT/GPL"` standard kernel verifier tag for read-only tracepoint helpers), and the optional C loader dynamically links against system OS libraries (`libbpf1` `BSD-2-Clause OR LGPL-2.1`, `libelf1` `LGPL-3.0-or-later`, and `zlib1g`) with zero GPL/AGPL npm runtime dependencies.

### 22 deterministic kernel rules, lineage trees, and runtime-to-finding correlation

`packages/core/src/edr.ts` evaluates **22 built-in deterministic kernel detection rules** on ingested telemetry, reconstructs process lineage trees (up to depth 64), and links runtime hits to matching open code/image/cloud findings:

| Rule ID                                    | Runtime behavior detected                                                         |
| ------------------------------------------ | --------------------------------------------------------------------------------- |
| `edr:container_escape_ns_mount`            | Container namespace (`setns`) or mount escape attempt                             |
| `edr:docker_socket_access`                 | Direct access to the host Docker or containerd control socket                     |
| `edr:fileless_memfd_exec`                  | Fileless execution via `memfd_create`                                             |
| `edr:k8s_serviceaccount_token_theft`       | Unexpected read of Kubernetes ServiceAccount token files                          |
| `edr:credential_file_access`               | Sensitive host credential or secret file read                                     |
| `edr:web_or_db_spawns_shell`               | Web server, runtime, or database spawning an interactive shell                    |
| `edr:reverse_shell_network_pattern`        | Shell or interpreter outbound reverse-shell connection pattern                    |
| `edr:cloud_imds_metadata_access`           | Workload egress to cloud instance metadata (`169.254.169.254`)                    |
| `edr:ptrace_process_injection`             | Cross-process memory inspection or `ptrace` attachment                            |
| `edr:kernel_module_load`                   | Runtime kernel module insertion (`init_module`/`finit_module`)                    |
| `edr:tmp_or_shm_binary_exec`               | Binary execution from `/tmp`, `/dev/shm`, or writable temp paths                  |
| `edr:privilege_escalation_uid0`            | Unexpected transition to UID `0` privilege                                        |
| `edr:persistence_cron_or_systemd`          | Cron or systemd persistence path access/modification                              |
| `edr:cryptominer_stratum_activity`         | Cryptominer binary or Stratum pool egress pattern                                 |
| `edr:defense_evasion_log_tamper`           | Security or audit log truncation/tampering activity                               |
| `edr:sensitive_env_harvest`                | Bulk `/proc/*/environ` or host secret environment harvesting                      |
| `edr:rogue_bpf_program_load`               | Non-allowlisted process issuing `bpf(BPF_PROG_LOAD)` or attaching rogue eBPF code |
| `edr:io_uring_evasion_channel`             | Unexpected container/shell initializing `io_uring_setup` to bypass syscall audit  |
| `edr:userfaultfd_kernel_exploit_primitive` | Unprivileged or container `userfaultfd` kernel race/heap-spray primitive          |
| `edr:cloud_imds_v1_credential_theft`       | Non-cloud-agent HTTP port 80 egress to IMDS (`169.254.169.254`, `fd00:ec2::254`)  |
| `edr:ld_preload_hijack`                    | `/etc/ld.so.preload` write or `LD_PRELOAD` pointing into `/tmp` or `/dev/shm`     |
| `edr:crypto_miner_stratum_behavior`        | Stratum mining ports (`3333`, `4444`, `14444`) or miner CLI indicators (`xmrig`)  |

### Opt-in deployment and intake endpoints

- **Docker Compose (`compose.edr.yaml`):** Place a least-privilege EDR collector or `run`-scoped non-CI bearer token in a `0400` host file (`./edr-token.private`) and layer [compose.edr.yaml](../compose.edr.yaml):
  ```sh
  docker compose -f compose.yaml -f compose.edr.yaml up -d --build edr-sensor
  ```
- **Kubernetes Helm DaemonSet (`edr.enabled: false` by default):** Enable explicitly in [charts/panoptes/values.yaml](../charts/panoptes/values.yaml) with a pre-created Kubernetes Secret (`edr.tokenExistingSecret`). The chart pulls `ghcr.io/eventools-io/panoptes/edr-sensor` at the chart's own version. See [sensor/ebpf/README.md](../sensor/ebpf/README.md) and [Kubernetes deployment](kubernetes.md).
- **HTTP intake endpoints (collector or `run`-scoped non-CI Bearer token only; blocked on gateway public browser listeners; memory-bounded per-token `429` token-bucket rate limiting with `Retry-After`):**
  - `POST /v1/edr/heartbeat` -- Uncompressed `application/json`, max 64 KiB; registers/updates `edr_sensors` (default token bucket: burst `600` req, refill `600 req/min` per token).
  - `POST /v1/edr/ingest` -- `application/json`, `application/x-ndjson`, or `application/ndjson`, optional `Content-Encoding: zstd` (native Node 24) or `gzip`, max 5 MiB (before and after decompression) and 5,000 events per batch (default token bucket: burst `120` req, refill `120 req/min` per token).
- **Read-only REST and MCP tools:** `edr.sensors_list` (`edr_sensors_list`), `edr.detections_list` (`edr_detections_list`), and `edr.events_search` (`edr_events_search`).
- **Triage and ingest (REST and browser only, `mcp: false`):** `edr.heartbeat`, `edr.ingest`, and `edr.detection_update` (supports promoting a runtime detection into a tracked case).
- **Notices:** High and critical detections create an [inbox notice](inbox.md#serious-detections) and count toward [reminders](inbox.md#reminders-for-unanswered-work) while they are `open`.
- **Reopening triaged detections:** Each `edr.detection_update` records when the decision was made and at what severity (`triaged_at`, `triaged_severity`). A `resolved` or `mitigated` detection returns to `open` when ingest receives a matching event observed after that time. A `false_positive` returns to `open` only when such an event is also more severe than the one reviewed. Replayed events are ignored, and late events observed before the decision update the counts and severity without reopening it. `investigating` detections and existing case links are left alone. The comparison uses the sensor's clock, so keep sensor hosts synchronized.
- **Web console:** Integrated under **Inventory -> Cloud & K8s posture -> Runtime EDR (eBPF)** (`/cloud-posture`). Notices link straight to it at `/cloud-posture/runtime`.

## High-volume partitioned PostgreSQL SIEM

Panoptes includes a native high-volume SIEM ingestion and correlation pipeline built on PostgreSQL declarative range partitioning without requiring a separate JVM search cluster.

### Ingestion endpoint and 10 zero-ReDoS parsers

- **Endpoint:** `POST /v1/siem/ingest` (collector or `run`-scoped non-CI Bearer token; served on standalone desks and the separated private client listener `PANOPTES_ACCESS_CLIENT_PORT`, blocked on gateway public browser listeners).
- **Wire limits, compression, and rate limiting:** Accepts `application/json`, `application/x-ndjson`, `application/ndjson`, and `text/plain` with optional native Node 24 **`Content-Encoding: zstd`** or **`gzip`** (stacked encodings rejected). Enforces a strict **10 MiB** cap before and after decompression (with a 16 MiB Zstd window ceiling, blocking decompression bombs with HTTP `413`), at most **10,000 records** per batch, and memory-bounded per-token LRU token-bucket rate limiting (`429` + `Retry-After`, default burst `120` req with `120 req/min` refill per token, capped at `2,048` active keys).
- **10 linear-time zero-ReDoS parsers** (`format=auto|ocsf|cef|syslog|cloud_audit|waf_http|k8s_audit|dns_query|scm_audit|network_flow|vault_audit` in `packages/core/src/siem.ts`):
  1. **OCSF (`ocsf`)** -- Open Cybersecurity Schema Framework JSON records. An Authentication logon (class 3002) counts as a sign-in. Its actor is the account in `user`, or `actor.user` when `user` names nobody. A record that the source denied (`action_id` 2) or blocked, dropped, reset or rejected (`disposition_id` 2, 6, 21 or 25) gets the outcome `denied` or `blocked`, whatever its status says.
  2. **ArcSight CEF (`cef`)** -- Common Event Format key-value lines with escape handling. An `act` that says blocked, dropped, reset or rejected gives the outcome `blocked`.
  3. **RFC 5424 / RFC 3164 Syslog (`syslog`)** -- Structured and traditional syslog lines. The traditional form can start with `Dec 31 23:59:58` or with an RFC 3339 time such as `2026-12-31T23:59:58.123456+00:00`. Without a `<PRI>` prefix, an RFC 3339 line also needs a host and a `tag:` or `tag[pid]:`, unless you set `format=syslog`. A time without a year gets the latest year that puts it no more than 7 days after the line arrived. Lines that `sshd` writes about a client that never signed in get the outcome `denied`. Only failed passwords and unknown users count towards the brute force rules.
  4. **Cloud Audit (`cloud_audit`)** -- AWS CloudTrail (`{ "Records": [...] }` or individual records), GCP Audit Logs, and Azure Activity logs. The outcome of an AWS `ConsoleLogin` or `CheckMfa` comes from `responseElements`, because a failed sign-in has no `errorCode`. A failed sign-in of an IAM user has no ARN either, so its `actor` is only the user name. `attrs.console_user`, such as `aws:000000000000:alice`, is the same for both. Microsoft Entra sign-in logs aren't supported.
  5. **WAF / HTTP Edge (`waf_http`)** -- Cloudflare, AWS WAFv2, ModSecurity, NGINX, Cloud Armor, Fastly VCL, and Envoy HTTP/WAF logs (directly powering live `mitigations.telemetry` hit verification).
  6. **Kubernetes Audit (`k8s_audit`)** -- Kubernetes API server `audit.k8s.io/v1` events, and the same events from GKE, which arrive as Google Cloud Audit entries with the service name `k8s.io`. Other Google Cloud entries stay `cloud_audit`. Earlier releases stored the GKE events as `cloud_audit` too, with actions such as `io.k8s.core.v1.secrets.list`. When you upgrade, change custom rules that match those values to `k8s_audit` and actions such as `list:secrets`.
  7. **DNS Query (`dns_query`)** -- Structured DNS resolver logs with deterministic linear-time Shannon-entropy subdomain tunneling and DGA/NXDOMAIN scoring. IPv6 reverse lookups (one hex digit per label under `ip6.arpa`) aren't scored.
  8. **SCM Audit (`scm_audit`)** -- GitHub and GitLab audit log events (including branch protection removal, direct pushes, workflow changes, and repository permission edits). Workflow runs, approvals, pins and runner status events are stored as `info` with the tag `scm_workflow_activity`. Turning on secret scanning or push protection is `info` too, with the tag `scm_secret_protection_enabled`.
  9. **Network Flow (`network_flow`)** -- Google Cloud VPC flow and firewall logs, and AWS VPC flow logs in the default text format or as JSON with the AWS field names. Flow logs have one record for each direction. Both become an event from the client to the server: `src_ip` is the side that connected, `attrs.dest_port` is the service port, and the size is in `attrs.bytes_to_client` or `attrs.bytes_to_server`. Without TCP connection logging, the ports decide which side is the server. The tag `flow_internal`, `flow_from_outside` or `flow_to_outside` says where the client and the server are. Only private, shared, loopback and link-local addresses count as internal, so public IPv6 addresses inside a VPC count as outside. AWS intervals without traffic are refused with a reason. AWS text lines in a custom format aren't supported; send those as JSON.
  10. **Vault Audit (`vault_audit`)** -- HashiCorp Vault and OpenBao JSON audit log entries, either direct or wrapped in a Google Cloud Logging entry under `jsonPayload`. Only `response` entries set the outcome and carry rule tags, because Vault logs each call twice. Turning off an audit device counts on the `request` entry too: the device that is turned off never logs the response. A certificate without a common name is shown as its role and key ID. Tokens, accessors, wrapping info, headers, and request or response `data` are never stored.

### Watch Kubernetes secrets

Three rules watch for this:

- `siem:k8s_secret_list_read` matches one successful request that covers every secret in a namespace, or more than one namespace, such as `kubectl get secrets -A`.
- `siem:k8s_bulk_secret_enumeration` matches one account reading five different secrets within five minutes.
- `siem:k8s_secret_list_denied_burst` matches one address refused ten times within five minutes when listing secrets.

What to know before you use them:

- **Turn on the logs first.** GKE doesn't record secret reads until you turn on [Data Access audit logs](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging) for Kubernetes Engine. On other clusters, the audit policy must record `get`, `list` and `watch` on `secrets` at the `Metadata` level. Don't use a higher level: it puts the secret values in the log. Then send the records to `POST /v1/siem/ingest`: the rules only see what arrives there.
- **Expect some matches on the first day.** cert-manager, External Secrets, monitoring tools, ingress controllers, Argo CD and `helm list` all read secrets this way. Check each account in the case, then add the ones you expect to the rule's exclusions. Only an administrator can do this.
- **Give each exclusion a program.** Select **Exclusions** on the rule and enter one per line: the account, a space, then how its user agent starts, such as `system:serviceaccount:cert-manager:* cert-manager/`. With the program on the line, the same account used from another program still matches. Write the account exactly as the event shows it, because letter case counts. If a name contains a space, set the exclusion with `siem.rule_save` instead.
- **A user agent can be faked.** Someone who copies the program's name isn't caught by that rule. Limit which secrets each account can read as well.
- **Impersonated requests always match.** The event names both accounts.
- **Exclusions, Pause and Enable don't overwrite someone else's change.** If the rule changed after your page loaded it, the save is refused. API callers get the same check when they pass the rule they read as `expected_rule`. The **Save correlation rule** form has no such check: if you enter the key of an existing rule, it replaces that rule.
- **A built-in rule that nobody changed follows each release,** even if it has matched or been paused. If you change anything else about it, such as its severity or its exclusions, it keeps your version and later releases don't update it.
- **Remove exclusions before a Helm rollback to a release that doesn't have them.** `helm rollback` keeps the database, and the older release skips every rule with an exclusion without a warning. A custom rule stops running, and a built-in rule goes back to its default settings.

#### Add a canary

A canary is a fake secret that nothing uses, so any read of it is worth a look.

1. Create a secret with an ordinary name and a made-up value, such as `canary-db-admin` in the `demo` namespace.
2. Under **Detection -> Events -> SIEM**, open **Correlation rules** and select **Save correlation rule**.
3. Set **Severity** to **Critical**, **Mode** to **Single event**, **Match field** to `target`, **Operator** to `equals` and **Match value** to `demo/secrets/canary-db-admin`. Set **MITRE ATT&CK techniques** to `T1552.007`, fill in the key, title and description, and save.
4. Read the secret once, and check that a case opens. Later reads join that case while it is open. Once someone owns the case, a read by another account can open a new one, at most hourly. A read after the case is closed also opens a new one.

A request that lists every secret, or covers every namespace, doesn't match the canary's full name. The `siem:k8s_secret_list_read` rule covers that. For a canary in another system, match the name its logs use, such as the full resource name in `target` for Google Secret Manager.

### Watch Vault

Six rules watch HashiCorp Vault and OpenBao audit logs:

- `siem:vault_certificate_two_addresses` matches one TLS certificate identity logging in successfully from two or more addresses within two hours.
- `siem:vault_many_certificates_one_address` matches 10 or more distinct TLS certificate identities logging in successfully from one address within one hour.
- `siem:vault_machine_capability_check` matches a machine identity calling `sys/capabilities`, `sys/capabilities-self`, or `sys/capabilities-accessor`. Human logins (`userpass`, `ldap`, `okta`, `oidc`, `github`) are left out because the Vault web UI makes these calls.
- `siem:vault_root_token_used` matches any completed API response authenticated with a token that holds the `root` policy.
- `siem:vault_audit_device_disabled` matches a `delete` on `sys/audit/<name>` that Vault didn't refuse, once per device and hour. An allowed attempt on a device that doesn't exist matches too, because the device that is turned off never logs the result.
- `siem:vault_bulk_secret_read` matches one identity reading 50 or more distinct KV or generic secrets within 10 minutes. Metadata listings, denied reads, and non-KV engines are left out.

What to know before you use them:

- **Turn on an audit device and ship the JSON lines.** Enable a Vault `file` or `socket` audit device (without `log_raw`), or collect Vault's JSON audit output through Google Cloud Logging (`jsonPayload`). Forward those lines as NDJSON or JSON to `POST /v1/siem/ingest`. The rules only see what arrives there.
- **Expect some matches on the first day.** A TLS certificate shared by several machines triggers `siem:vault_certificate_two_addresses`. Several machines behind one NAT address trigger `siem:vault_many_certificates_one_address`. External Secrets Operator or Terraform reading many secrets in a run triggers `siem:vault_bulk_secret_read`. Review each match, then have an administrator add expected accounts or addresses to the rule's exclusions.
- **Know the limits.** A stolen certificate used from its own machine's address looks normal to `siem:vault_certificate_two_addresses`. That rule also needs both logins to happen within two hours, so an infrequent certificate used hours apart from two addresses will not match.

### Watch for stolen access

These rules look for someone who already has a working key, password or token, so nothing fails and no exploit shows up.

| Rule                                       | Matches                                                                                                                                        | Needs                          |
| ------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| `siem:internal_port_sweep`                 | One internal host contacts 20 others within 10 minutes on the same port for remote access, cluster control or monitoring agents (9100 to 9999) | Network flow logs              |
| `siem:outside_client_reads_many_databases` | One public address gets 10 KB or more from each of 5 servers within an hour, on the usual database and cache ports                             | Network flow logs              |
| `siem:outside_client_reads_many_ports`     | The same from 10 different ports, as when every database has a port of its own                                                                 | Network flow logs              |
| `siem:sign_in_after_guessing`              | 10 failed sign-ins to one account, then a successful one from the same address                                                                 | SSH or OCSF sign-in logs       |
| `siem:aws_sign_in_after_guessing`          | The same for an IAM user and the AWS console                                                                                                   | AWS CloudTrail                 |
| `siem:ssh_sign_in_to_many_accounts`        | One address signs in to 20 accounts over SSH within an hour                                                                                    | SSH server logs                |
| `siem:k8s_service_account_from_outside`    | A Kubernetes service account is used from a public address                                                                                     | Kubernetes audit logs          |
| `siem:scm_access_key_burst`                | One account creates 5 SSH keys, deploy keys or tokens within an hour                                                                           | GitHub or GitLab audit logs    |
| `siem:ci_script_console_used`              | The Jenkins script console answers a POST                                                                                                      | Web server logs of the CI host |

What to know before you use them:

- **Filter flow logs before you send them.** A large network writes millions of records an hour. This Cloud Logging filter for a log sink keeps the ones that the rules read:

  ```text
  (
    log_id("compute.googleapis.com/vpc_flows")
    OR log_id("networkmanagement.googleapis.com/vpc_flows")
    OR log_id("compute.googleapis.com/firewall")
  )
  AND (
    jsonPayload.connection.dest_port=(22 OR 135 OR 139 OR 445 OR 2375 OR 2376 OR 2379 OR 3389 OR 5900 OR 5985 OR 5986 OR 6443 OR 8200 OR 10250 OR 10255)
    OR (jsonPayload.connection.dest_port>=9100 AND jsonPayload.connection.dest_port<=9999)
    OR jsonPayload.connection.src_port=(22 OR 135 OR 139 OR 445 OR 2375 OR 2376 OR 2379 OR 3389 OR 5900 OR 5985 OR 5986 OR 6443 OR 8200 OR 10250 OR 10255)
    OR (jsonPayload.connection.src_port>=9100 AND jsonPayload.connection.src_port<=9999)
    OR (
      jsonPayload.reporter="SRC"
      AND (
        jsonPayload.connection.src_port=(1433 OR 1521 OR 3306 OR 5432 OR 5984 OR 6379 OR 8086 OR 9042 OR 9200 OR 9300 OR 11211 OR 26257 OR 27017 OR 27018)
        OR (
          jsonPayload.connection.dest_port>=1024
          AND NOT jsonPayload.connection.src_port=(22 OR 80 OR 443 OR 8080 OR 8443)
        )
      )
      AND NOT ip_in_net(jsonPayload.connection.dest_ip, "10.0.0.0/8")
      AND NOT ip_in_net(jsonPayload.connection.dest_ip, "172.16.0.0/12")
      AND NOT ip_in_net(jsonPayload.connection.dest_ip, "192.168.0.0/16")
      AND NOT ip_in_net(jsonPayload.connection.dest_ip, "100.64.0.0/10")
      AND NOT ip_in_net(jsonPayload.connection.dest_ip, "fc00::/7")
    )
  )
  ```

- **Turn on firewall logs as well.** Flow logs leave out what an inbound firewall rule refused, so a sweep that is blocked shows up only there.
- **Without the direction, ports decide which side is the server.** Google Cloud names it only with TCP connection logging, and the AWS records don't. A client port below 32768 or a server port above it can be read the wrong way round, which hides a download or shows an upload as one. Check both addresses in the case.
- **Flow logs are sampled.** Google Cloud keeps half of the records by default, and AWS groups up to 10 minutes of traffic into one. A slow sweep can stay below the limits.
- **Expect some matches on the first day.** Metrics collectors, configuration management, vulnerability scanners and bastions reach many hosts. Deploy tools often use a service account from a public address. Check each one in the case, then select **Exclusions** on the rule and add the address or network, such as `10.0.8.0/24`, or the account and its program. Only an administrator can do this.
- **An excluded address is a blind spot.** The sweep rule can't see someone who works from your metrics collector. Exclude single addresses, not whole networks, and watch those hosts in another way.
- **Add your own ports.** If your databases, agents or admin tools listen on other ports, save a custom rule with `siem.rule_save` that lists them in `attrs.dest_port`. Add them to the filter above too, for both `dest_port` and `src_port`. Otherwise the rule gets no records.
- **Indicators work on flow logs too.** An allowed connection to or from a listed address opens a case. A refused one from it doesn't. The filter above leaves out most web traffic, so add ports 80 and 443 to it if you want indicators checked there.
- **Attack stories and behavior analysis leave flow records out,** unless one matched an indicator when it arrived, because they would push out everything else. To search the flows from before you added an indicator, select **Check activity** on it.

### Partitioned storage, retention floor, and rollups

- **Daily UTC partitions (`0089_edr_and_high_volume_siem.sql`):** `siem_events` and `edr_events` are native PostgreSQL `PARTITION BY RANGE (observed_at)` tables with BRIN indexes on `observed_at`, GIN indexes on `tags` and `indicators`, and partial B-tree indexes on high/critical severities and non-null `waf_rule_id`.
- **Hardened `SECURITY DEFINER` lifecycle helpers:**
  - `public.ensure_telemetry_partitions(start_date, days_ahead)` creates daily `siem_events_YYYYMMDD` / `edr_events_YYYYMMDD` partitions up to 90 days ahead, atomically relocates any early-arriving rows from `*_default`, and sets append-only `SELECT, INSERT` grants for `panoptes_app` (zero privileges for `panoptes_scanner` and `PUBLIC`).
  - `public.drop_expired_telemetry_partitions(cutoff_date)` verifies partition inheritance via `pg_catalog.pg_inherits` (preventing decoy-table drops) and enforces a **mandatory 7-day UTC minimum retention floor** regardless of caller cutoff. The worker maintenance cycle (`apps/worker/src/minimize.ts`) pre-creates 14 days ahead and drops partitions older than 30 days.
- **Log source health (`siem.sources_health` / `siem_sources_health`):** Says for each log source whether it is `receiving`, `late`, `stopped` or `new`. It compares the current silence with the longest pause between arrivals in the 7 days before it, so a daily export or a source that always runs hours late keeps its own rhythm.
  - A source is `stopped` after its longest pause plus half of it, at least 6 hours more and at most 120 hours in total. An outage counts as a normal pause for the next 7 days.
  - A source is `new` until there are 7 days to compare, unless it never paused for more than 2 hours.
  - A source that has been quiet for 7 days drops out, because it was probably retired.
  - When sources stop, the worker sends one [Stopped log sources](inbox.md#choose-topics) notice for all that stopped since its last check.
- **Backup policy:** `scripts/backup.mjs` preserves `edr_sensors`, `edr_detections`, `siem_rollups_hourly`, `siem_iocs`, and `siem_correlation_rules` while excluding raw high-volume partitioned streams (`edr_events`, `siem_events`, and all daily child partitions matched via `pg_inherits`) so disaster-recovery archives stay compact. See [Backup and recovery](recovery.md).

### Structured query language, IOC matching, 38 correlation rules, and attack stories

- **Safe linear-time structured SIEM query language (`parseSiemQuery`):** `siem.search` (`siem_search`) accepts a structured `query` string supporting allowlisted `field:value` filters (`source`, `severity`, `outcome`, `host`, `actor`, `src_ip`, `waf_rule_id`, `tag`, `indicator`), `NOT` / `-field:` negation, IP/CIDR matching, trailing prefix wildcards, and quoted phrases parsed in strictly bounded linear time with zero user-supplied regular expressions.
- **Structured IOC watchlist (`siem_iocs`):** Deterministic O(1) hash and CIDR matching across `ip`, `cidr`, `domain`, `sha256`, `user_agent`, and `ja3` indicators (`siem.iocs_list`, `siem.ioc_upsert`, `siem.ioc_revoke`, `siem.ioc_activity`).
  - A match adds the tag `ioc_hit`, raises the event to at least the indicator's severity, and lists up to eight matched indicators under `ioc_matches`. A high or critical indicator then opens a case through `siem:egress_or_dns_ioc_hit`. A low or medium one doesn't.
  - These matches get the tag `ioc_hit_inbound` instead. The severity stays the same and no case opens:
    - **Web server and web firewall logs:** every match, even when your site answered the request. Anyone can send a listed name in the `Host` header.
    - **OCSF HTTP Activity (class 4002), and CEF with a request URL or method:** every match on a request from outside, except on the destination address. A proxy writes the same records for your own hosts, so a match on their requests opens a case unless only their own address is listed. The direction comes from `connection_info.direction_id` in OCSF or `deviceDirection` in CEF. Without one, a client with a public address counts as outside.
    - **A listed client (address, user agent or JA3) that was refused:** a blocked or denied connection, a failed SSH login, and the other lines that `sshd` writes about a client that didn't sign in, such as those marked `[preauth]`.
    - **A listed client that wasn't signed in:** a denied Kubernetes or AWS request, a read of a public S3 bucket, and the Kubernetes version, health and `cluster-info` pages.
  - A cloud or Kubernetes API call that was denied opens a case, because the caller usually has valid credentials. A Google Cloud entry without a caller name, including one from GKE, counts as signed in.
  - Anything else from a listed client opens a case, including an allowed network connection and a failed AWS console or OCSF sign-in. If a broad scanner blocklist opens too many, give it severity `medium` or lower.
  - Only new SIEM events are marked. Adding an indicator doesn't mark events that are already stored, and endpoint (EDR) events aren't marked. Use **Check activity** to search both.
- **Check activity (`siem.ioc_activity` / `siem_ioc_activity`):** Searches stored SIEM and EDR events for one indicator over the last 24 hours, 7 days or 30 days, including events from before you added it. For each host and log it shows the last match, how many tries were refused, and one of these results:
  - **Still active:** the last match is no older than the longest pause between matches. If every try was refused, the block works, but something on the host is still making them.
  - **Can't tell:** the host itself has sent nothing for over an hour, or some matches are dated in the future. Its log may be late or broken, or its clock wrong. Other hosts in the same log don't count as proof.
  - **Quiet, not long enough:** no recent match, but too soon to call it stopped.
  - **Stopped:** the host kept sending other events without a match for three times the longest pause, and for at least 15 minutes. That needs at least 10 matches over an hour or more. With fewer, after a single burst, or in a log without host names it takes 24 hours. Something that wakes up less often than it did before can still come back later.
  - **Not seen** lists the logs with stored events that were searched and how many of them are behind. **No logs to search** means that none had any. Neither proves that the indicator isn't there: a log that Panoptes doesn't receive can still hold it.
- **Declarative zero-regex Sigma-style correlation rules (`siem_correlation_rules`):** Ships **38 built-in correlation rules** (`siem:waf_probe_to_origin_5xx`, `siem:cloudtrail_iam_escalation_and_trail_stop`, `siem:cloudtrail_root_console_login`, `siem:k8s_cluster_admin_binding`, `siem:k8s_exec_into_prod_pod`, `siem:k8s_bulk_secret_enumeration`, `siem:k8s_secret_list_read`, `siem:k8s_secret_list_denied_burst`, `siem:distributed_waf_idp_brute_force`, `siem:single_ip_credential_spray`, `siem:mass_storage_object_exfiltration`, `siem:waf_sensitive_file_probe_wave`, `siem:ssh_or_syslog_auth_burst`, `siem:egress_or_dns_ioc_hit`, `siem:waf_sqli_rce_block_spike`, `siem:cloud_public_bucket_exposure`, `siem:dns_tunneling_high_entropy_burst`, `siem:dga_nxdomain_wave`, `siem:scm_branch_protection_disabled_then_push`, `siem:waf_bypass_followed_by_edr_shell`, `siem:imds_ssrf_followed_by_cloud_iam_abuse`, `siem:mcp_tool_burst_and_secret_access`, `siem:web_shell_commands_answered`, `siem:internal_port_sweep`, `siem:outside_client_reads_many_databases`, `siem:outside_client_reads_many_ports`, `siem:sign_in_after_guessing`, `siem:aws_sign_in_after_guessing`, `siem:ssh_sign_in_to_many_accounts`, `siem:scm_access_key_burst`, `siem:ci_script_console_used`, `siem:k8s_service_account_from_outside`, `siem:vault_certificate_two_addresses`, `siem:vault_many_certificates_one_address`, `siem:vault_machine_capability_check`, `siem:vault_root_token_used`, `siem:vault_audit_device_disabled`, `siem:vault_bulk_secret_read`) plus admin-authored custom rules (`siem.rule_save`) evaluated strictly without arbitrary user regexes to eliminate ReDoS risk.
- **Shell commands in web requests:** Attack tags are checked against the first 1,024 characters of the path and query, as sent and after decoding `%XX` and `+` once and twice. A request that pipes, chains or substitutes a shell command gets the tags `shell_command`, `rce` and `attack`. A bare name in a list, such as `?skills=java|python|perl`, doesn't. A command alone in a parameter, such as `?x=id`, or `id` after a word and a semicolon, isn't recognized either.
  - `siem:web_shell_commands_answered` matches 3 such requests from one address in the same log within 10 minutes that were answered with 2xx and not blocked. It opens a case. A site that answers any query with 200 can match during a scan, so check what the page returned before you treat it as a break-in.
  - The critical `siem:waf_bypass_followed_by_edr_shell` rule uses the same tags. It opens a case when a shell then starts on that host, which needs EDR events from it.
- **Password spraying:** `siem:single_ip_credential_spray` covers failed AWS console and OCSF sign-ins from one address. It counts distinct accounts, and AWS replaces a user name that doesn't exist with `HIDDEN_DUE_TO_SECURITY_REASONS`. Guesses at unknown names therefore count as one account and can stay below the threshold of 5. `siem:distributed_waf_idp_brute_force` counts OCSF sign-ins to a machine (`device.hostname`) or through a sign-in page (`http_request`). It leaves out AWS console sign-ins and other OCSF sign-ins, because everyone in the company uses the same host. An attack on one of those accounts from many addresses isn't detected. Neither are many failed AWS console or OCSF sign-ins to one account from a single address.
- **Cases from rule matches:** A high or critical match opens a case or joins the rule's open one, which [notifies the team](inbox.md#serious-detections). The case evidence has `kind: "siem_rule"`, the `rule_key` and up to 50 `group_keys`. Once a case is full, new groups open another one, at most hourly. Until then, groups that don't fit aren't listed. The case page doesn't show evidence, so a system note lists the latest match for each new group.
- **Matches across batches:** A threshold or sequence rule also counts events that arrived in earlier batches. For each rule, and for each step of a sequence, ingest reads back the newest 5,000 stored events that fit the groups in the batch and the rule's conditions. Other events from a busy host or account don't use up that limit. If more events fit, it reads as many again and shares those evenly between the groups, and between the distinct values in a group. A rule with a high threshold can still miss a group in a very large batch, or count one again that it already reported. Three kinds of conditions are only checked after the read: ones that exclude something (`negate` and `except`), address ranges (`cidr`) and `exists`. So a custom rule can still miss older events if only such a condition tells them apart from very common ones.
- **Cross-layer attack stories (`siem.attack_stories` / `siem_attack_stories`) and one-click case promotion (`siem.story_promote` / `siem_story_promote`):** Fuses recent SIEM events, open eBPF kernel EDR detections, behavioral ML insights, and open code/cloud findings sharing host, container, actor, IP, route, or image pivots into unified MITRE ATT&CK kill-chain timelines with temporary mitigation and root-cause remediation guidance. Operators (and operator-approved `triage`-scoped REST/MCP workflows) can promote any correlated story into a tracked Panoptes case in one step via `siem.story_promote`, which creates the case with structured timeline evidence and links matching unassigned eBPF EDR detections and behavioral ML insights.
- **Web console:** Available under **Detection -> Events -> SIEM** (`/events`), alongside existing **Event log** and **Hunt** views.
- **Pairing with external petabyte log lakes:** Organizations that also retain multi-terabyte or petabyte compliance log archives can continue forwarding Panoptes findings, alerts, and cases outbound via sanitized OCSF 1.3.0, CEF, RFC 5424 Syslog, or Splunk HEC (see [Telemetry intake and outbound SIEM export](telemetry.md#outbound-siem-and-security-event-export)).
