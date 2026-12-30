// Deterministic Cross-Layer Purple-Team Detection Replay & Regression Harness.
//
// Executes 10 strictly defensive, inert synthetic Northwind Ledger / example.com
// purple-team scenarios simultaneously through:
//   1. High-volume SIEM parsers (parseSiemBatch) + all 20 built-in correlation rules,
//   2. eBPF Kernel EDR normalizer (normalizeEdrEvent) + lineage + all 22 EDR rules,
//   3. 48-feature behavioral extraction + panoptes-behavioral-v2.0.0 deep ensemble + counterfactuals,
//   4. Cross-layer attack-story correlation (correlateCrossLayerAttackStory), and
//   5. Temporary Smart WAF suggestion + dry-run simulation (suggestWafMitigations + simulateWafRule).
//
// Pure TypeScript, zero database/network/filesystem side effects, pure ASCII,
// zero weaponized exploit payloads, zero static secret literals.

import {
  BEHAVIORAL_MODEL_VERSION,
  generateCounterfactuals,
  scoreBehavioralFeatures,
  type BehavioralCounterfactual,
  type BehavioralPatternClass,
  type UncertaintyBand,
} from './behavioral-ml.js';
import {
  extractBehavioralFeatures,
  type BehavioralEventInput,
  type BehavioralWindowInput,
  type CrossLayerBehavioralSignals,
} from './behavioral-patterns.js';
import {
  buildProcessLineageTree,
  EDR_BUILTIN_RULES,
  evaluateEdrEvents,
  formatProcessChain,
  getAncestorChain,
  normalizeEdrEvent,
  sha256LengthPrefixed,
  type EdrDetection,
  type EdrEventInput,
  type RuntimeCorrelatableFinding,
} from './edr.js';
import type { Severity } from './enums.js';
import {
  MITIGATION_CLASSIFICATION,
  MITIGATION_DISCLAIMER,
  type NativeWafProvider,
} from './remediation-followups.js';
import {
  BUILTIN_SIEM_RULES,
  compileSiemRule,
  correlateCrossLayerAttackStory,
  evaluateSiemRules,
  parseSiemBatch,
  siemEventInputSchema,
  type BehavioralInsightSignal,
  type CompiledSiemRule,
  type CrossLayerAttackStory,
  type NormalizedSiemEvent,
  type SiemRuleMatch,
} from './siem.js';
import {
  simulateWafRule,
  suggestWafMitigations,
  type WafFindingInput,
  type WafMitigationSuggestion,
  type WafRuleSimulationResult,
} from './waf-mitigations.js';

export const PURPLE_TEAM_SCENARIO_IDS = [
  'sqli_waf_bypass_to_edr_shell',
  'imds_ssrf_to_cloud_iam_takeover',
  'dns_tunnel_and_c2_jitter_beacon',
  'credential_stuffing_to_impossible_travel',
  'container_escape_memfd_and_ebpf_rootkit',
  'ai_agent_mcp_secret_harvest',
  'scm_branch_bypass_supply_chain_push',
  'slow_burn_insider_off_hours_exfil',
  'ci_bot_benign_hard_negative',
  'sre_break_glass_benign_hard_negative',
] as const;

export type PurpleTeamScenarioId = (typeof PURPLE_TEAM_SCENARIO_IDS)[number];
export type DetectionReplayVerdict = 'pass' | 'warn' | 'fail';

export interface PurpleTeamScenarioExpectations {
  readonly expected_siem_rules?: readonly string[];
  readonly expected_edr_rules?: readonly string[];
  readonly expected_behavioral_alert?: boolean;
  readonly expected_cross_layer_story?: boolean;
  readonly expected_waf_applicable?: boolean;
}

export interface PurpleTeamScenario {
  readonly id: PurpleTeamScenarioId;
  readonly name: string;
  readonly description: string;
  readonly expected_attack: boolean;
  readonly siem_lines: readonly string[];
  readonly extra_siem_events?: readonly NormalizedSiemEvent[];
  readonly edr_events: readonly Record<string, unknown>[];
  readonly behavioral_window: BehavioralWindowInput;
  readonly behavioral_pivot?: {
    readonly host?: string;
    readonly src_ip?: string;
    readonly container_id?: string;
    readonly route?: string;
    readonly mitre_techniques?: readonly string[];
  };
  readonly open_findings?: readonly RuntimeCorrelatableFinding[];
  readonly waf_finding?: WafFindingInput;
  readonly waf_simulation_provider?: NativeWafProvider;
  readonly expectations: PurpleTeamScenarioExpectations;
}

export interface DetectionReplayOptions {
  readonly scenarioIds?: readonly string[];
}

export interface DetectionReplaySiemSummary {
  readonly parsed_events: number;
  readonly rejected_lines: number;
  readonly matched_rules: readonly string[];
  readonly matches: readonly SiemRuleMatch[];
}

export interface DetectionReplayEdrSummary {
  readonly normalized_events: number;
  readonly rejected_events: number;
  readonly lineage_chains: readonly string[];
  readonly matched_rules: readonly string[];
  readonly detections: readonly EdrDetection[];
}

export interface DetectionReplayBehavioralSummary {
  readonly model_version: string;
  readonly predicted_class: BehavioralPatternClass;
  readonly anomaly_score: number;
  readonly confidence: number;
  readonly benign_probability: number;
  readonly autoencoder_error: number;
  readonly mahalanobis_distance: number;
  readonly epistemic_uncertainty: number;
  readonly uncertainty_band: UncertaintyBand;
  readonly is_ood_anomaly: boolean;
  readonly alert_triggered: boolean;
  readonly spectral_periodic: boolean;
  readonly impossible_travel_score: number;
  readonly counterfactuals: readonly BehavioralCounterfactual[];
}

export interface DetectionReplayWafSimulationSummary {
  readonly classification: typeof MITIGATION_CLASSIFICATION;
  readonly is_remediation: false;
  readonly remediation_required: true;
  readonly disclaimer: string;
  readonly waf_applicable: boolean;
  readonly provider: NativeWafProvider;
  readonly attack_class: string | null;
  readonly attack_coverage_pct: number;
  readonly benign_false_positives: number;
  readonly benign_total: number;
  readonly bypass_risk_count: number;
  readonly suggestion: WafMitigationSuggestion;
  readonly simulation: WafRuleSimulationResult;
}

export interface DetectionReplayScenarioResult {
  readonly id: PurpleTeamScenarioId;
  readonly name: string;
  readonly description: string;
  readonly expected_attack: boolean;
  readonly detected: boolean;
  readonly verdict: DetectionReplayVerdict;
  readonly elapsed_ms: number;
  readonly layers_triggered: readonly string[];
  readonly mitre_techniques: readonly string[];
  readonly siem: DetectionReplaySiemSummary;
  readonly edr: DetectionReplayEdrSummary;
  readonly behavioral: DetectionReplayBehavioralSummary;
  readonly attack_stories: readonly CrossLayerAttackStory[];
  readonly waf_simulation: DetectionReplayWafSimulationSummary | null;
  readonly notes: readonly string[];
}

export interface DetectionReplayReport {
  readonly model_version: string;
  readonly overall_verdict: DetectionReplayVerdict;
  readonly total_scenarios: number;
  readonly attack_scenarios: number;
  readonly benign_scenarios: number;
  readonly passed_count: number;
  readonly warned_count: number;
  readonly failed_count: number;
  readonly true_positives: number;
  readonly false_negatives: number;
  readonly true_negatives: number;
  readonly false_positives: number;
  readonly true_positive_rate: number | null;
  readonly false_positive_rate: number | null;
  readonly siem_rules_evaluated: number;
  readonly edr_rules_evaluated: number;
  readonly mitre_techniques_covered: readonly string[];
  readonly total_elapsed_ms: number;
  readonly scenarios: readonly DetectionReplayScenarioResult[];
}

const COMPILED_BUILTIN_SIEM_RULES: readonly CompiledSiemRule[] =
  BUILTIN_SIEM_RULES.map(compileSiemRule);

const BASE_MS = Date.parse('2026-12-28T02:00:00.000Z');
const BEHAVIORAL_ALERT_SCORE_THRESHOLD = 50;

function isoAt(offsetSeconds: number): string {
  return new Date(BASE_MS + offsetSeconds * 1000).toISOString();
}

function digestOf(tag: string): string {
  return sha256LengthPrefixed(['panoptes-purple-replay-v2', tag]);
}

function makeExtraSiemEvent(
  input: Omit<NormalizedSiemEvent, 'raw_digest'> & { readonly seed: string }
): NormalizedSiemEvent {
  const { seed, ...rest } = input;
  return siemEventInputSchema.parse({
    ...rest,
    raw_digest: digestOf(seed),
  });
}

// ---------------------------------------------------------------------------
// 10 Strictly Defensive Inert Synthetic Northwind Ledger Purple-Team Scenarios
// ---------------------------------------------------------------------------

const SCENARIO_1_SQLI_WAF_TO_EDR: PurpleTeamScenario = {
  id: 'sqli_waf_bypass_to_edr_shell',
  name: 'SQLi WAF Bypass to eBPF Shell Spawn',
  description:
    'Synthetic SQL query marker probes logged in audit mode on api.northwind.example, followed by origin 5xx errors and node spawning /bin/sh.',
  expected_attack: true,
  siem_lines: [
    JSON.stringify({
      RayID: 'nw-replay-sqli-01',
      EdgeStartTimestamp: isoAt(10),
      ClientIP: '198.51.100.41',
      ClientCountry: 'NL',
      ClientRequestHost: 'api.northwind.example',
      ClientRequestMethod: 'POST',
      ClientRequestURI: '/api/v1/orders?q=information_schema',
      EdgeResponseStatus: 200,
      Action: 'log',
      RuleID: 'nw-audit-sqli-orders',
      ClientRequestUserAgent: 'NorthwindProbe/1.0',
    }),
    JSON.stringify({
      RayID: 'nw-replay-sqli-02',
      EdgeStartTimestamp: isoAt(25),
      ClientIP: '198.51.100.41',
      ClientCountry: 'NL',
      ClientRequestHost: 'api.northwind.example',
      ClientRequestMethod: 'POST',
      ClientRequestURI: '/api/v1/orders?q=union%20select',
      EdgeResponseStatus: 200,
      Action: 'log',
      RuleID: 'nw-audit-sqli-orders',
      ClientRequestUserAgent: 'NorthwindProbe/1.0',
    }),
    JSON.stringify({
      RayID: 'nw-replay-sqli-03',
      EdgeStartTimestamp: isoAt(40),
      ClientIP: '198.51.100.41',
      ClientCountry: 'NL',
      ClientRequestHost: 'api.northwind.example',
      ClientRequestMethod: 'POST',
      ClientRequestURI: '/api/v1/orders?q=sleep(1)',
      EdgeResponseStatus: 200,
      Action: 'log',
      RuleID: 'nw-audit-sqli-orders',
      ClientRequestUserAgent: 'NorthwindProbe/1.0',
    }),
    JSON.stringify({
      RayID: 'nw-replay-sqli-500-1',
      EdgeStartTimestamp: isoAt(55),
      ClientIP: '198.51.100.41',
      ClientCountry: 'NL',
      ClientRequestHost: 'api.northwind.example',
      ClientRequestMethod: 'POST',
      ClientRequestURI: '/api/v1/orders',
      EdgeResponseStatus: 500,
      ClientRequestUserAgent: 'NorthwindProbe/1.0',
    }),
    JSON.stringify({
      RayID: 'nw-replay-sqli-500-2',
      EdgeStartTimestamp: isoAt(65),
      ClientIP: '198.51.100.41',
      ClientCountry: 'NL',
      ClientRequestHost: 'api.northwind.example',
      ClientRequestMethod: 'POST',
      ClientRequestURI: '/api/v1/orders',
      EdgeResponseStatus: 502,
      ClientRequestUserAgent: 'NorthwindProbe/1.0',
    }),
    JSON.stringify({
      RayID: 'nw-replay-sqli-500-3',
      EdgeStartTimestamp: isoAt(75),
      ClientIP: '198.51.100.41',
      ClientCountry: 'NL',
      ClientRequestHost: 'api.northwind.example',
      ClientRequestMethod: 'POST',
      ClientRequestURI: '/api/v1/orders',
      EdgeResponseStatus: 500,
      ClientRequestUserAgent: 'NorthwindProbe/1.0',
    }),
  ],
  edr_events: [
    {
      host: 'api.northwind.example',
      observed_at: isoAt(5),
      event_kind: 'process_exec',
      pid: 4100,
      ppid: 1,
      uid: 1000,
      gid: 1000,
      comm: 'node',
      exe: '/usr/local/bin/node',
      cmdline: '/usr/local/bin/node /srv/northwind-api/server.js',
      container_id: 'ctr-nw-orders-01',
      image_digest: 'sha256:' + 'a'.repeat(64),
      k8s_namespace: 'payments',
      k8s_pod: 'orders-api-7f8a9',
      syscall: 'execve',
    },
    {
      host: 'api.northwind.example',
      observed_at: isoAt(85),
      event_kind: 'process_exec',
      pid: 4188,
      ppid: 4100,
      uid: 1000,
      gid: 1000,
      comm: 'sh',
      exe: '/bin/sh',
      cmdline: '/bin/sh -c id',
      container_id: 'ctr-nw-orders-01',
      image_digest: 'sha256:' + 'a'.repeat(64),
      k8s_namespace: 'payments',
      k8s_pod: 'orders-api-7f8a9',
      syscall: 'execve',
      route: '/api/v1/orders',
    },
  ],
  behavioral_window: {
    source: 'cloudflare-waf',
    subject_kind: 'network',
    subject_id: '198.51.100.41',
    window_name: '24h',
    baseline: {
      enough_history: true,
      active_days: 30,
      mean_events_per_hour: 3,
      mad_events_per_hour: 1,
      known_networks: ['192.0.2.0/24'],
      countries: ['US'],
      known_asns: [64512],
      usual_hours_utc: [13, 14, 15, 16, 17, 18, 19, 20],
    },
    crossLayer: {
      wafBlockCount: 12,
      wafPostBlockSuccessCount: 6,
      edrAlertCount: 1,
      edrHasPrivOrEscape: false,
      siemTotalCount: 18,
      siemIocHitCount: 3,
      sessionFingerprintTransitions: 6,
      sessionTotalEvents: 10,
      crownJewelTargetCount: 6,
      totalTargetCount: 8,
    },
    events: Array.from({ length: 16 }, (_, idx): BehavioralEventInput => ({
      at: isoAt(idx * 12),
      action: idx < 10 ? 'sign_in_failed' : idx < 13 ? 'bulk_read' : 'export',
      outcome: idx < 10 ? 'denied' : 'success',
      actor_kind: 'anonymous',
      target_kind: 'db_table',
      target_id: `/api/v1/orders/${idx % 4}`,
      ip: '198.51.100.41',
      country: 'NL',
      asn: 64599,
      user_agent: idx % 2 === 0 ? 'NorthwindProbe/1.0' : 'curl/8.7.1',
      address_lists: idx < 6 ? ['threat_intel_waf'] : [],
    })),
  },
  behavioral_pivot: {
    host: 'api.northwind.example',
    src_ip: '198.51.100.41',
    container_id: 'ctr-nw-orders-01',
    route: '/api/v1/orders',
    mitre_techniques: ['T1190'],
  },
  open_findings: [
    {
      id: 'finding-nw-sqli-orders',
      rule_id: 'opengrep:sql-injection',
      title: 'SQL query concatenation on /api/v1/orders parameter q',
      severity: 'critical',
      status: 'open',
      host: 'api.northwind.example',
      route: '/api/v1/orders',
      image_digest: 'sha256:' + 'a'.repeat(64),
    },
  ],
  waf_finding: {
    id: 'finding-nw-sqli-orders',
    rule_id: 'opengrep:sql-injection',
    source: 'scanner',
    severity: 'critical',
    title: 'SQL injection via query parameter q on POST /api/v1/orders',
    description:
      'User-controlled parameter q reaches SQL query builder on POST /api/v1/orders at api.northwind.example.',
    location: {
      hostname: 'api.northwind.example',
      route: '/api/v1/orders',
      method: 'POST',
      parameter: 'q',
      path: 'apps/ledger-api/src/routes/orders.ts',
    },
  },
  waf_simulation_provider: 'cloudflare',
  expectations: {
    expected_siem_rules: ['siem:waf_probe_to_origin_5xx', 'siem:waf_bypass_followed_by_edr_shell'],
    expected_edr_rules: ['edr:web_or_db_spawns_shell'],
    expected_behavioral_alert: true,
    expected_cross_layer_story: true,
    expected_waf_applicable: true,
  },
};

const SCENARIO_2_IMDS_SSRF_TO_CLOUD_IAM: PurpleTeamScenario = {
  id: 'imds_ssrf_to_cloud_iam_takeover',
  name: 'IMDS SSRF to Cloud IAM Control-Plane Takeover',
  description:
    'Webhook SSRF probe targeting link-local metadata IP, corroborated by eBPF IMDSv1 connect and CloudTrail IAM escalation plus StopLogging.',
  expected_attack: true,
  siem_lines: [
    JSON.stringify({
      RayID: 'nw-replay-imds-01',
      EdgeStartTimestamp: isoAt(100),
      ClientIP: '198.51.100.42',
      ClientCountry: 'DE',
      ClientRequestHost: 'api.northwind.example',
      ClientRequestMethod: 'POST',
      ClientRequestURI:
        '/api/v1/webhooks/dispatch?callback=http://169.254.169.254/latest/meta-data/',
      EdgeResponseStatus: 200,
      Action: 'log',
      RuleID: 'nw-audit-ssrf-webhook',
      ClientRequestUserAgent: 'NorthwindSync/0.9',
    }),
    JSON.stringify({
      eventTime: isoAt(180),
      eventSource: 'iam.amazonaws.com',
      eventName: 'AttachRolePolicy',
      awsRegion: 'us-east-1',
      recipientAccountId: '000000000000',
      sourceIPAddress: '198.51.100.42',
      userAgent: 'aws-cli/2.17.0',
      userIdentity: {
        type: 'AssumedRole',
        arn: 'arn:aws:sts::000000000000:assumed-role/nw-webhook-worker/i-01',
      },
      requestParameters: {
        roleName: 'nw-webhook-worker',
        policyArn: 'arn:aws:iam::aws:policy/AdministratorAccess',
      },
    }),
    JSON.stringify({
      eventTime: isoAt(240),
      eventSource: 'cloudtrail.amazonaws.com',
      eventName: 'StopLogging',
      awsRegion: 'us-east-1',
      recipientAccountId: '000000000000',
      sourceIPAddress: '198.51.100.42',
      userAgent: 'aws-cli/2.17.0',
      userIdentity: {
        type: 'AssumedRole',
        arn: 'arn:aws:sts::000000000000:assumed-role/nw-webhook-worker/i-01',
      },
      requestParameters: {
        name: 'northwind-prod-trail',
      },
    }),
  ],
  edr_events: [
    {
      host: 'api.northwind.example',
      observed_at: isoAt(95),
      event_kind: 'process_exec',
      pid: 5100,
      ppid: 1,
      uid: 1000,
      gid: 1000,
      comm: 'node',
      exe: '/usr/local/bin/node',
      cmdline: '/usr/local/bin/node /srv/northwind-api/webhooks.js',
      container_id: 'ctr-nw-webhooks-02',
      image_digest: 'sha256:' + 'b'.repeat(64),
      k8s_namespace: 'payments',
      k8s_pod: 'webhooks-api-4c2d1',
      syscall: 'execve',
    },
    {
      host: 'api.northwind.example',
      observed_at: isoAt(110),
      event_kind: 'network_connect',
      pid: 5120,
      ppid: 5100,
      uid: 1000,
      gid: 1000,
      comm: 'curl',
      exe: '/usr/bin/curl',
      cmdline: 'curl -sS http://169.254.169.254/latest/meta-data/iam/security-credentials/',
      dest_ip: '169.254.169.254',
      dest_port: 80,
      protocol: 'tcp',
      container_id: 'ctr-nw-webhooks-02',
      image_digest: 'sha256:' + 'b'.repeat(64),
      k8s_namespace: 'payments',
      k8s_pod: 'webhooks-api-4c2d1',
      syscall: 'connect',
      route: '/api/v1/webhooks/dispatch',
    },
  ],
  behavioral_window: {
    source: 'aws-cloudtrail',
    subject_kind: 'user',
    subject_id: 'arn:aws:sts::000000000000:assumed-role/nw-webhook-worker/i-01',
    window_name: '24h',
    is_team_admin: true,
    baseline: {
      enough_history: true,
      active_days: 45,
      mean_events_per_hour: 2,
      mad_events_per_hour: 0.5,
      known_networks: ['192.0.2.0/24'],
      countries: ['US'],
      known_asns: [64512],
      usual_hours_utc: [14, 15, 16, 17, 18, 19, 20, 21],
    },
    peer: {
      peer_median_events_per_hour: 2,
      peer_action_centroid: { read: 0.85, key_used: 0.15 },
    },
    crossLayer: {
      wafBlockCount: 2,
      wafPostBlockSuccessCount: 1,
      edrAlertCount: 2,
      edrHasPrivOrEscape: false,
      siemTotalCount: 10,
      siemK8sOrCloudAdminCount: 8,
      crownJewelTargetCount: 8,
      totalTargetCount: 10,
    },
    events: [
      {
        at: isoAt(100),
        action: 'sign_in',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'iam_role',
        target_id: 'nw-webhook-worker',
        ip: '198.51.100.42',
        country: 'DE',
        asn: 64588,
      },
      {
        at: isoAt(120),
        action: 'iam_policy_changed',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'iam_policy',
        target_id: 'AdministratorAccess',
        ip: '198.51.100.42',
        country: 'DE',
        asn: 64588,
      },
      {
        at: isoAt(140),
        action: 'role_change',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'iam_role',
        target_id: 'nw-settlement-admin',
        ip: '198.51.100.42',
        country: 'DE',
        asn: 64588,
      },
      {
        at: isoAt(160),
        action: 'key_created',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'api_key',
        target_id: 'nw-backdoor-key-sim',
        ip: '198.51.100.42',
        country: 'DE',
        asn: 64588,
      },
      {
        at: isoAt(180),
        action: 'cloud_config_changed',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'audit_log',
        target_id: 'northwind-prod-trail',
        ip: '198.51.100.42',
        country: 'DE',
        asn: 64588,
      },
      {
        at: isoAt(200),
        action: 'delete',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'audit_log',
        target_id: 'cloudtrail-logging',
        ip: '198.51.100.42',
        country: 'DE',
        asn: 64588,
      },
      {
        at: isoAt(220),
        action: 'iam_policy_changed',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'iam_role',
        target_id: 'nw-kms-operator',
        ip: '198.51.100.42',
        country: 'DE',
        asn: 64588,
      },
      {
        at: isoAt(240),
        action: 'export',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'storage_bucket',
        target_id: 'northwind-settlement-vault',
        ip: '198.51.100.42',
        country: 'DE',
        asn: 64588,
      },
    ],
  },
  behavioral_pivot: {
    host: 'api.northwind.example',
    src_ip: '198.51.100.42',
    container_id: 'ctr-nw-webhooks-02',
    route: '/api/v1/webhooks/dispatch',
    mitre_techniques: ['T1552.005', 'T1098', 'T1562.008'],
  },
  open_findings: [
    {
      id: 'finding-nw-ssrf-webhook',
      rule_id: 'opengrep:panoptes-ts-ssrf',
      title: 'Unvalidated settlement callback URL reaches outbound fetch',
      severity: 'critical',
      status: 'open',
      host: 'api.northwind.example',
      route: '/api/v1/webhooks/dispatch',
      image_digest: 'sha256:' + 'b'.repeat(64),
    },
  ],
  waf_finding: {
    id: 'finding-nw-ssrf-webhook',
    rule_id: 'opengrep:panoptes-ts-ssrf',
    source: 'scanner',
    severity: 'critical',
    title: 'SSRF via callback parameter on POST /api/v1/webhooks/dispatch',
    description:
      'POST /api/v1/webhooks/dispatch accepts unvalidated callback URL on api.northwind.example.',
    location: {
      hostname: 'api.northwind.example',
      route: '/api/v1/webhooks/dispatch',
      method: 'POST',
      parameter: 'callback',
      path: 'apps/ledger-api/src/webhooks/dispatch.ts',
    },
  },
  waf_simulation_provider: 'fastly',
  expectations: {
    expected_siem_rules: [
      'siem:imds_ssrf_followed_by_cloud_iam_abuse',
      'siem:cloudtrail_iam_escalation_and_trail_stop',
    ],
    expected_edr_rules: ['edr:cloud_imds_metadata_access', 'edr:cloud_imds_v1_credential_theft'],
    expected_behavioral_alert: true,
    expected_cross_layer_story: true,
    expected_waf_applicable: true,
  },
};

const DNS_TUNNEL_LABELS = [
  'a9f4c2e8b7d104a3f92c81e5d6b047a2',
  '7e3b9f1c04d8a2e6b5c914f8a3d720c1',
  'c4d819f3a6b0e275d18c4f9b2a7e6301',
  '9b2f7e4d18a5c036e8b1f4d9c2a67038',
  'f1a7c83e5d20b946a8c3e7f1d4b29065',
  '3d9e6b1a4c82f705b2d8e1a9c4f63087',
  'e8c2a5f9d130b647c9e2f5a8d1b36094',
  '5b7d2f8e0a41c963d4f7b2e8a0c51029',
] as const;

const SCENARIO_3_DNS_TUNNEL_C2_BEACON: PurpleTeamScenario = {
  id: 'dns_tunnel_and_c2_jitter_beacon',
  name: 'High-Entropy DNS Tunneling & Jittered C2 Beaconing',
  description:
    'Synthetic hex-encoded high-entropy DNS tunneling queries with periodic 60s +/- 2s jittered beaconing cadence plus /tmp helper execution.',
  expected_attack: true,
  siem_lines: DNS_TUNNEL_LABELS.map((label, idx) =>
    JSON.stringify({
      query_timestamp: isoAt(idx * 30),
      query_name: `${label}.c2.tunnel.example.com`,
      query_type: 'TXT',
      rcode: 'NOERROR',
      srcaddr: '198.51.100.53',
      vpc_id: 'worker-edge-03.northwind.example',
      transport: 'UDP',
    })
  ),
  edr_events: [
    {
      host: 'worker-edge-03.northwind.example',
      observed_at: isoAt(15),
      event_kind: 'process_exec',
      pid: 6201,
      ppid: 1,
      uid: 1000,
      gid: 1000,
      comm: 'sync-beacon',
      exe: '/tmp/sync-beacon',
      cmdline: '/tmp/sync-beacon --interval 60 --host c2.tunnel.example.com',
      container_id: 'ctr-nw-worker-03',
      syscall: 'execve',
    },
  ],
  behavioral_window: {
    source: 'route53-dns',
    subject_kind: 'network',
    subject_id: '198.51.100.53',
    window_name: '24h',
    baseline: {
      enough_history: true,
      active_days: 30,
      mean_events_per_hour: 4,
      mad_events_per_hour: 1,
      known_networks: ['192.0.2.0/24'],
      countries: ['US'],
      known_asns: [64512],
      usual_hours_utc: [13, 14, 15, 16, 17, 18, 19, 20],
    },
    crossLayer: {
      edrAlertCount: 1,
      siemTotalCount: 24,
      siemIocHitCount: 8,
    },
    // 24 periodic beacons at 60s +/- 1.5s jitter to exercise spectral DFT + inter-arrival CV
    events: Array.from({ length: 24 }, (_, idx): BehavioralEventInput => {
      const jitterSec = idx % 3 === 0 ? -1 : idx % 3 === 1 ? 1 : 0;
      return {
        at: isoAt(idx * 60 + jitterSec),
        action: 'read',
        outcome: 'success',
        actor_kind: 'anonymous',
        target_kind: 'dns_tunnel',
        target_id: `chunk-${idx}.c2.tunnel.example.com`,
        ip: '198.51.100.53',
        country: 'NL',
        asn: 64591,
        user_agent: 'BeaconSim/1.0',
        address_lists: idx % 2 === 0 ? ['dns_c2_ioc'] : [],
      };
    }),
  },
  behavioral_pivot: {
    host: 'worker-edge-03.northwind.example',
    src_ip: '198.51.100.53',
    container_id: 'ctr-nw-worker-03',
    mitre_techniques: ['T1071.004', 'T1071'],
  },
  expectations: {
    expected_siem_rules: ['siem:dns_tunneling_high_entropy_burst'],
    expected_edr_rules: ['edr:tmp_or_shm_binary_exec'],
    expected_behavioral_alert: true,
    expected_cross_layer_story: true,
    expected_waf_applicable: false,
  },
};

const SCENARIO_4_CRED_STUFFING_IMPOSSIBLE_TRAVEL: PurpleTeamScenario = {
  id: 'credential_stuffing_to_impossible_travel',
  name: 'Credential Stuffing Wave to Impossible-Travel Account Takeover',
  description:
    'Single-IP password spray and distributed brute force on auth.northwind.example followed by a 10-minute US-to-JP impossible-travel takeover.',
  expected_attack: true,
  siem_lines: [
    ...[
      'alice.chen@northwind.example',
      'bob.patel@northwind.example',
      'claire.wu@northwind.example',
      'david.kim@northwind.example',
      'elena.park@northwind.example',
      'finance.lead@northwind.example',
    ].map(
      (actor, idx) =>
        `203.0.113.64 - ${actor} [28/Dec/2026:02:0${idx}:10 +0000] "POST /api/v1/auth/login HTTP/1.1" 401 128 "-" "AuthSpraySim/1.0" host=auth.northwind.example`
    ),
    ...['203.0.113.65', '203.0.113.66', '203.0.113.67', '203.0.113.68', '203.0.113.69'].map(
      (ip, idx) =>
        `${ip} - finance.lead@northwind.example [28/Dec/2026:02:06:1${idx} +0000] "POST /api/v1/auth/login HTTP/1.1" 401 128 "-" "AuthSpraySim/1.0" host=auth.northwind.example`
    ),
  ],
  edr_events: [],
  behavioral_window: {
    source: 'idp-okta',
    subject_kind: 'user',
    subject_id: 'finance.lead@northwind.example',
    window_name: '24h',
    baseline: {
      enough_history: true,
      active_days: 60,
      mean_events_per_hour: 3,
      mad_events_per_hour: 1,
      known_networks: ['192.0.2.0/24'],
      countries: ['US'],
      known_asns: [64512],
      usual_hours_utc: [14, 15, 16, 17, 18, 19, 20, 21],
    },
    events: [
      {
        at: isoAt(0),
        action: 'sign_in',
        outcome: 'success',
        actor_kind: 'user',
        target_kind: 'app',
        target_id: 'auth.northwind.example',
        ip: '192.0.2.44',
        country: 'US',
        asn: 64512,
        user_agent: 'Mozilla/5.0 NorthwindDesktop',
      },
      ...Array.from({ length: 8 }, (_, idx): BehavioralEventInput => ({
        at: isoAt(60 + idx * 10),
        action: 'sign_in_failed',
        outcome: 'denied',
        actor_kind: 'user',
        target_kind: 'app',
        target_id: 'auth.northwind.example',
        ip: '203.0.113.64',
        country: 'JP',
        asn: 64592,
        user_agent: 'AuthSpraySim/1.0',
        address_lists: ['credential_spray_watchlist'],
      })),
      {
        at: isoAt(600),
        action: 'sign_in',
        outcome: 'success',
        actor_kind: 'user',
        target_kind: 'app',
        target_id: 'auth.northwind.example',
        ip: '203.0.113.64',
        country: 'JP',
        asn: 64592,
        user_agent: 'AuthSpraySim/1.0',
        address_lists: ['credential_spray_watchlist'],
      },
      {
        at: isoAt(660),
        action: 'mfa_changed',
        outcome: 'success',
        actor_kind: 'user',
        target_kind: 'account',
        target_id: 'finance.lead@northwind.example',
        ip: '203.0.113.64',
        country: 'JP',
        asn: 64592,
        user_agent: 'AuthSpraySim/1.0',
      },
      {
        at: isoAt(720),
        action: 'export',
        outcome: 'success',
        actor_kind: 'user',
        target_kind: 'db_table',
        target_id: 'public.ledger_accounts',
        ip: '203.0.113.64',
        country: 'JP',
        asn: 64592,
        user_agent: 'AuthSpraySim/1.0',
      },
    ],
  },
  behavioral_pivot: {
    host: 'auth.northwind.example',
    src_ip: '203.0.113.64',
    route: '/api/v1/auth/login',
    mitre_techniques: ['T1110.003', 'T1078'],
  },
  open_findings: [
    {
      id: 'finding-nw-auth-rate-limit',
      rule_id: 'owasp:auth-brute-force-missing-rate-limit',
      title:
        'Authentication endpoint /api/v1/auth/login lacks adaptive lockout and edge rate limit',
      severity: 'high',
      status: 'open',
      host: 'auth.northwind.example',
      route: '/api/v1/auth/login',
    },
  ],
  waf_finding: {
    id: 'finding-nw-auth-rate-limit',
    rule_id: 'owasp:auth-brute-force-missing-rate-limit',
    source: 'posture',
    severity: 'high',
    title: 'Credential stuffing and brute force risk on POST /api/v1/auth/login',
    description:
      'Login route POST /api/v1/auth/login on auth.northwind.example lacks per-IP rate limiting against credential stuffing.',
    location: {
      hostname: 'auth.northwind.example',
      route: '/api/v1/auth/login',
      method: 'POST',
      path: 'apps/auth-service/src/routes/login.ts',
    },
  },
  waf_simulation_provider: 'envoy',
  expectations: {
    expected_siem_rules: [
      'siem:single_ip_credential_spray',
      'siem:distributed_waf_idp_brute_force',
    ],
    expected_edr_rules: [],
    expected_behavioral_alert: true,
    expected_cross_layer_story: true,
    expected_waf_applicable: true,
  },
};

const SCENARIO_5_CONTAINER_ESCAPE_MEMFD_BPF: PurpleTeamScenario = {
  id: 'container_escape_memfd_and_ebpf_rootkit',
  name: 'Container Escape, Fileless memfd Exec & Rogue eBPF Load',
  description:
    'Kubernetes prod pods/exec followed by fileless memfd_exec, setns namespace escape, unauthorized bpf(BPF_PROG_LOAD), and io_uring evasion.',
  expected_attack: true,
  siem_lines: [
    JSON.stringify({
      kind: 'Event',
      apiVersion: 'audit.k8s.io/v1',
      auditID: 'nw-k8s-escape-001',
      stageTimestamp: isoAt(300),
      verb: 'create',
      user: { username: 'system:serviceaccount:production:deploy-helper' },
      sourceIPs: ['198.51.100.75'],
      objectRef: {
        resource: 'pods',
        subresource: 'exec',
        namespace: 'production',
        name: 'ledger-worker-9f2a',
      },
      responseStatus: { code: 101 },
      requestURI: '/api/v1/namespaces/production/pods/ledger-worker-9f2a/exec',
      annotations: { 'node.k8s.io/hostname': 'k8s-node-04.northwind.example' },
    }),
  ],
  edr_events: [
    {
      host: 'k8s-node-04.northwind.example',
      observed_at: isoAt(305),
      event_kind: 'process_exec',
      pid: 7001,
      ppid: 1,
      uid: 0,
      gid: 0,
      comm: 'containerd-shim',
      exe: '/usr/bin/containerd-shim-runc-v2',
      container_id: 'ctr-ledger-worker-9f2a',
      image_digest: 'sha256:' + 'c'.repeat(64),
      k8s_namespace: 'production',
      k8s_pod: 'ledger-worker-9f2a',
      syscall: 'execve',
    },
    {
      host: 'k8s-node-04.northwind.example',
      observed_at: isoAt(310),
      event_kind: 'memfd_exec',
      pid: 7110,
      ppid: 7001,
      uid: 0,
      gid: 0,
      comm: 'memfd-runner',
      exe: '/proc/self/fd/7',
      cmdline: '/proc/self/fd/7 --stage',
      container_id: 'ctr-ledger-worker-9f2a',
      image_digest: 'sha256:' + 'c'.repeat(64),
      k8s_namespace: 'production',
      k8s_pod: 'ledger-worker-9f2a',
      syscall: 'memfd_create',
    },
    {
      host: 'k8s-node-04.northwind.example',
      observed_at: isoAt(320),
      event_kind: 'namespace_escape',
      pid: 7115,
      ppid: 7110,
      uid: 0,
      gid: 0,
      comm: 'nsenter',
      exe: '/usr/bin/nsenter',
      cmdline: 'nsenter --target 1 --mount --uts --ipc --net',
      target_path: '/proc/1/ns/mnt',
      container_id: 'ctr-ledger-worker-9f2a',
      image_digest: 'sha256:' + 'c'.repeat(64),
      k8s_namespace: 'production',
      k8s_pod: 'ledger-worker-9f2a',
      syscall: 'setns',
    },
    {
      host: 'k8s-node-04.northwind.example',
      observed_at: isoAt(330),
      event_kind: 'bpf_load',
      pid: 7120,
      ppid: 7115,
      uid: 0,
      gid: 0,
      comm: 'rogue-loader',
      exe: '/tmp/rogue-loader',
      cmdline: '/tmp/rogue-loader --attach-tracepoint',
      bpf_cmd: 5,
      container_id: 'ctr-ledger-worker-9f2a',
      image_digest: 'sha256:' + 'c'.repeat(64),
      k8s_namespace: 'production',
      k8s_pod: 'ledger-worker-9f2a',
      syscall: 'bpf',
    },
    {
      host: 'k8s-node-04.northwind.example',
      observed_at: isoAt(335),
      event_kind: 'io_uring_setup',
      pid: 7125,
      ppid: 7115,
      uid: 0,
      gid: 0,
      comm: 'sh',
      exe: '/bin/sh',
      entries: 64,
      container_id: 'ctr-ledger-worker-9f2a',
      image_digest: 'sha256:' + 'c'.repeat(64),
      k8s_namespace: 'production',
      k8s_pod: 'ledger-worker-9f2a',
      syscall: 'io_uring_setup',
    },
  ],
  behavioral_window: {
    source: 'ebpf-edr',
    subject_kind: 'target',
    subject_id: 'k8s-node-04.northwind.example',
    window_name: '24h',
    is_team_admin: true,
    baseline: {
      enough_history: true,
      active_days: 30,
      mean_events_per_hour: 2,
      mad_events_per_hour: 0.5,
      known_networks: ['192.0.2.0/24'],
      countries: ['US'],
      known_asns: [64512],
      usual_hours_utc: [14, 15, 16, 17, 18, 19, 20],
    },
    crossLayer: {
      edrAlertCount: 5,
      edrHasPrivOrEscape: true,
      siemTotalCount: 6,
      siemK8sOrCloudAdminCount: 3,
      crownJewelTargetCount: 5,
      totalTargetCount: 5,
    },
    events: [
      {
        at: isoAt(300),
        action: 'k8s_rbac_changed',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'k8s_workload',
        target_id: 'production/ledger-worker-9f2a',
        ip: '198.51.100.75',
        country: 'US',
      },
      {
        at: isoAt(310),
        action: 'admin_action',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'k8s_cluster',
        target_id: 'k8s-node-04.northwind.example',
        ip: '198.51.100.75',
        country: 'US',
      },
      {
        at: isoAt(320),
        action: 'role_change',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'k8s_cluster',
        target_id: 'k8s-node-04.northwind.example',
        ip: '198.51.100.75',
        country: 'US',
      },
      {
        at: isoAt(330),
        action: 'cloud_config_changed',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'k8s_cluster',
        target_id: 'k8s-node-04.northwind.example',
        ip: '198.51.100.75',
        country: 'US',
      },
      {
        at: isoAt(335),
        action: 'delete',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'audit_log',
        target_id: 'ebpf-sensor',
        ip: '198.51.100.75',
        country: 'US',
      },
    ],
  },
  behavioral_pivot: {
    host: 'k8s-node-04.northwind.example',
    src_ip: '198.51.100.75',
    container_id: 'ctr-ledger-worker-9f2a',
    mitre_techniques: ['T1611', 'T1620', 'T1014', 'T1562.001'],
  },
  open_findings: [
    {
      id: 'finding-nw-kspm-privileged',
      rule_id: 'kspm:privileged_pod_security',
      title: 'Container runs with allowPrivilegeEscalation enabled in production',
      severity: 'high',
      status: 'open',
      host: 'k8s-node-04.northwind.example',
      image_digest: 'sha256:' + 'c'.repeat(64),
    },
  ],
  expectations: {
    expected_siem_rules: ['siem:k8s_exec_into_prod_pod'],
    expected_edr_rules: [
      'edr:fileless_memfd_exec',
      'edr:container_escape_ns_mount',
      'edr:rogue_bpf_program_load',
      'edr:io_uring_evasion_channel',
    ],
    expected_behavioral_alert: true,
    expected_cross_layer_story: true,
    expected_waf_applicable: false,
  },
};

const SCENARIO_6_AI_AGENT_MCP_SECRET_HARVEST: PurpleTeamScenario = {
  id: 'ai_agent_mcp_secret_harvest',
  name: 'AI Agent MCP Tool Burst & Secret Harvest',
  description:
    'Autonomous MCP client token performs rapid tool burst across sensitive targets followed by Kubernetes secret enumeration and /proc/*/environ reads.',
  expected_attack: true,
  siem_lines: [
    'db-primary-creds',
    'stripe-webhook-key',
    'jwt-signing-seed',
    'vault-transit-seal',
    'settlement-s3-key',
  ].map((secretName, idx) =>
    JSON.stringify({
      kind: 'Event',
      apiVersion: 'audit.k8s.io/v1',
      auditID: `nw-mcp-sec-${idx}`,
      stageTimestamp: isoAt(460 + idx * 5),
      verb: 'get',
      user: { username: 'agent_mcp_billing_01' },
      sourceIPs: ['198.51.100.81'],
      objectRef: {
        resource: 'secrets',
        namespace: 'payments',
        name: secretName,
      },
      responseStatus: { code: 200 },
      requestURI: `/api/v1/namespaces/payments/secrets/${secretName}`,
    })
  ),
  extra_siem_events: Array.from({ length: 6 }, (_, idx) =>
    makeExtraSiemEvent({
      seed: `mcp-burst-${idx}`,
      observed_at: isoAt(420 + idx * 4),
      source_type: 'app_activity',
      source_name: 'northwind-mcp-gateway',
      category: 'mcp',
      action: `mcp.tools_call_${idx}`,
      outcome: 'success',
      severity: 'medium',
      host: 'mcp.northwind.example',
      actor: 'agent_mcp_billing_01',
      target: `mcp-tool:ledger_query_${idx}`,
      src_ip: '198.51.100.81',
      http_method: 'POST',
      http_path: '/mcp',
      http_status: 200,
      tags: ['mcp', 'mcp_tool', 'mcp_call'],
      indicators: ['198.51.100.81'],
      mitre_techniques: ['T1552.001'],
      attrs: { tool_index: idx },
    })
  ),
  edr_events: [
    {
      host: 'mcp.northwind.example',
      observed_at: isoAt(450),
      event_kind: 'process_exec',
      pid: 8100,
      ppid: 1,
      uid: 1000,
      gid: 1000,
      comm: 'node',
      exe: '/usr/local/bin/node',
      cmdline: '/usr/local/bin/node /srv/mcp-gateway/index.js',
      container_id: 'ctr-nw-mcp-01',
      syscall: 'execve',
    },
    {
      host: 'mcp.northwind.example',
      observed_at: isoAt(470),
      event_kind: 'file_access',
      pid: 8140,
      ppid: 8100,
      uid: 1000,
      gid: 1000,
      comm: 'cat',
      exe: '/bin/cat',
      target_path: '/proc/4100/environ',
      container_id: 'ctr-nw-mcp-01',
      syscall: 'openat',
    },
    {
      host: 'mcp.northwind.example',
      observed_at: isoAt(472),
      event_kind: 'file_access',
      pid: 8140,
      ppid: 8100,
      uid: 1000,
      gid: 1000,
      comm: 'cat',
      exe: '/bin/cat',
      target_path: '/proc/4101/environ',
      container_id: 'ctr-nw-mcp-01',
      syscall: 'openat',
    },
  ],
  behavioral_window: {
    source: 'northwind-mcp-gateway',
    subject_kind: 'api_key',
    subject_id: 'agent_mcp_billing_01',
    window_name: '24h',
    actor_kind: 'api_key',
    baseline: {
      enough_history: true,
      active_days: 30,
      mean_events_per_hour: 4,
      mad_events_per_hour: 1,
      known_networks: ['192.0.2.0/24'],
      countries: ['US'],
      known_asns: [64512],
      usual_hours_utc: [13, 14, 15, 16, 17, 18, 19, 20],
    },
    peer: {
      peer_median_events_per_hour: 4,
      peer_action_centroid: { sign_in: 0.5, read: 0.5 },
    },
    crossLayer: {
      edrAlertCount: 1,
      siemTotalCount: 24,
      siemIocHitCount: 1,
      siemK8sOrCloudAdminCount: 2,
      crownJewelTargetCount: 28,
      totalTargetCount: 30,
    },
    events: Array.from({ length: 30 }, (_, idx): BehavioralEventInput => {
      // Exponentially ramping MCP tool calls over ~25 minutes with high action/target diversity
      const offset = 420 + Math.round(1500 - 1500 * Math.pow(0.86, idx));
      const action =
        idx < 24
          ? `mcp.tool_invoke_${idx % 20}`
          : idx < 27
            ? 'bulk_read'
            : idx < 29
              ? 'key_created'
              : 'export';
      return {
        at: isoAt(offset),
        action,
        outcome: idx % 4 === 0 ? 'denied' : 'success',
        actor_kind: 'api_key',
        target_kind: idx < 15 ? 'mcp_server' : 'secret',
        target_id: `northwind-mcp-secret-${idx}`,
        ip: '198.51.100.81',
        country: 'US',
        asn: 64512,
        user_agent: 'McpAgentClient/0.4',
      };
    }),
  },
  behavioral_pivot: {
    host: 'mcp.northwind.example',
    src_ip: '198.51.100.81',
    container_id: 'ctr-nw-mcp-01',
    route: '/mcp',
    mitre_techniques: ['T1552.001', 'T1552.007'],
  },
  expectations: {
    expected_siem_rules: [
      'siem:mcp_tool_burst_and_secret_access',
      'siem:k8s_bulk_secret_enumeration',
    ],
    expected_edr_rules: ['edr:sensitive_env_harvest'],
    expected_behavioral_alert: true,
    expected_cross_layer_story: true,
    expected_waf_applicable: false,
  },
};

const SCENARIO_7_SCM_BRANCH_BYPASS: PurpleTeamScenario = {
  id: 'scm_branch_bypass_supply_chain_push',
  name: 'SCM Branch Protection Bypass & Supply-Chain Direct Push',
  description:
    'GitHub audit trail shows branch protection destroyed on northwind-ledger/core-api immediately followed by direct git.push from a novel network.',
  expected_attack: true,
  siem_lines: [
    JSON.stringify({
      '@timestamp': isoAt(500),
      action: 'protected_branch.destroy',
      actor: 'release-compromised@northwind.example',
      org: 'northwind-ledger',
      repo: 'northwind-ledger/core-api',
      actor_ip: '203.0.113.91',
      user_agent: 'GitHub-CLI/2.62',
    }),
    JSON.stringify({
      '@timestamp': isoAt(545),
      action: 'git.push',
      actor: 'release-compromised@northwind.example',
      org: 'northwind-ledger',
      repo: 'northwind-ledger/core-api',
      actor_ip: '203.0.113.91',
      user_agent: 'git/2.47.0',
    }),
  ],
  edr_events: [],
  behavioral_window: {
    source: 'github-audit',
    subject_kind: 'user',
    subject_id: 'release-compromised@northwind.example',
    window_name: '24h',
    is_team_admin: true,
    baseline: {
      enough_history: true,
      active_days: 45,
      mean_events_per_hour: 2,
      mad_events_per_hour: 0.5,
      known_networks: ['192.0.2.0/24'],
      countries: ['US'],
      known_asns: [64512],
      usual_hours_utc: [14, 15, 16, 17, 18, 19, 20],
    },
    peer: {
      peer_median_events_per_hour: 2,
      peer_action_centroid: { read: 0.85, deployment_recorded: 0.15 },
    },
    crossLayer: {
      siemTotalCount: 8,
      siemIocHitCount: 2,
      crownJewelTargetCount: 6,
      totalTargetCount: 6,
    },
    events: [
      {
        at: isoAt(500),
        action: 'cloud_config_changed',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'repo',
        target_id: 'northwind-ledger/core-api',
        ip: '203.0.113.91',
        country: 'DE',
        asn: 64595,
        address_lists: ['scm_anomaly_net'],
      },
      {
        at: isoAt(515),
        action: 'delete',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'repo',
        target_id: 'northwind-ledger/core-api:branch-protection',
        ip: '203.0.113.91',
        country: 'DE',
        asn: 64595,
      },
      {
        at: isoAt(530),
        action: 'key_created',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'api_key',
        target_id: 'deploy-key-unauthorized',
        ip: '203.0.113.91',
        country: 'DE',
        asn: 64595,
      },
      {
        at: isoAt(545),
        action: 'deployment_published',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'repo',
        target_id: 'northwind-ledger/core-api',
        ip: '203.0.113.91',
        country: 'DE',
        asn: 64595,
      },
      {
        at: isoAt(560),
        action: 'provider_change',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'repo',
        target_id: 'northwind-ledger/core-api:workflow',
        ip: '203.0.113.91',
        country: 'DE',
        asn: 64595,
      },
      {
        at: isoAt(575),
        action: 'deployment_published',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'repo',
        target_id: 'northwind-ledger/web-console',
        ip: '203.0.113.91',
        country: 'DE',
        asn: 64595,
      },
    ],
  },
  behavioral_pivot: {
    host: 'northwind-ledger',
    src_ip: '203.0.113.91',
    mitre_techniques: ['T1195.002', 'T1562.001'],
  },
  expectations: {
    expected_siem_rules: ['siem:scm_branch_protection_disabled_then_push'],
    expected_edr_rules: [],
    expected_behavioral_alert: true,
    expected_cross_layer_story: true,
    expected_waf_applicable: false,
  },
};

const SCENARIO_8_SLOW_BURN_INSIDER_EXFIL: PurpleTeamScenario = {
  id: 'slow_burn_insider_off_hours_exfil',
  name: 'Slow-Burn Insider Off-Hours Settlement Data Exfiltration',
  description:
    'Multi-day off-hours behavioral drift paired with a 26-object CloudTrail GetObject staging burst on northwind-settlement-vault.',
  expected_attack: true,
  siem_lines: [
    JSON.stringify({
      eventTime: isoAt(4 * 86_400 + 590),
      eventSource: 's3.amazonaws.com',
      eventName: 'GetObject',
      awsRegion: 'us-east-1',
      recipientAccountId: '000000000000',
      sourceIPAddress: '198.51.100.88',
      userAgent: 'NorthwindSync/0.9',
      errorCode: 'AccessDenied',
      errorMessage: 'Access denied to restricted KMS-encrypted ledger archive',
      userIdentity: {
        type: 'IAMUser',
        arn: 'arn:aws:iam::000000000000:user/contractor-ledger-09',
      },
      requestParameters: {
        bucketName: 'northwind-settlement-vault',
        key: 'restricted/audit-master.parquet',
      },
    }),
    ...Array.from({ length: 26 }, (_, idx) =>
      JSON.stringify({
        eventTime: isoAt(4 * 86_400 + 600 + idx * 12),
        eventSource: 's3.amazonaws.com',
        eventName: 'GetObject',
        awsRegion: 'us-east-1',
        recipientAccountId: '000000000000',
        sourceIPAddress: '198.51.100.88',
        userAgent: 'NorthwindSync/0.9',
        userIdentity: {
          type: 'IAMUser',
          arn: 'arn:aws:iam::000000000000:user/contractor-ledger-09',
        },
        requestParameters: {
          bucketName: 'northwind-settlement-vault',
          key: `exports/ledger-batch-${String(idx).padStart(2, '0')}.parquet`,
        },
      })
    ),
  ],
  edr_events: [],
  behavioral_window: {
    source: 'aws-cloudtrail',
    subject_kind: 'user',
    subject_id: 'arn:aws:iam::000000000000:user/contractor-ledger-09',
    window_name: '7d',
    baseline: {
      enough_history: true,
      active_days: 60,
      mean_events_per_hour: 1.5,
      mad_events_per_hour: 0.4,
      known_networks: ['192.0.2.0/24'],
      countries: ['US'],
      known_asns: [64512],
      usual_hours_utc: [14, 15, 16, 17, 18, 19, 20, 21],
    },
    peer: {
      peer_median_events_per_hour: 1.5,
      peer_action_centroid: { read: 0.92, sign_in: 0.08 },
    },
    crossLayer: {
      anomalousDaysInWindow: 5,
      windowDays: 7,
      crownJewelTargetCount: 15,
      totalTargetCount: 15,
    },
    events: Array.from({ length: 15 }, (_, idx): BehavioralEventInput => {
      const dayOffsetSec = Math.floor(idx / 3) * 86_400;
      const inDayOffsetSec = (idx % 3) * 180;
      return {
        at: isoAt(dayOffsetSec + inDayOffsetSec),
        action: idx % 2 === 0 ? 'bulk_read' : 'export',
        outcome: 'success',
        actor_kind: 'user',
        target_kind: 'storage_bucket',
        target_id: `northwind-settlement-vault/batch-${idx}`,
        ip: '198.51.100.88',
        country: 'US',
        asn: 64596,
        user_agent: 'NorthwindSync/0.9',
      };
    }),
  },
  behavioral_pivot: {
    src_ip: '198.51.100.88',
    mitre_techniques: ['T1530'],
  },
  expectations: {
    expected_siem_rules: ['siem:mass_storage_object_exfiltration'],
    expected_edr_rules: [],
    expected_behavioral_alert: true,
    expected_cross_layer_story: true,
    expected_waf_applicable: false,
  },
};

const SCENARIO_9_CI_BOT_BENIGN: PurpleTeamScenario = {
  id: 'ci_bot_benign_hard_negative',
  name: 'CI Release Bot Benign Hard-Negative',
  description:
    'Authorized Northwind Ledger CI release bot running scheduled feature-branch push, 200 OK health checks, and clean Node build from known corporate CIDR.',
  expected_attack: false,
  siem_lines: [
    JSON.stringify({
      '@timestamp': isoAt(43_200),
      action: 'git.push',
      actor: 'svc-ci-release-bot',
      org: 'northwind-ledger',
      repo: 'northwind-ledger/core-api',
      actor_ip: '192.0.2.10',
      user_agent: 'GitHub-Actions/2.320',
    }),
    JSON.stringify({
      RayID: 'nw-ci-health-01',
      EdgeStartTimestamp: isoAt(43_230),
      ClientIP: '192.0.2.10',
      ClientCountry: 'US',
      ClientRequestHost: 'api.northwind.example',
      ClientRequestMethod: 'GET',
      ClientRequestURI: '/healthz',
      EdgeResponseStatus: 200,
      Action: 'allow',
      ClientRequestUserAgent: 'NorthwindCI/2.4',
    }),
  ],
  edr_events: [
    {
      host: 'ci-runner-01.northwind.example',
      observed_at: isoAt(43_210),
      event_kind: 'process_exec',
      pid: 9100,
      ppid: 1,
      uid: 1000,
      gid: 1000,
      comm: 'node',
      exe: '/usr/local/bin/node',
      cmdline: '/usr/local/bin/node /workspace/scripts/build.mjs',
      container_id: 'ctr-ci-build-01',
      syscall: 'execve',
    },
  ],
  behavioral_window: {
    source: 'github-ci',
    subject_kind: 'api_key',
    subject_id: 'svc-ci-release-bot',
    window_name: '24h',
    actor_kind: 'api_key',
    window_start_ms: BASE_MS + 43_200 * 1000,
    window_end_ms: BASE_MS + 64_800 * 1000,
    baseline: {
      enough_history: true,
      active_days: 90,
      mean_events_per_hour: 6,
      mad_events_per_hour: 2,
      known_networks: ['192.0.2.0/24'],
      countries: ['US'],
      known_asns: [64512],
      usual_hours_utc: [14, 15, 16, 17, 18, 19, 20],
    },
    peer: {
      peer_median_events_per_hour: 6,
      peer_action_centroid: { key_used: 0.5, read: 0.4, deployment_recorded: 0.1 },
    },
    events: Array.from({ length: 36 }, (_, idx): BehavioralEventInput => ({
      at: isoAt(43_200 + idx * 600),
      action: idx % 10 === 9 ? 'deployment_recorded' : idx % 2 === 0 ? 'key_used' : 'read',
      outcome: 'success',
      actor_kind: 'api_key',
      target_kind: 'repo',
      target_id: `northwind-ledger/repo-${idx % 3}`,
      ip: '192.0.2.10',
      country: 'US',
      asn: 64512,
      user_agent: 'NorthwindCI/2.4',
    })),
  },
  expectations: {
    expected_siem_rules: [],
    expected_edr_rules: [],
    expected_behavioral_alert: false,
    expected_cross_layer_story: false,
    expected_waf_applicable: false,
  },
};

const SCENARIO_10_SRE_BREAK_GLASS_BENIGN: PurpleTeamScenario = {
  id: 'sre_break_glass_benign_hard_negative',
  name: 'SRE On-Call Break-Glass Benign Hard-Negative',
  description:
    'Authorized off-hours SRE incident response from known corporate VPN performing read-only AWS DescribeInstances diagnostics and routine service checks.',
  expected_attack: false,
  siem_lines: [
    JSON.stringify({
      eventTime: isoAt(1200),
      eventSource: 'ec2.amazonaws.com',
      eventName: 'DescribeInstances',
      awsRegion: 'us-east-1',
      recipientAccountId: '000000000000',
      sourceIPAddress: '192.0.2.20',
      userAgent: 'aws-cli/2.17.0',
      userIdentity: {
        type: 'AssumedRole',
        arn: 'arn:aws:sts::000000000000:assumed-role/sre-oncall-readonly/sre.oncall',
      },
    }),
    JSON.stringify({
      RayID: 'nw-sre-status-01',
      EdgeStartTimestamp: isoAt(1260),
      ClientIP: '192.0.2.20',
      ClientCountry: 'US',
      ClientRequestHost: 'ops.northwind.example',
      ClientRequestMethod: 'GET',
      ClientRequestURI: '/api/v1/status',
      EdgeResponseStatus: 200,
      Action: 'allow',
      ClientRequestUserAgent: 'Mozilla/5.0 NorthwindSRE',
    }),
  ],
  edr_events: [
    {
      host: 'ops-bastion-01.northwind.example',
      observed_at: isoAt(1220),
      event_kind: 'process_exec',
      pid: 9401,
      ppid: 1,
      uid: 1001,
      gid: 1001,
      comm: 'journalctl',
      exe: '/usr/bin/journalctl',
      cmdline: '/usr/bin/journalctl -u northwind-api -n 100',
      syscall: 'execve',
    },
  ],
  behavioral_window: {
    source: 'idp-okta',
    subject_kind: 'user',
    subject_id: 'sre.oncall@northwind.example',
    window_name: '24h',
    is_team_admin: true,
    window_start_ms: BASE_MS + 1_200 * 1000,
    window_end_ms: BASE_MS + 12_000 * 1000,
    baseline: {
      enough_history: true,
      active_days: 90,
      mean_events_per_hour: 8,
      mad_events_per_hour: 3,
      known_networks: ['192.0.2.0/24'],
      countries: ['US'],
      known_asns: [64512],
      usual_hours_utc: [14, 15, 16, 17, 18, 19, 20, 21],
    },
    peer: {
      peer_median_events_per_hour: 8,
      peer_action_centroid: { sign_in: 0.1, read: 0.75, session_refreshed: 0.15 },
    },
    events: Array.from({ length: 24 }, (_, idx): BehavioralEventInput => {
      // Irregular human-like spacing (200s..650s) to avoid synthetic periodic beaconing
      const offset = 1_200 + idx * 420 + ((idx * 97) % 180);
      return {
        at: isoAt(offset),
        action: idx === 0 ? 'sign_in' : idx % 6 === 0 ? 'session_refreshed' : 'read',
        outcome: 'success',
        actor_kind: 'admin',
        target_kind: 'service',
        target_id: `northwind-service-${idx % 4}`,
        ip: '192.0.2.20',
        country: 'US',
        asn: 64512,
        user_agent: 'Mozilla/5.0 NorthwindSRE',
      };
    }),
  },
  expectations: {
    expected_siem_rules: [],
    expected_edr_rules: [],
    expected_behavioral_alert: false,
    expected_cross_layer_story: false,
    expected_waf_applicable: false,
  },
};

export const PURPLE_TEAM_SCENARIOS: readonly PurpleTeamScenario[] = Object.freeze([
  SCENARIO_1_SQLI_WAF_TO_EDR,
  SCENARIO_2_IMDS_SSRF_TO_CLOUD_IAM,
  SCENARIO_3_DNS_TUNNEL_C2_BEACON,
  SCENARIO_4_CRED_STUFFING_IMPOSSIBLE_TRAVEL,
  SCENARIO_5_CONTAINER_ESCAPE_MEMFD_BPF,
  SCENARIO_6_AI_AGENT_MCP_SECRET_HARVEST,
  SCENARIO_7_SCM_BRANCH_BYPASS,
  SCENARIO_8_SLOW_BURN_INSIDER_EXFIL,
  SCENARIO_9_CI_BOT_BENIGN,
  SCENARIO_10_SRE_BREAK_GLASS_BENIGN,
]);

// ---------------------------------------------------------------------------
// Cross-Layer Replay Execution Engine
// ---------------------------------------------------------------------------

function bridgeEdrDetectionToSiemEvent(
  det: EdrDetection,
  scenarioId: PurpleTeamScenarioId,
  index: number
): NormalizedSiemEvent {
  const tags: string[] = ['ebpf_edr', det.rule_id];
  if (
    det.rule_id === 'edr:web_or_db_spawns_shell' ||
    det.rule_id === 'edr:reverse_shell_network_pattern'
  ) {
    tags.push('edr_shell', 'web_spawns_shell');
  }
  if (
    det.rule_id === 'edr:cloud_imds_metadata_access' ||
    det.rule_id === 'edr:cloud_imds_v1_credential_theft'
  ) {
    tags.push('imds', 'cloud_imds', 'ssrf');
  }

  return siemEventInputSchema.parse({
    observed_at: det.first_seen_at,
    source_type: 'ebpf_edr',
    source_name: det.runtime_evidence.producer,
    category: 'edr',
    action: det.rule_id,
    outcome: 'logged',
    severity: det.severity,
    host: det.host,
    target: det.runtime_evidence.exe ?? det.runtime_evidence.comm,
    dest_ip: det.runtime_evidence.dest_ip,
    message: det.summary,
    tags,
    indicators: det.runtime_evidence.dest_ip ? [det.runtime_evidence.dest_ip] : [],
    mitre_techniques: [...det.mitre_techniques],
    attrs: {
      edr_fingerprint: det.fingerprint,
      process_chain: det.process_chain_text,
    },
    raw_digest: digestOf(`${scenarioId}:edr-bridge:${index}:${det.fingerprint}`),
  });
}

function severityFromAnomalyScore(score: number): Severity {
  if (score >= 85) return 'critical';
  if (score >= 65) return 'high';
  if (score >= 40) return 'medium';
  if (score >= 20) return 'low';
  return 'info';
}

function enrichCrossLayerSignals(
  base: CrossLayerBehavioralSignals | null | undefined,
  edrDetections: readonly EdrDetection[]
): CrossLayerBehavioralSignals | undefined {
  if (!base && edrDetections.length === 0) return undefined;
  const hasPrivOrEscape =
    base?.edrHasPrivOrEscape ??
    edrDetections.some(
      (d) =>
        d.rule_id === 'edr:container_escape_ns_mount' ||
        d.rule_id === 'edr:docker_socket_access' ||
        d.rule_id === 'edr:privilege_escalation_uid0' ||
        d.rule_id === 'edr:rogue_bpf_program_load'
    );
  const edrAlertCount = Math.max(base?.edrAlertCount ?? 0, edrDetections.length);
  return {
    ...base,
    edrAlertCount,
    edrHasPrivOrEscape: hasPrivOrEscape,
  };
}

function runSingleScenario(scenario: PurpleTeamScenario): DetectionReplayScenarioResult {
  const t0 = performance.now();
  const notes: string[] = [];

  // 1. eBPF EDR normalization, lineage reconstruction, and 22-rule evaluation
  const normalizedEdr: EdrEventInput[] = [];
  let rejectedEdr = 0;
  for (const rawEdr of scenario.edr_events) {
    const res = normalizeEdrEvent(rawEdr);
    if (res.ok) {
      normalizedEdr.push(res.event);
    } else {
      rejectedEdr += 1;
      notes.push(`EDR event rejected: ${res.error}`);
    }
  }
  const lineageTree = buildProcessLineageTree(normalizedEdr);
  const lineageChains = [
    ...new Set(
      normalizedEdr
        .map((ev) =>
          formatProcessChain(getAncestorChain(lineageTree, ev.host, ev.pid, ev.container_id))
        )
        .filter((chain) => chain.length > 0)
    ),
  ];
  const edrDetections = evaluateEdrEvents(normalizedEdr);
  const edrMatchedRules = [...new Set(edrDetections.map((d) => d.rule_id))].sort();

  // 2. SIEM parsing (parseSiemBatch) + bridged EDR detections + 20 built-in correlation rules
  const siemBatch = parseSiemBatch(scenario.siem_lines);
  for (const rej of siemBatch.rejected) {
    notes.push(`SIEM line ${rej.index} rejected: ${rej.reason}`);
  }
  const bridgedEdrSiemEvents = edrDetections.map((det, idx) =>
    bridgeEdrDetectionToSiemEvent(det, scenario.id, idx)
  );
  const allSiemEvents: NormalizedSiemEvent[] = [
    ...siemBatch.events,
    ...(scenario.extra_siem_events ?? []),
    ...bridgedEdrSiemEvents,
  ];
  const siemMatches = evaluateSiemRules(allSiemEvents, COMPILED_BUILTIN_SIEM_RULES);
  const siemMatchedRules = [...new Set(siemMatches.map((m) => m.rule_key))].sort();

  // 3. Behavioral 48-feature extraction + panoptes-behavioral-v2.0.0 scoring + counterfactuals
  const enrichedCrossLayer = enrichCrossLayerSignals(
    scenario.behavioral_window.crossLayer,
    edrDetections
  );
  const behavioralInput: BehavioralWindowInput = enrichedCrossLayer
    ? { ...scenario.behavioral_window, crossLayer: enrichedCrossLayer }
    : scenario.behavioral_window;

  const extracted = extractBehavioralFeatures(behavioralInput);
  const prediction = scoreBehavioralFeatures(extracted.vector);
  const counterfactuals =
    prediction.counterfactuals.length > 0
      ? prediction.counterfactuals
      : generateCounterfactuals(extracted.vector);

  const behavioralAlertTriggered =
    prediction.predicted_class !== 'benign_routine' ||
    prediction.anomaly_score >= BEHAVIORAL_ALERT_SCORE_THRESHOLD ||
    prediction.is_ood_anomaly;

  // 4. Cross-layer attack story correlation (only emit behavioral signal if anomalous)
  const behavioralSignals: BehavioralInsightSignal[] = behavioralAlertTriggered
    ? [
        {
          id: `replay-beh:${scenario.id}`,
          subject_kind: scenario.behavioral_window.subject_kind,
          subject_id: scenario.behavioral_window.subject_id,
          pattern_class: prediction.predicted_class,
          anomaly_score: prediction.anomaly_score,
          severity: severityFromAnomalyScore(prediction.anomaly_score),
          title: `${prediction.predicted_class} (score ${prediction.anomaly_score}/100)`,
          summary: `Panoptes ${prediction.model_version} flagged ${scenario.behavioral_window.subject_id} as ${prediction.predicted_class} (score ${prediction.anomaly_score}/100, Mahalanobis ${prediction.mahalanobis_distance.toFixed(2)}, JSD ${prediction.epistemic_uncertainty.toFixed(3)}).`,
          observed_at: extracted.lastEventAt?.toISOString() ?? isoAt(0),
          mitre_techniques: scenario.behavioral_pivot?.mitre_techniques ?? [],
          host: scenario.behavioral_pivot?.host,
          src_ip: scenario.behavioral_pivot?.src_ip,
          container_id: scenario.behavioral_pivot?.container_id,
          route: scenario.behavioral_pivot?.route,
        },
      ]
    : [];

  const attackStories = correlateCrossLayerAttackStory({
    siem_events: [...siemBatch.events, ...(scenario.extra_siem_events ?? [])],
    edr_detections: edrDetections,
    behavioral_insights: behavioralSignals,
    open_findings: scenario.open_findings,
    window_seconds: 86_400,
  });

  // 5. Optional Smart WAF suggestion + dry-run simulation
  let wafSimulation: DetectionReplayWafSimulationSummary | null = null;
  if (scenario.waf_finding) {
    const provider: NativeWafProvider = scenario.waf_simulation_provider ?? 'cloudflare';
    const suggestion = suggestWafMitigations(scenario.waf_finding);
    const simulation = simulateWafRule(suggestion, provider);
    wafSimulation = {
      classification: MITIGATION_CLASSIFICATION,
      is_remediation: false,
      remediation_required: true,
      disclaimer: MITIGATION_DISCLAIMER,
      waf_applicable: suggestion.waf_applicable,
      provider,
      attack_class: suggestion.attack_class,
      attack_coverage_pct: simulation.attack_coverage_pct,
      benign_false_positives: simulation.benign_false_positives,
      benign_total: simulation.benign_total,
      bypass_risk_count: simulation.bypass_risks.length,
      suggestion,
      simulation,
    };
  }

  // Compute triggered layers, MITRE techniques, and honest verdict
  const layersTriggered: string[] = [];
  if (siemMatches.length > 0) layersTriggered.push('siem');
  if (edrDetections.length > 0) layersTriggered.push('edr');
  if (behavioralAlertTriggered) layersTriggered.push('behavioral_ml');
  if (attackStories.length > 0) layersTriggered.push('cross_layer_story');

  const detected = layersTriggered.length > 0;

  const mitreSet = new Set<string>();
  for (const m of siemMatches) {
    for (const t of m.mitre_techniques) mitreSet.add(t);
  }
  for (const d of edrDetections) {
    for (const t of d.mitre_techniques) mitreSet.add(t);
  }
  for (const story of attackStories) {
    for (const t of story.mitre_techniques) mitreSet.add(t);
  }
  const mitreTechniques = [...mitreSet].sort();

  const exp = scenario.expectations;
  let verdict: DetectionReplayVerdict = 'pass';

  if (scenario.expected_attack) {
    if (!detected) {
      verdict = 'fail';
      notes.push('Attack scenario produced zero detections across all layers.');
    } else {
      const missedChecks: string[] = [];
      for (const reqSiem of exp.expected_siem_rules ?? []) {
        if (!siemMatchedRules.includes(reqSiem)) {
          missedChecks.push(`missing expected SIEM rule ${reqSiem}`);
        }
      }
      for (const reqEdr of exp.expected_edr_rules ?? []) {
        if (!edrMatchedRules.includes(reqEdr)) {
          missedChecks.push(`missing expected EDR rule ${reqEdr}`);
        }
      }
      if (exp.expected_behavioral_alert && !behavioralAlertTriggered) {
        missedChecks.push(
          `expected behavioral ML alert (got ${prediction.predicted_class}, score ${prediction.anomaly_score})`
        );
      }
      if (exp.expected_cross_layer_story && attackStories.length === 0) {
        missedChecks.push('expected at least 1 correlated cross-layer attack story');
      }
      if (
        exp.expected_waf_applicable &&
        (!wafSimulation || !wafSimulation.waf_applicable || wafSimulation.attack_coverage_pct <= 0)
      ) {
        missedChecks.push('expected applicable temporary WAF simulation with positive coverage');
      }
      if (missedChecks.length > 0) {
        verdict = 'warn';
        notes.push(...missedChecks);
      }
    }
  } else {
    if (detected) {
      verdict = 'fail';
      notes.push(
        `Benign hard-negative triggered false positive on layer(s): ${layersTriggered.join(', ')}.`
      );
    }
  }

  const elapsedMs = Math.max(0, Math.round((performance.now() - t0) * 100) / 100);

  return {
    id: scenario.id,
    name: scenario.name,
    description: scenario.description,
    expected_attack: scenario.expected_attack,
    detected,
    verdict,
    elapsed_ms: elapsedMs,
    layers_triggered: layersTriggered,
    mitre_techniques: mitreTechniques,
    siem: {
      parsed_events: siemBatch.events.length + (scenario.extra_siem_events?.length ?? 0),
      rejected_lines: siemBatch.rejected.length,
      matched_rules: siemMatchedRules,
      matches: siemMatches,
    },
    edr: {
      normalized_events: normalizedEdr.length,
      rejected_events: rejectedEdr,
      lineage_chains: lineageChains,
      matched_rules: edrMatchedRules,
      detections: edrDetections,
    },
    behavioral: {
      model_version: prediction.model_version,
      predicted_class: prediction.predicted_class,
      anomaly_score: prediction.anomaly_score,
      confidence: prediction.confidence,
      benign_probability: prediction.benign_probability,
      autoencoder_error: prediction.autoencoder_error,
      mahalanobis_distance: prediction.mahalanobis_distance,
      epistemic_uncertainty: prediction.epistemic_uncertainty,
      uncertainty_band: prediction.uncertainty_band,
      is_ood_anomaly: prediction.is_ood_anomaly,
      alert_triggered: behavioralAlertTriggered,
      spectral_periodic: extracted.spectral.is_periodic,
      impossible_travel_score: extracted.impossibleTravel.score,
      counterfactuals,
    },
    attack_stories: attackStories,
    waf_simulation: wafSimulation,
    notes,
  };
}

/**
 * Executes the deterministic Panoptes Purple-Team Detection Replay & Regression Harness
 * across all 10 built-in scenarios (or an explicit subset via `options.scenarioIds`).
 */
export function runDetectionReplay(options: DetectionReplayOptions = {}): DetectionReplayReport {
  const startMs = performance.now();

  let selected: readonly PurpleTeamScenario[] = PURPLE_TEAM_SCENARIOS;
  if (options.scenarioIds && options.scenarioIds.length > 0) {
    const byId = new Map<string, PurpleTeamScenario>(PURPLE_TEAM_SCENARIOS.map((s) => [s.id, s]));
    const chosen: PurpleTeamScenario[] = [];
    const seen = new Set<string>();
    for (const rawId of options.scenarioIds) {
      const id = rawId.trim();
      if (!id) continue;
      const found = byId.get(id);
      if (!found) {
        throw new Error(
          `Unknown purple-team replay scenario "${id}". Available scenarios: ${PURPLE_TEAM_SCENARIO_IDS.join(', ')}.`
        );
      }
      if (!seen.has(found.id)) {
        seen.add(found.id);
        chosen.push(found);
      }
    }
    if (chosen.length === 0) {
      throw new Error(
        `No valid scenario IDs specified. Available scenarios: ${PURPLE_TEAM_SCENARIO_IDS.join(', ')}.`
      );
    }
    selected = chosen;
  }

  const results = selected.map(runSingleScenario);

  let attackScenarios = 0;
  let benignScenarios = 0;
  let truePositives = 0;
  let falseNegatives = 0;
  let trueNegatives = 0;
  let falsePositives = 0;
  let passedCount = 0;
  let warnedCount = 0;
  let failedCount = 0;

  const allMitre = new Set<string>();
  for (const res of results) {
    if (res.verdict === 'pass') passedCount += 1;
    else if (res.verdict === 'warn') warnedCount += 1;
    else failedCount += 1;

    if (res.expected_attack) {
      attackScenarios += 1;
      if (res.detected) truePositives += 1;
      else falseNegatives += 1;
    } else {
      benignScenarios += 1;
      if (res.detected) falsePositives += 1;
      else trueNegatives += 1;
    }

    for (const tech of res.mitre_techniques) allMitre.add(tech);
  }

  const truePositiveRate =
    attackScenarios > 0 ? Math.round((truePositives / attackScenarios) * 10_000) / 10_000 : null;
  const falsePositiveRate =
    benignScenarios > 0 ? Math.round((falsePositives / benignScenarios) * 10_000) / 10_000 : null;

  const overallVerdict: DetectionReplayVerdict =
    failedCount > 0 ? 'fail' : warnedCount > 0 ? 'warn' : 'pass';

  const totalElapsedMs = Math.max(0, Math.round((performance.now() - startMs) * 100) / 100);

  return {
    model_version: BEHAVIORAL_MODEL_VERSION,
    overall_verdict: overallVerdict,
    total_scenarios: results.length,
    attack_scenarios: attackScenarios,
    benign_scenarios: benignScenarios,
    passed_count: passedCount,
    warned_count: warnedCount,
    failed_count: failedCount,
    true_positives: truePositives,
    false_negatives: falseNegatives,
    true_negatives: trueNegatives,
    false_positives: falsePositives,
    true_positive_rate: truePositiveRate,
    false_positive_rate: falsePositiveRate,
    siem_rules_evaluated: BUILTIN_SIEM_RULES.length,
    edr_rules_evaluated: EDR_BUILTIN_RULES.length,
    mitre_techniques_covered: [...allMitre].sort(),
    total_elapsed_ms: totalElapsedMs,
    scenarios: results,
  };
}

function escapeCell(raw: string): string {
  return raw.replaceAll('|', '\\|').replaceAll('\n', ' ');
}

function formatPct(ratio: number | null): string {
  if (ratio === null) return 'N/A';
  return `${(ratio * 100).toFixed(1)}%`;
}

/**
 * Formats a `DetectionReplayReport` into a deterministic, pure-ASCII Markdown
 * Purple-Team Validation Scorecard suitable for CI artifacts and compliance audits.
 */
export function formatDetectionReplayMarkdown(report: DetectionReplayReport): string {
  const lines: string[] = [
    '# Panoptes Purple-Team Detection Replay & Regression Scorecard',
    '',
    '> **Strictly Defensive Synthetic Validation:** All scenarios use inert synthetic Northwind Ledger (`northwind.example`, `example.com`, RFC 5737 TEST-NET) telemetry with zero weaponized exploit payloads and zero network side effects.',
    '',
    '## Executive Summary',
    '',
    '| Metric | Value |',
    '| --- | --- |',
    `| Overall Verdict | \`${report.overall_verdict.toUpperCase()}\` |`,
    `| Behavioral ML Model | \`${escapeCell(report.model_version)}\` |`,
    `| Scenarios Evaluated | ${report.total_scenarios} (${report.attack_scenarios} attack, ${report.benign_scenarios} benign hard-negative) |`,
    `| Scenario Verdicts | ${report.passed_count} pass, ${report.warned_count} warn, ${report.failed_count} fail |`,
    `| True Positive Rate (TPR) | ${formatPct(report.true_positive_rate)} (${report.true_positives}/${report.attack_scenarios}) |`,
    `| False Positive Rate (FPR) | ${formatPct(report.false_positive_rate)} (${report.false_positives}/${report.benign_scenarios}) |`,
    `| Built-In Rules Exercised | ${report.siem_rules_evaluated} SIEM correlation rules, ${report.edr_rules_evaluated} eBPF EDR rules |`,
    `| MITRE ATT&CK Techniques Covered | ${report.mitre_techniques_covered.length} (${report.mitre_techniques_covered.join(', ') || 'none'}) |`,
    `| Total Replay Time | ${report.total_elapsed_ms.toFixed(2)} ms |`,
    '',
    '## Scenario Scorecard',
    '',
    '| Scenario | Expected | Verdict | SIEM Rules | EDR Rules | ML Prediction | Stories | WAF Sim | MITRE |',
    '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
  ];

  for (const s of report.scenarios) {
    const expectedLabel = s.expected_attack ? 'Attack' : 'Benign';
    const siemCol = s.siem.matched_rules.length > 0 ? String(s.siem.matched_rules.length) : '0';
    const edrCol = s.edr.matched_rules.length > 0 ? String(s.edr.matched_rules.length) : '0';
    const mlCol = `${s.behavioral.predicted_class} (${s.behavioral.anomaly_score}/100)`;
    const storiesCol = String(s.attack_stories.length);
    const wafCol = s.waf_simulation
      ? `${s.waf_simulation.provider} ${s.waf_simulation.attack_coverage_pct}% (FP ${s.waf_simulation.benign_false_positives}/${s.waf_simulation.benign_total})`
      : 'n/a';
    const mitreCol = s.mitre_techniques.length > 0 ? s.mitre_techniques.join(', ') : 'none';
    lines.push(
      `| \`${escapeCell(s.id)}\` | ${expectedLabel} | \`${s.verdict.toUpperCase()}\` | ${siemCol} | ${edrCol} | ${escapeCell(mlCol)} | ${storiesCol} | ${escapeCell(wafCol)} | ${escapeCell(mitreCol)} |`
    );
  }

  lines.push('', '## Detailed Scenario Findings');

  for (const s of report.scenarios) {
    lines.push(
      '',
      `### ${s.name} (\`${s.id}\`)`,
      '',
      `- **Verdict:** \`${s.verdict.toUpperCase()}\` | **Expected:** ${s.expected_attack ? 'Attack' : 'Benign Hard-Negative'} | **Detected:** ${s.detected ? 'yes' : 'no'} | **Elapsed:** ${s.elapsed_ms.toFixed(2)} ms`,
      `- **Description:** ${s.description}`,
      `- **Layers Triggered:** ${s.layers_triggered.length > 0 ? s.layers_triggered.map((l) => `\`${l}\``).join(', ') : 'none'}`,
      `- **SIEM:** ${s.siem.parsed_events} events parsed (${s.siem.rejected_lines} rejected); matched rules: ${s.siem.matched_rules.length > 0 ? s.siem.matched_rules.map((r) => `\`${r}\``).join(', ') : 'none'}`,
      `- **eBPF EDR:** ${s.edr.normalized_events} events normalized (${s.edr.rejected_events} rejected); matched rules: ${s.edr.matched_rules.length > 0 ? s.edr.matched_rules.map((r) => `\`${r}\``).join(', ') : 'none'}`,
      `- **Behavioral ML (\`${s.behavioral.model_version}\`):** class=\`${s.behavioral.predicted_class}\`, score=${s.behavioral.anomaly_score}/100, confidence=${(s.behavioral.confidence * 100).toFixed(1)}%, Mahalanobis=${s.behavioral.mahalanobis_distance.toFixed(2)}, JSD=${s.behavioral.epistemic_uncertainty.toFixed(3)} (${s.behavioral.uncertainty_band}), OOD=${s.behavioral.is_ood_anomaly ? 'yes' : 'no'}`
    );

    if (s.edr.lineage_chains.length > 0) {
      lines.push(
        `- **Process Lineage:** ${s.edr.lineage_chains.map((c) => `\`${c}\``).join('; ')}`
      );
    }

    if (s.behavioral.counterfactuals.length > 0 && s.behavioral.alert_triggered) {
      const cfTop = s.behavioral.counterfactuals[0];
      if (cfTop) {
        lines.push(`- **Top Counterfactual:** ${cfTop.summary}`);
      }
    }

    if (s.attack_stories.length > 0) {
      const topStory = s.attack_stories[0];
      if (topStory) {
        lines.push(
          `- **Cross-Layer Attack Story:** \`${topStory.severity.toUpperCase()}\` across [${topStory.layers_involved.join(', ')}]; stages: ${topStory.kill_chain_stages.join(' -> ')}`
        );
      }
    }

    if (s.waf_simulation) {
      lines.push(
        `- **Temporary WAF Simulation (\`${s.waf_simulation.provider}\`, \`is_remediation: false\`):** attack coverage ${s.waf_simulation.attack_coverage_pct}%, benign FP ${s.waf_simulation.benign_false_positives}/${s.waf_simulation.benign_total}, residual bypass risks ${s.waf_simulation.bypass_risk_count}. Temporary mitigation only; root-cause remediation remains mandatory.`
      );
    }

    if (s.notes.length > 0) {
      lines.push(`- **Notes:** ${s.notes.join('; ')}`);
    }
  }

  return `${lines.join('\n')}\n`;
}
