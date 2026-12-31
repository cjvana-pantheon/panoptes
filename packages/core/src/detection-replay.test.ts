import { describe, expect, it } from 'vitest';
import {
  formatDetectionReplayMarkdown,
  PURPLE_TEAM_SCENARIO_IDS,
  PURPLE_TEAM_SCENARIOS,
  runDetectionReplay,
} from './detection-replay.js';
import { BEHAVIORAL_MODEL_VERSION } from './behavioral-ml.js';
import { BUILTIN_SIEM_RULES } from './siem.js';

describe('Deterministic Cross-Layer Purple-Team Detection Replay & Regression Harness', () => {
  it('defines all 10 required strictly defensive synthetic Northwind Ledger scenarios', () => {
    expect(PURPLE_TEAM_SCENARIOS).toHaveLength(10);
    expect(PURPLE_TEAM_SCENARIOS.map((s) => s.id)).toEqual([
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
    ]);
    expect(PURPLE_TEAM_SCENARIO_IDS).toHaveLength(10);

    const attackCount = PURPLE_TEAM_SCENARIOS.filter((s) => s.expected_attack).length;
    const benignCount = PURPLE_TEAM_SCENARIOS.filter((s) => !s.expected_attack).length;
    expect(attackCount).toBe(8);
    expect(benignCount).toBe(2);
  });

  it('detects all 8 attack scenarios across layers and achieves 0% false positives on both benign hard-negatives', () => {
    const report = runDetectionReplay();

    expect(report.model_version).toBe(BEHAVIORAL_MODEL_VERSION);
    expect(report.model_version).toBe('panoptes-behavioral-v2.0.0');
    expect(report.total_scenarios).toBe(10);
    expect(report.attack_scenarios).toBe(8);
    expect(report.benign_scenarios).toBe(2);
    expect(report.siem_rules_evaluated).toBe(BUILTIN_SIEM_RULES.length);
    expect(report.edr_rules_evaluated).toBe(22);
    expect(report.true_positives).toBe(8);
    expect(report.false_negatives).toBe(0);
    expect(report.true_negatives).toBe(2);
    expect(report.false_positives).toBe(0);
    expect(report.true_positive_rate).toBe(1);
    expect(report.false_positive_rate).toBe(0);
    expect(report.overall_verdict).toBe('pass');
    expect(report.passed_count).toBe(10);
    expect(report.warned_count).toBe(0);
    expect(report.failed_count).toBe(0);
    expect(report.total_elapsed_ms).toBeGreaterThanOrEqual(0);
    expect(report.mitre_techniques_covered.length).toBeGreaterThanOrEqual(10);

    for (const scenario of report.scenarios) {
      expect(scenario.verdict, `${scenario.id}: ${scenario.notes.join('; ')}`).toBe('pass');
      expect(scenario.siem.rejected_lines, `${scenario.id} SIEM rejections`).toBe(0);
      expect(scenario.edr.rejected_events, `${scenario.id} EDR rejections`).toBe(0);

      if (scenario.expected_attack) {
        expect(scenario.detected, scenario.id).toBe(true);
        expect(scenario.behavioral.alert_triggered, `${scenario.id} behavioral ML`).toBe(true);
        expect(scenario.behavioral.predicted_class, scenario.id).not.toBe('benign_routine');
        expect(scenario.behavioral.anomaly_score, scenario.id).toBeGreaterThanOrEqual(50);
        expect(scenario.behavioral.counterfactuals.length, scenario.id).toBeGreaterThan(0);
        expect(scenario.attack_stories.length, `${scenario.id} attack story`).toBeGreaterThan(0);
      } else {
        expect(scenario.detected, `${scenario.id} false positive`).toBe(false);
        expect(scenario.siem.matched_rules, `${scenario.id} SIEM FP`).toEqual([]);
        expect(scenario.edr.matched_rules, `${scenario.id} EDR FP`).toEqual([]);
        expect(scenario.behavioral.alert_triggered, `${scenario.id} ML FP`).toBe(false);
        expect(scenario.behavioral.predicted_class, scenario.id).toBe('benign_routine');
        expect(scenario.behavioral.anomaly_score, scenario.id).toBeLessThan(25);
        expect(scenario.behavioral.is_ood_anomaly, scenario.id).toBe(false);
        expect(scenario.attack_stories, `${scenario.id} story FP`).toEqual([]);
      }
    }

    // Verify specific cross-layer detections and WAF dry-run simulations
    const byId = new Map(report.scenarios.map((s) => [s.id, s]));

    const sqli = byId.get('sqli_waf_bypass_to_edr_shell')!;
    expect(sqli.siem.matched_rules).toContain('siem:waf_probe_to_origin_5xx');
    expect(sqli.siem.matched_rules).toContain('siem:waf_bypass_followed_by_edr_shell');
    expect(sqli.edr.matched_rules).toContain('edr:web_or_db_spawns_shell');
    expect(sqli.edr.lineage_chains.some((c) => c.includes('node') && c.includes('sh'))).toBe(true);
    expect(sqli.behavioral.predicted_class).toBe('waf_evasion_origin_probe');
    expect(sqli.attack_stories[0]?.layers_involved.length).toBeGreaterThanOrEqual(3);
    expect(sqli.waf_simulation?.waf_applicable).toBe(true);
    expect(sqli.waf_simulation?.is_remediation).toBe(false);
    expect(sqli.waf_simulation?.remediation_required).toBe(true);
    expect(sqli.waf_simulation?.attack_coverage_pct).toBeGreaterThan(0);

    const imds = byId.get('imds_ssrf_to_cloud_iam_takeover')!;
    expect(imds.siem.matched_rules).toContain('siem:imds_ssrf_followed_by_cloud_iam_abuse');
    expect(imds.siem.matched_rules).toContain('siem:cloudtrail_iam_escalation_and_trail_stop');
    expect(imds.edr.matched_rules).toContain('edr:cloud_imds_metadata_access');
    expect(imds.edr.matched_rules).toContain('edr:cloud_imds_v1_credential_theft');
    expect(imds.behavioral.predicted_class).toBe('cloud_iam_control_plane_takeover');
    expect(imds.attack_stories[0]?.layers_involved.length).toBeGreaterThanOrEqual(4);
    expect(imds.waf_simulation?.provider).toBe('fastly');
    expect(imds.waf_simulation?.waf_applicable).toBe(true);

    const dns = byId.get('dns_tunnel_and_c2_jitter_beacon')!;
    expect(dns.siem.matched_rules).toContain('siem:dns_tunneling_high_entropy_burst');
    expect(dns.behavioral.spectral_periodic).toBe(true);
    expect(dns.attack_stories[0]?.layers_involved.length).toBeGreaterThanOrEqual(2);

    const cred = byId.get('credential_stuffing_to_impossible_travel')!;
    expect(cred.siem.matched_rules).toContain('siem:single_ip_credential_spray');
    expect(cred.siem.matched_rules).toContain('siem:distributed_waf_idp_brute_force');
    expect(cred.behavioral.impossible_travel_score).toBeGreaterThan(0.5);
    expect(cred.behavioral.predicted_class).toBe('impossible_travel_hijack');
    expect(cred.waf_simulation?.provider).toBe('envoy');

    const escape = byId.get('container_escape_memfd_and_ebpf_rootkit')!;
    expect(escape.siem.matched_rules).toContain('siem:k8s_exec_into_prod_pod');
    expect(escape.edr.matched_rules).toContain('edr:fileless_memfd_exec');
    expect(escape.edr.matched_rules).toContain('edr:container_escape_ns_mount');
    expect(escape.edr.matched_rules).toContain('edr:rogue_bpf_program_load');
    expect(escape.edr.matched_rules).toContain('edr:io_uring_evasion_channel');
    expect(escape.behavioral.predicted_class).toBe('container_runtime_escape');

    const mcp = byId.get('ai_agent_mcp_secret_harvest')!;
    expect(mcp.siem.matched_rules).toContain('siem:mcp_tool_burst_and_secret_access');
    expect(mcp.siem.matched_rules).toContain('siem:k8s_bulk_secret_enumeration');
    expect(mcp.edr.matched_rules).toContain('edr:sensitive_env_harvest');
    expect(mcp.behavioral.predicted_class).toBe('ai_agent_mcp_abuse');

    const scm = byId.get('scm_branch_bypass_supply_chain_push')!;
    expect(scm.siem.matched_rules).toContain('siem:scm_branch_protection_disabled_then_push');
    expect(scm.behavioral.predicted_class).toBe('supply_chain_deploy_abuse');
    expect(scm.attack_stories[0]?.layers_involved.length).toBeGreaterThanOrEqual(2);

    const insider = byId.get('slow_burn_insider_off_hours_exfil')!;
    expect(insider.siem.matched_rules).toContain('siem:mass_storage_object_exfiltration');
    expect(insider.attack_stories[0]?.layers_involved.length).toBeGreaterThanOrEqual(2);
  });

  it('supports filtering by scenarioIds and rejects unknown scenario IDs cleanly', () => {
    const subset = runDetectionReplay({
      scenarioIds: ['sqli_waf_bypass_to_edr_shell', 'ci_bot_benign_hard_negative'],
    });
    expect(subset.total_scenarios).toBe(2);
    expect(subset.attack_scenarios).toBe(1);
    expect(subset.benign_scenarios).toBe(1);
    expect(subset.true_positive_rate).toBe(1);
    expect(subset.false_positive_rate).toBe(0);
    expect(subset.overall_verdict).toBe('pass');

    expect(() => runDetectionReplay({ scenarioIds: ['nonexistent_scenario'] })).toThrow(
      /Unknown purple-team replay scenario/
    );
  });

  it('reports null rates and renders N/A when attack_scenarios or benign_scenarios is zero', () => {
    const attackOnly = runDetectionReplay({
      scenarioIds: ['sqli_waf_bypass_to_edr_shell'],
    });
    expect(attackOnly.attack_scenarios).toBe(1);
    expect(attackOnly.benign_scenarios).toBe(0);
    expect(attackOnly.true_positive_rate).toBe(1);
    expect(attackOnly.false_positive_rate).toBeNull();
    const attackOnlyMd = formatDetectionReplayMarkdown(attackOnly);
    expect(attackOnlyMd).toContain('| True Positive Rate (TPR) | 100.0% (1/1) |');
    expect(attackOnlyMd).toContain('| False Positive Rate (FPR) | N/A (0/0) |');

    const benignOnly = runDetectionReplay({
      scenarioIds: ['ci_bot_benign_hard_negative'],
    });
    expect(benignOnly.attack_scenarios).toBe(0);
    expect(benignOnly.benign_scenarios).toBe(1);
    expect(benignOnly.true_positive_rate).toBeNull();
    expect(benignOnly.false_positive_rate).toBe(0);
    const benignOnlyMd = formatDetectionReplayMarkdown(benignOnly);
    expect(benignOnlyMd).toContain('| True Positive Rate (TPR) | N/A (0/0) |');
    expect(benignOnlyMd).toContain('| False Positive Rate (FPR) | 0.0% (0/1) |');
  });

  it('formats a pure-ASCII Markdown Purple-Team Validation Scorecard with zero secret literals', () => {
    const report = runDetectionReplay();
    const markdown = formatDetectionReplayMarkdown(report);

    expect(markdown).toContain('# Panoptes Purple-Team Detection Replay & Regression Scorecard');
    expect(markdown).toContain('panoptes-behavioral-v2.0.0');
    expect(markdown).toContain('100.0% (8/8)');
    expect(markdown).toContain('0.0% (0/2)');
    expect(markdown).toContain('is_remediation: false');
    expect(markdown).toContain('sqli_waf_bypass_to_edr_shell');
    expect(markdown).toContain('ci_bot_benign_hard_negative');
    expect(markdown).toContain('sre_break_glass_benign_hard_negative');

    for (let i = 0; i < markdown.length; i += 1) {
      const code = markdown.charCodeAt(i);
      expect(code === 0x0a || (code >= 0x20 && code <= 0x7e)).toBe(true);
    }
  });
});
