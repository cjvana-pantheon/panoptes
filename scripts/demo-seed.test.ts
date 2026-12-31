import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { DEMO_ADMIN_EMAIL, resolveDemoSeedConfig, seedDemoDatabase } from './demo-seed.mjs';

const SCRIPT_PATH = resolve(import.meta.dirname, 'demo-seed.mjs');

const SEEDED_TABLES = [
  'accounts',
  'repos',
  'assets',
  'intake_reports',
  'services',
  'service_workspaces',
  'inventory_items',
  'findings',
  'detections',
  'cases',
  'alerts',
  'case_notes',
  'graph_nodes',
  'graph_edges',
  'graph_target_marks',
  'chains',
  'ctem_risk_scores',
  'cloud_accounts',
  'cloud_resources',
  'posture_checks',
  'domains',
  'pqc_crypto_assets',
  'pqc_tls_probes',
  'sbom_snapshots',
  'control_rule_mappings',
  'compliance_sla_rules',
  'compliance_evidence_exports',
  'mitre_coverage_snapshots',
  'threat_model_snapshots',
  'pentest_engagements',
  'pentest_retests',
  'provider_feeds',
  'ciem_snapshots',
  'ciem_access_entries',
  'data_classifications',
  'behavioral_profiles',
  'behavioral_campaigns',
  'behavioral_insights',
  'finding_mitigations',
  'remediation_followups',
  'edr_sensors',
  'edr_events',
  'edr_detections',
  'siem_events',
  'siem_rollups_hourly',
  'siem_iocs',
  'siem_correlation_rules',
] as const;

async function snapshotCounts(db: Sql): Promise<Record<string, number>> {
  const counts: Record<string, number> = {};
  for (const table of SEEDED_TABLES) {
    const [row] = await db<{ n: number }[]>`select count(*)::int as n from ${db(table)}`;
    counts[table] = row?.n ?? 0;
  }
  return counts;
}

describe('Panoptes 1-command live demo mode (scripts/demo-seed.mjs)', () => {
  it('refuses to run unless PANOPTES_DEMO_SEED=true is explicitly set in the process environment', () => {
    expect(() => resolveDemoSeedConfig({})).toThrow(/PANOPTES_DEMO_SEED=true/);
    expect(() => resolveDemoSeedConfig({ PANOPTES_DEMO_SEED: 'false' })).toThrow(
      /PANOPTES_DEMO_SEED=true/
    );
    expect(() => resolveDemoSeedConfig({ PANOPTES_DEMO_SEED: '1' })).toThrow(
      /PANOPTES_DEMO_SEED=true/
    );

    // A .env file containing PANOPTES_DEMO_SEED=true must NEVER bypass the explicit shell guard.
    const tmp = mkdtempSync(join(tmpdir(), 'panoptes-demo-guard-'));
    try {
      writeFileSync(
        join(tmp, '.env'),
        'PANOPTES_DEMO_SEED=true\nPANOPTES_APP_DATABASE_URL=postgresql://panoptes_app:test@127.0.0.1:55432/panoptes\n'
      );
      expect(() => resolveDemoSeedConfig({}, tmp)).toThrow(/PANOPTES_DEMO_SEED=true/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    const cliRefusal = spawnSync(process.execPath, [SCRIPT_PATH], {
      env: { PATH: process.env.PATH },
      encoding: 'utf8',
      timeout: 15_000,
    });
    expect(cliRefusal.status).toBe(1);
    expect(cliRefusal.stderr).toContain('PANOPTES_DEMO_SEED=true');
  });

  it('seeds synthetic Northwind Ledger (acme.example) data across all tables and is idempotent on second run', async () => {
    await withRuntimeTestDb(async (db, _owner, appUrl) => {
      const first = await seedDemoDatabase({
        databaseUrl: appUrl,
        publicUrl: 'http://127.0.0.1:58080',
      });

      expect(first.adminEmail).toBe(DEMO_ADMIN_EMAIL);
      expect(first.signinUrl).toMatch(
        /^http:\/\/127\.0\.0\.1:58080\/signin\?token=pansl_[0-9a-f]{32}$/
      );

      const countsAfterFirst = await snapshotCounts(db);
      for (const table of SEEDED_TABLES) {
        expect(countsAfterFirst[table], `table ${table} should be populated`).toBeGreaterThan(0);
      }

      // Verify all 7 compliance frameworks are represented.
      const frameworks = await db<{ framework: string }[]>`
        select distinct framework from control_rule_mappings order by framework`;
      expect(frameworks.map((f) => f.framework)).toEqual([
        'cis',
        'cnsa2_pqc',
        'iso27001',
        'nist_csf_2',
        'owasp_asvs',
        'owasp_llm',
        'soc2',
      ]);

      // Verify hybrid PQC TLS 1.3 X25519MLKEM768 probe is seeded.
      const pqcProbes = await db<
        {
          hostname: string;
          key_exchange_group: string;
          pqc_hybrid_negotiated: boolean;
        }[]
      >`select hostname, key_exchange_group, pqc_hybrid_negotiated from pqc_tls_probes order by hostname`;
      expect(
        pqcProbes.some(
          (p) =>
            p.hostname === 'api.acme.example' &&
            p.key_exchange_group === 'X25519MLKEM768' &&
            p.pqc_hybrid_negotiated
        )
      ).toBe(true);

      // Verify findings span all 10 engines + cloud/K8s/host posture + PTaaS.
      const rulePrefixes = await db<{ rule_id: string }[]>`
        select rule_id from findings order by rule_id`;
      const allRules = rulePrefixes.map((r) => r.rule_id);
      for (const prefix of [
        'opengrep:',
        'gitleaks:',
        'kingfisher:',
        'trivy_config:',
        'supply:',
        'osv:',
        'zizmor:',
        'actionlint:',
        'nuclei_passive:',
        'pqc:',
        'cspm:',
        'kspm:',
        'host_cis:',
        'pentest:',
      ]) {
        expect(
          allRules.some((id) => id.startsWith(prefix)),
          `expected finding with rule prefix ${prefix}`
        ).toBe(true);
      }

      // Verify Behavioral Intelligence v2 profiles, campaign, and insights with v2 ML columns.
      const behavioralProfiles = await db<
        {
          subject_id: string;
          ml_pattern_class: string;
          model_version: string;
          epistemic_uncertainty: number;
          mahalanobis_distance: number;
          counterfactuals: unknown[];
        }[]
      >`select subject_id, ml_pattern_class, model_version, epistemic_uncertainty, mahalanobis_distance, counterfactuals from behavioral_profiles`;
      expect(behavioralProfiles).toHaveLength(5);
      expect(
        behavioralProfiles.every((p) => p.model_version === 'panoptes-behavioral-v2.0.0')
      ).toBe(true);
      expect(
        behavioralProfiles.some(
          (p) =>
            p.ml_pattern_class === 'waf_evasion_origin_probe' &&
            p.mahalanobis_distance > 10 &&
            p.epistemic_uncertainty > 0 &&
            Array.isArray(p.counterfactuals) &&
            p.counterfactuals.length > 0
        )
      ).toBe(true);
      expect(
        behavioralProfiles.some(
          (p) =>
            p.ml_pattern_class === 'ai_agent_mcp_abuse' &&
            p.mahalanobis_distance > 10 &&
            Array.isArray(p.counterfactuals) &&
            p.counterfactuals.length > 0
        )
      ).toBe(true);

      const behavioralInsights = await db<
        {
          pattern_class: string;
          severity: string;
          status: string;
          campaign_id: string | null;
          model_version: string;
          epistemic_uncertainty: number;
          mahalanobis_distance: number;
          counterfactuals: unknown[];
        }[]
      >`select pattern_class, severity, status, campaign_id, model_version, epistemic_uncertainty, mahalanobis_distance, counterfactuals from behavioral_insights order by anomaly_score desc`;
      expect(behavioralInsights).toHaveLength(5);
      expect(
        behavioralInsights.every((i) => i.model_version === 'panoptes-behavioral-v2.0.0')
      ).toBe(true);
      expect(
        behavioralInsights.every(
          (i) =>
            i.epistemic_uncertainty > 0 &&
            i.mahalanobis_distance > 0 &&
            Array.isArray(i.counterfactuals) &&
            i.counterfactuals.length > 0
        )
      ).toBe(true);
      expect(
        behavioralInsights.some(
          (i) =>
            i.pattern_class === 'privilege_escalation_chain' &&
            i.severity === 'critical' &&
            i.status === 'open'
        )
      ).toBe(true);
      expect(
        behavioralInsights.some(
          (i) =>
            i.pattern_class === 'waf_evasion_origin_probe' &&
            i.severity === 'critical' &&
            i.status === 'open'
        )
      ).toBe(true);
      expect(
        behavioralInsights.some(
          (i) =>
            i.pattern_class === 'ai_agent_mcp_abuse' && i.severity === 'high' && i.status === 'open'
        )
      ).toBe(true);
      expect(
        behavioralInsights.some(
          (i) =>
            i.pattern_class === 'data_exfiltration_staging' &&
            i.severity === 'high' &&
            i.status === 'open' &&
            i.campaign_id !== null
        )
      ).toBe(true);
      expect(
        behavioralInsights.some(
          (i) => i.pattern_class === 'automated_scraping_beaconing' && i.status === 'acknowledged'
        )
      ).toBe(true);

      // Verify Temporary WAF Mitigations (including v2 Fastly & Envoy) and paired Root-Cause Remediation Follow-Ups.
      const mitigations = await db<
        {
          provider: string;
          rule_mode: string;
          rule_name: string;
          deployed_reference: string | null;
          finding_status: string;
        }[]
      >`
        select m.provider, m.rule_mode, m.rule_name, m.deployed_reference, f.status as finding_status
        from finding_mitigations m
        join findings f on f.id = m.finding_id
        order by m.provider`;
      expect(mitigations).toHaveLength(4);
      expect(
        mitigations.some(
          (m) =>
            m.provider === 'cloudflare' &&
            m.rule_mode === 'audit_only' &&
            m.finding_status === 'open' &&
            m.deployed_reference === 'cf-rule-nw-ssrf-001'
        )
      ).toBe(true);
      expect(
        mitigations.some(
          (m) =>
            m.provider === 'aws_waf' && m.rule_mode === 'enforcing' && m.finding_status === 'fixed'
        )
      ).toBe(true);
      expect(
        mitigations.some(
          (m) =>
            m.provider === 'fastly' &&
            m.rule_mode === 'audit_only' &&
            m.deployed_reference === 'fastly-vcl-nw-mcp-003'
        )
      ).toBe(true);
      expect(
        mitigations.some(
          (m) =>
            m.provider === 'envoy' &&
            m.rule_mode === 'audit_only' &&
            m.deployed_reference === 'envoy-filter-nw-status-004'
        )
      ).toBe(true);

      const followups = await db<
        {
          status: string;
          mitigation_id: string | null;
          waf_cleanup_required: boolean;
          waf_retired_at: Date | null;
        }[]
      >`select status, mitigation_id, waf_cleanup_required, waf_retired_at from remediation_followups`;
      expect(followups).toHaveLength(5);
      expect(followups.some((f) => f.status === 'in_progress' && f.mitigation_id !== null)).toBe(
        true
      );
      expect(
        followups.some(
          (f) =>
            f.status === 'verified_fixed' &&
            f.mitigation_id !== null &&
            f.waf_cleanup_required &&
            f.waf_retired_at === null
        )
      ).toBe(true);
      expect(followups.some((f) => f.status === 'open' && f.mitigation_id === null)).toBe(true);

      // Verify eBPF Kernel EDR sensors, node -> sh -> curl 169.254.169.254 lineage, v2 bpf_load/io_uring_setup, and detections.
      const sensors = await db<{ producer: string; hostname: string; status: string }[]>`
        select producer, hostname, status from edr_sensors order by hostname`;
      expect(sensors).toEqual([
        { producer: 'panoptes_ebpf', hostname: 'northwind-api-prod-01', status: 'online' },
        { producer: 'tetragon', hostname: 'northwind-k8s-worker-02', status: 'online' },
      ]);

      const edrEvents = await db<
        { comm: string; pid: number; ppid: number; event_kind: string; dest_ip: string | null }[]
      >`select comm, pid, ppid, event_kind, host(dest_ip) as dest_ip from edr_events order by pid asc`;
      expect(edrEvents.some((e) => e.comm === 'node' && e.pid === 4102)).toBe(true);
      expect(edrEvents.some((e) => e.comm === 'sh' && e.pid === 4218 && e.ppid === 4102)).toBe(
        true
      );
      expect(
        edrEvents.some(
          (e) =>
            e.comm === 'curl' &&
            e.pid === 4219 &&
            e.ppid === 4218 &&
            e.dest_ip === '169.254.169.254'
        )
      ).toBe(true);
      expect(edrEvents.some((e) => e.event_kind === 'bpf_load' && e.pid === 8830)).toBe(true);
      expect(edrEvents.some((e) => e.event_kind === 'io_uring_setup' && e.pid === 4225)).toBe(true);

      const edrDetections = await db<
        { rule_id: string; severity: string; linked_finding_id: string | null }[]
      >`select rule_id, severity, linked_finding_id from edr_detections order by rule_id`;
      expect(edrDetections.map((d) => d.rule_id)).toEqual([
        'edr:cloud_imds_metadata_access',
        'edr:io_uring_evasion_channel',
        'edr:rogue_bpf_program_load',
        'edr:tmp_or_shm_binary_exec',
      ]);
      expect(edrDetections.every((d) => d.linked_finding_id !== null)).toBe(true);

      // Verify High-Volume SIEM events (including live WAF telemetry hits, DNS tunneling, and SCM audit), IOCs, and correlation rules.
      const siemSourceTypes = await db<{ source_type: string }[]>`
        select distinct source_type from siem_events order by source_type`;
      expect(siemSourceTypes.map((r) => r.source_type)).toEqual([
        'cloud_audit',
        'dns_query',
        'k8s_audit',
        'ocsf',
        'scm_audit',
        'waf_http',
      ]);
      const wafRuleHits = await db<{ waf_rule_id: string | null; waf_action: string | null }[]>`
        select waf_rule_id, waf_action from siem_events where waf_rule_id is not null`;
      expect(
        wafRuleHits.some((h) => h.waf_rule_id === 'cf-rule-nw-ssrf-001' && h.waf_action === 'log')
      ).toBe(true);
      expect(
        wafRuleHits.some(
          (h) => h.waf_rule_id === 'panoptes-temp-csrf-webhook-rotate' && h.waf_action === 'block'
        )
      ).toBe(true);

      const siemRules = await db<{ rule_key: string; enabled: boolean; hits_24h: number }[]>`
        select rule_key, enabled, hits_24h from siem_correlation_rules order by rule_key`;
      expect(siemRules).toHaveLength(4);
      expect(siemRules.every((r) => r.enabled && r.hits_24h > 0)).toBe(true);

      // Second run must be 100% idempotent with zero duplicate rows while issuing a fresh link.
      const second = await seedDemoDatabase({
        databaseUrl: appUrl,
        publicUrl: 'http://127.0.0.1:58080',
      });
      expect(second.adminId).toBe(first.adminId);
      expect(second.signinUrl).not.toBe(first.signinUrl);

      const countsAfterSecond = await snapshotCounts(db);
      expect(countsAfterSecond).toEqual(countsAfterFirst);

      // Only one active unused sign-in link remains for demo@northwind.example.
      const activeLinks = await db<{ id: string }[]>`
        select id from signin_links where account_id = ${first.adminId} and used_at is null`;
      expect(activeLinks).toHaveLength(1);

      // Verify direct Node 24 CLI execution (`node scripts/demo-seed.mjs`) succeeds cleanly.
      const cliRun = spawnSync(process.execPath, [SCRIPT_PATH], {
        env: {
          PATH: process.env.PATH,
          PANOPTES_DEMO_SEED: 'true',
          PANOPTES_APP_DATABASE_URL: appUrl,
          PANOPTES_PUBLIC_URL: 'http://127.0.0.1:58080',
        },
        encoding: 'utf8',
        timeout: 20_000,
      });
      expect(cliRun.status, cliRun.stderr).toBe(0);
      expect(cliRun.stdout).toContain('Northwind Ledger (acme.example)');
      expect(cliRun.stdout).toContain('demo@northwind.example');
      expect(cliRun.stdout).toMatch(
        /http:\/\/127\.0\.0\.1:58080\/signin\?token=pansl_[0-9a-f]{32}/
      );

      const countsAfterCli = await snapshotCounts(db);
      expect(countsAfterCli).toEqual(countsAfterFirst);
    });
  });
});
