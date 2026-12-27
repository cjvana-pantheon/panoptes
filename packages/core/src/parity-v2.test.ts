import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  ALERT_SINK_DELIVERY_STATUSES,
  ALERT_SINK_KINDS,
  ASSET_KINDS,
  CLOUD_POSTURE_PROVIDERS,
  COMPLIANCE_FRAMEWORKS,
  EVENT_ACTIONS,
  FINDING_SOURCES,
  INTAKE_FORMATS,
  MODEL_PROVIDERS,
  PROVIDER_NAMES,
  SCANNER_ENGINES,
  TABLE_RECORDS,
  alertSinkDeliveryFromRow,
  alertSinkFromRow,
  alertSinkSecretFromRow,
  cloudAccountFromRow,
  cloudResourceFromRow,
  complianceEvidenceExportFromRow,
  complianceSlaRuleFromRow,
  ctemRiskScoreFromRow,
  mitreCoverageSnapshotFromRow,
  parityV2Records,
  pentestEngagementFromRow,
  pentestRetestFromRow,
  postureCheckFromRow,
  pqcCryptoAssetFromRow,
  pqcTlsProbeFromRow,
  sbomSnapshotFromRow,
  threatModelSnapshotFromRow,
} from './index.js';

const NOW = new Date('2026-12-19T12:00:00.000Z');
const SHA = 'a'.repeat(64);

describe('Wave 2 enterprise parity contracts', () => {
  it('registers all 16 Wave 2 tables in TABLE_RECORDS and exports extended closed vocabularies', () => {
    expect(Object.keys(parityV2Records).sort()).toEqual([
      'alert_sink_deliveries',
      'alert_sink_secrets',
      'alert_sinks',
      'cloud_accounts',
      'cloud_resources',
      'compliance_evidence_exports',
      'compliance_sla_rules',
      'ctem_risk_scores',
      'mitre_coverage_snapshots',
      'pentest_engagements',
      'pentest_retests',
      'posture_checks',
      'pqc_crypto_assets',
      'pqc_tls_probes',
      'sbom_snapshots',
      'threat_model_snapshots',
    ]);
    for (const table of Object.keys(parityV2Records)) {
      expect(TABLE_RECORDS).toHaveProperty(table);
    }
    expect(MODEL_PROVIDERS).toEqual([
      'openrouter',
      'anthropic',
      'openai',
      'gemini',
      'ollama',
      'llamacpp',
      'litellm',
    ]);
    expect(COMPLIANCE_FRAMEWORKS).toEqual([
      'soc2',
      'iso27001',
      'nist_csf_2',
      'cis',
      'owasp_asvs',
      'owasp_llm',
      'cnsa2_pqc',
    ]);
    expect(FINDING_SOURCES).toContain('pentest');
    expect(FINDING_SOURCES).toContain('pqc');
    expect(FINDING_SOURCES).toContain('cloud_posture');
    expect(ASSET_KINDS).toContain('k8s_cluster');
    expect(ASSET_KINDS).toContain('mcp_server');
    expect(EVENT_ACTIONS).toContain('cloud_config_changed');
    expect(EVENT_ACTIONS).toContain('secret_rotated');
    expect(PROVIDER_NAMES).toContain('aws');
    expect(PROVIDER_NAMES).toContain('datadog');
    expect(INTAKE_FORMATS).toContain('burp');
    expect(INTAKE_FORMATS).toContain('markdown');
    expect(SCANNER_ENGINES).toContain('kingfisher');
    expect(SCANNER_ENGINES).toContain('nuclei_passive');
    expect(CLOUD_POSTURE_PROVIDERS).toContain('kubernetes');
    expect(ALERT_SINK_KINDS).toContain('pagerduty');
    expect(ALERT_SINK_DELIVERY_STATUSES).toContain('rate_limited');
  });

  it('parses, taints untrusted fields, converts numeric scores, and strips extra columns for every Wave 2 record', () => {
    const id = randomUUID();
    const acct = cloudAccountFromRow({
      id,
      provider: 'aws',
      account_key: 'aws:prod',
      display_name: 'Acme Cloud Prod',
      environment: 'production',
      scope_config: { regions: ['us-east-1'] },
      ingest_token_ids: [id],
      exclude_path_globs: ['/opt/app/*'],
      collection_sections: { instances: { status: 'error', error: 'not_permitted', items: 0 } },
      collected_labels: {},
      resources_snapshot_id: null,
      resources_snapshot_at: null,
      bindings_snapshot_id: null,
      bindings_snapshot_at: null,
      enabled: true,
      last_scanned_at: null,
      last_status: 'not_run',
      created_by: null,
      created_at: NOW,
      updated_at: NOW,
      extra: 'drop-me',
    });
    expect(acct.display_name).toEqual({ untrusted: true, text: 'Acme Cloud Prod' });
    expect(acct.scope_config.untrusted).toBe(true);
    expect(acct).not.toHaveProperty('extra');

    const res = cloudResourceFromRow({
      id,
      cloud_account_id: id,
      asset_id: null,
      provider: 'kubernetes',
      resource_kind: 'k8s_workload',
      resource_uid: 'default/deploy/api',
      name: 'api',
      region: 'us-east-1',
      exposure: 'public',
      crown_jewel: true,
      tags: { env: 'prod' },
      posture_attrs: { privileged: false },
      first_seen_at: NOW,
      last_seen_at: NOW,
    });
    expect(res.resource_uid.untrusted).toBe(true);
    expect(res.region).toEqual({ untrusted: true, text: 'us-east-1' });

    const check = postureCheckFromRow({
      id,
      cloud_account_id: id,
      cloud_resource_id: id,
      repo_id: null,
      engine: 'cspm',
      check_id: 'cspm:aws:s3-public',
      title: 'Public bucket detected',
      severity: 'high',
      status: 'fail',
      finding_id: null,
      evidence: { bucket: 'acme-public' },
      checked_at: NOW,
    });
    expect(check.title.untrusted).toBe(true);
    expect(check.evidence.untrusted).toBe(true);

    const sbom = sbomSnapshotFromRow({
      id,
      repo_id: id,
      branch: 'main',
      commit_sha: 'b'.repeat(40),
      image_ref: 'ghcr.io/example/api:1.0.0',
      format: 'cyclonedx_1_7',
      generator: 'syft',
      generator_version: '1.58.0',
      digest_sha256: SHA,
      component_count: 42,
      license_summary: { MIT: 42 },
      vuln_summary: { high: 1 },
      document: { bomFormat: 'CycloneDX' },
      created_at: NOW,
    });
    expect(sbom.document.untrusted).toBe(true);
    expect(sbom.image_ref?.untrusted).toBe(true);

    const pqcAsset = pqcCryptoAssetFromRow({
      id,
      repo_id: id,
      branch: 'main',
      source_path: 'src/auth/jwt.ts',
      line_number: 18,
      asset_type: 'algorithm',
      algorithm: 'RS256',
      key_size_bits: 2048,
      primitive: 'signature',
      pqc_status: 'vulnerable_2030',
      cnsa2_target: 'ML-DSA-87',
      rule_id: 'pqc:rsa-jwt',
      finding_id: null,
      observed_at: NOW,
    });
    expect(pqcAsset.algorithm).toEqual({ untrusted: true, text: 'RS256' });

    const tlsProbe = pqcTlsProbeFromRow({
      id,
      domain_id: id,
      hostname: 'api.example.com',
      port: 443,
      tls_version: 'TLSv1.3',
      cipher_suite: 'TLS_AES_256_GCM_SHA384',
      key_exchange_group: 'X25519MLKEM768',
      key_exchange_code: 0x11ec,
      pqc_hybrid_negotiated: true,
      cert_sig_alg: 'ecdsa-with-SHA384',
      cert_key_alg: 'EC',
      cert_key_bits: 384,
      cnsa2_verdict: 'hybrid_ready',
      error: null,
      probed_at: NOW,
    });
    expect(tlsProbe.key_exchange_group).toEqual({ untrusted: true, text: 'X25519MLKEM768' });

    const sla = complianceSlaRuleFromRow({
      id,
      framework: 'soc2',
      severity: 'critical',
      remediate_within_hours: 72,
      retest_within_hours: 24,
      escalate_at_pct: 80,
      updated_by: null,
      updated_at: NOW,
    });
    expect(sla.remediate_within_hours).toBe(72);

    const exp = complianceEvidenceExportFromRow({
      id,
      framework: 'all',
      format: 'oscal_summary',
      digest_sha256: SHA,
      summary: { total: 7 },
      created_by: null,
      created_at: NOW,
    });
    expect(exp.summary.untrusted).toBe(true);

    const engagement = pentestEngagementFromRow({
      id,
      title: 'Q4 Cloud Audit',
      vendor_or_team: 'Northwind Security Team',
      methodology: 'gray_box',
      scope_summary: 'API and cloud IAM review',
      target_repos: ['demo/api-service'],
      target_domains: ['api.example.com'],
      status: 'remediation',
      started_at: NOW,
      ended_at: null,
      report_digest_sha256: SHA,
      intake_report_id: null,
      created_by: null,
      created_at: NOW,
      updated_at: NOW,
    });
    expect(engagement.target_repos[0]).toEqual({ untrusted: true, text: 'demo/api-service' });

    const retest = pentestRetestFromRow({
      id,
      engagement_id: id,
      finding_id: id,
      verification_mode: 'static_scan',
      scan_job_id: null,
      status: 'verified_fixed',
      requested_by: null,
      verified_by: null,
      evidence_summary: 'Rule no longer matches HEAD',
      evidence_digest_sha256: SHA,
      requested_at: NOW,
      completed_at: NOW,
    });
    expect(retest.evidence_summary?.untrusted).toBe(true);

    // Postgres returns numeric(5,2) / numeric(4,2) as decimal strings; fromRow normalizes to numbers.
    const ctem = ctemRiskScoreFromRow({
      finding_id: id,
      composite_score: '87.50',
      blast_radius_nodes: 12,
      reachable_crown_jewels: 2,
      crown_jewel_weight: '1.75',
      exposure_multiplier: '1.50',
      sla_due_at: NOW,
      sla_breached: false,
      factors: { kev: true },
      computed_at: NOW,
    });
    expect(ctem.composite_score).toBe(87.5);
    expect(ctem.crown_jewel_weight).toBe(1.75);
    expect(ctem.exposure_multiplier).toBe(1.5);
    expect(ctem.factors.untrusted).toBe(true);

    const threatModel = threatModelSnapshotFromRow({
      id,
      scope_kind: 'workspace',
      scope_key: 'workspace:default',
      generator: 'deterministic',
      model_call_id: null,
      stride_matrix: { spoofing: [] },
      tabletop_scenarios: [{ title: 'IAM escalation drill' }],
      llm_mcp_audit: { passed: 6 },
      evidence_hash: SHA,
      created_by: null,
      created_at: NOW,
    });
    expect(threatModel.tabletop_scenarios.untrusted).toBe(true);

    const mitre = mitreCoverageSnapshotFromRow({
      id,
      framework_version: 'enterprise-v16',
      covered_techniques: 14,
      partial_techniques: 4,
      blind_spot_techniques: 3,
      matrix: { TA0001: [] },
      created_at: NOW,
    });
    expect(mitre.matrix.untrusted).toBe(true);

    const sink = alertSinkFromRow({
      id,
      kind: 'slack',
      name: 'SecOps Channel',
      enabled: true,
      min_severity: 'high',
      topics: ['finding', 'alert'],
      target_config: { channel: '#secops' },
      last_delivery_at: null,
      last_error: null,
      created_by: null,
      created_at: NOW,
      updated_at: NOW,
    });
    expect(sink.name).toEqual({ untrusted: true, text: 'SecOps Channel' });

    const secret = alertSinkSecretFromRow({
      sink_id: id,
      key_version: 1,
      iv: new Uint8Array(12),
      ciphertext: new Uint8Array(32),
      auth_tag: new Uint8Array(16),
      secret_masked: 'xoxb-...1234',
      secret_fingerprint: SHA,
      updated_at: NOW,
      updated_by: null,
    });
    expect(secret.key_version).toBe(1);

    const delivery = alertSinkDeliveryFromRow({
      id,
      sink_id: id,
      notice_id: null,
      subject_kind: 'finding',
      subject_id: id,
      dedup_key: 'panoptes:finding:1',
      status: 'sent',
      http_status: 200,
      external_ref: 'LIN-42',
      attempts: 1,
      error_class: null,
      delivered_at: NOW,
    });
    expect(delivery.external_ref).toEqual({ untrusted: true, text: 'LIN-42' });
  });
});
