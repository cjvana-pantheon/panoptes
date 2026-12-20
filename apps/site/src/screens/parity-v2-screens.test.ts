// Comprehensive component render and logic tests for Panoptes Wave 2 Enterprise Parity UI:
// brand emblem & instance name, 4 dedicated screens (/cloud-posture, /pqc, /threat-model, /pentests),
// and upgrades across /repositories, /controls, /models, /providers, /attack-paths, and /ai-posture.
import { COMPLIANCE_FRAMEWORKS, MODEL_PROVIDERS, PROVIDER_NAMES } from '@panoptes/core';
import { ALERT_SINK_KINDS } from '@panoptes/core/parity-v2';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { PanoptesMark, customInstanceTag, resolveInstanceName } from '../brand-mark.js';
import { AppContext, PlaceContext } from '../ui.js';
import { AiPostureScreen } from './ai-posture.js';
import { AlertSinksPanel, SINK_META, deliveryTone } from './alert-sinks-panel.js';
import { AttackPathsScreen } from './attack-paths.js';
import {
  CloudPostureScreen,
  exposureTone,
  postureTone,
  summarizeCloudPostureByProvider,
} from './cloud-posture.js';
import {
  FrameworkCoveragePanel,
  SEVEN_FRAMEWORKS,
  buildAuditEvidenceBundle,
  controlStatusLabel,
  controlStatusTone,
  frameworkReadinessPct,
} from './framework-coverage.js';
import { ModelsScreen, validateProviderKey } from './models.js';
import {
  LLM_PROVIDER_META,
  isCapabilityNotWired,
  validateOllamaEndpoint,
} from './parity-v2-api.js';
import {
  PENTEST_IMPORT_FORMATS,
  PentestsScreen,
  buildLocalAttestation,
  detectPentestReportFormat,
  formatRetestFindingLabel,
  formatSlaCountdown,
  retestFindingSchema,
  retestTone,
} from './pentests.js';
import {
  CNSA2_MILESTONES,
  PqcReadinessScreen,
  buildCbomExportJson,
  pqcStatusLabel,
  pqcStatusTone,
  summarizePqcReadiness,
} from './pqc.js';
import { PROVIDER_SETUP_GUIDE, ProvidersScreen } from './providers.js';
import { RepositoriesScreen, TEN_SCANNER_ENGINES, mergeScannerEngines } from './repositories.js';
import {
  STRIDE_CATEGORIES,
  ThreatModelScreen,
  buildThreatModelMarkdown,
  extractMitreTechniques,
  parseGuardrailChecks,
  parseStrideMatrix,
  parseTabletopScenarios,
} from './threat-model.js';

function makeAppWrapper(role: Account['role'], area: string, node: ReactNode): string {
  const analytics: SiteAnalytics = {
    track: vi.fn(),
    flush: vi.fn(),
  } as unknown as SiteAnalytics;
  const neverPromise = (): Promise<never> => new Promise<never>(() => {});
  const api: ApiClient = {
    call: vi.fn(() => neverPromise()),
    chatgpt: vi.fn(() => neverPromise()),
    session: vi.fn(() => neverPromise()),
    openAccess: vi.fn(() => neverPromise()),
    exchange: vi.fn(() => neverPromise()),
    signOut: vi.fn(() => Promise.resolve()),
    capabilityNames: vi.fn(() => Promise.resolve([])),
  };
  const account: Account = {
    id: '11111111-1111-4111-8111-111111111111',
    email: role === 'admin' ? 'security@example.com' : 'alex@example.test',
    display_name: role === 'admin' ? 'Security Lead' : 'Alex Rivera',
    role,
  };
  return renderToStaticMarkup(
    createElement(
      AppContext.Provider,
      { value: { api, analytics, account, cloudflareAccess: false } },
      createElement(PlaceContext.Provider, { value: area }, node)
    )
  );
}

describe('Panoptes brand sentinel emblem and instance label', () => {
  it('renders the canonical 64x64 chamfered octagon sentinel mark with signal pupil', () => {
    const svg = renderToStaticMarkup(createElement(PanoptesMark, { size: 20, decorative: true }));
    expect(svg).toContain('viewBox="0 0 64 64"');
    expect(svg).toContain('points="19,5 45,5 59,19 59,45 45,59 19,59 5,45 5,19"');
    expect(svg).toContain('fill="var(--signal)"');
    expect(svg).toContain('aria-hidden="true"');
  });

  it('resolves PANOPTES_INSTANCE_NAME cleanly and defaults to Panoptes', () => {
    expect(resolveInstanceName(null, null)).toBe('Panoptes');
    expect(resolveInstanceName('  ', '')).toBe('Panoptes');
    expect(resolveInstanceName('Northwind SecOps', 'Ignored Env')).toBe('Northwind SecOps');
    expect(resolveInstanceName(null, 'Acme Cloud Desk')).toBe('Acme Cloud Desk');
    expect(customInstanceTag('Panoptes')).toBeNull();
    expect(customInstanceTag('panoptes')).toBeNull();
    expect(customInstanceTag('Northwind SecOps')).toBe('Northwind SecOps');
  });
});

describe('Cloud & K8s posture screen (/cloud-posture)', () => {
  it('computes honest provider scores and keeps unexecuted checks as not_run', () => {
    const accounts = [
      {
        id: 'acct-aws',
        provider: 'aws' as const,
        account_key: 'acme-prod-aws',
        display_name: { untrusted: true as const, text: 'Acme Cloud AWS' },
        environment: 'production' as const,
        enabled: true,
        last_scanned_at: '2026-12-19T12:00:00Z',
        last_status: 'ok' as const,
      },
    ];
    const checks = [
      {
        id: 'chk-1',
        cloud_account_id: 'acct-aws',
        cloud_resource_id: null,
        repo_id: null,
        engine: 'cspm' as const,
        check_id: 'cspm:aws:s3_public',
        title: { untrusted: true as const, text: 'Public S3 bucket' },
        severity: 'high' as const,
        status: 'fail' as const,
        finding_id: null,
        remediation: null,
        checked_at: '2026-12-19T12:00:00Z',
      },
      {
        id: 'chk-2',
        cloud_account_id: 'acct-aws',
        cloud_resource_id: null,
        repo_id: null,
        engine: 'cspm' as const,
        check_id: 'cspm:aws:imdsv2',
        title: { untrusted: true as const, text: 'IMDSv2 enforced' },
        severity: 'medium' as const,
        status: 'pass' as const,
        finding_id: null,
        remediation: null,
        checked_at: '2026-12-19T12:00:00Z',
      },
    ];
    const summaries = summarizeCloudPostureByProvider(accounts, checks);
    const aws = summaries.find((s) => s.provider === 'aws');
    const gcp = summaries.find((s) => s.provider === 'gcp');
    expect(aws).toMatchObject({ passed: 1, failed: 1, scorePct: 50, status: 'fail' });
    expect(gcp).toMatchObject({ passed: 0, failed: 0, scorePct: null, status: 'not_run' });
    expect(postureTone('not_run')).toBe('neutral');
    expect(postureTone('pass')).toBe('go');
    expect(postureTone('fail')).toBe('stop');
    expect(exposureTone('public')).toBe('stop');
    expect(exposureTone('private')).toBe('go');
  });

  it('renders cleanly for admin and hides admin mutation actions for read-only members', () => {
    const adminHtml = makeAppWrapper('admin', 'Inventory', createElement(CloudPostureScreen));
    expect(adminHtml).toContain('<h1>Cloud &amp; K8s posture</h1>');
    expect(adminHtml).toContain('AWS CSPM');
    expect(adminHtml).toContain('Kubernetes KSPM');
    expect(adminHtml).toContain('Authorized Host CIS');
    expect(adminHtml).toContain('Not run');
    expect(adminHtml).toContain('Run posture scan');
    expect(adminHtml).toContain('ph-no-capture');

    const memberHtml = makeAppWrapper('member', 'Inventory', createElement(CloudPostureScreen));
    expect(memberHtml).toContain('<h1>Cloud &amp; K8s posture</h1>');
    expect(memberHtml).not.toContain('Run posture scan');
    expect(memberHtml).not.toContain('Add target');
  });
});

describe('PQC Readiness screen (/pqc)', () => {
  it('summarizes CBOM and live TLS 1.3 X25519MLKEM768 probes honestly and exports CycloneDX CBOM', () => {
    expect(CNSA2_MILESTONES).toHaveLength(4);
    const assets = [
      {
        id: 'pqc-1',
        repo_id: null,
        repo: 'demo/api-service',
        branch: 'main',
        source_path: { untrusted: true as const, text: 'src/jwt.ts' },
        line_number: 18,
        asset_type: 'jwt' as const,
        algorithm: { untrusted: true as const, text: 'RS256' },
        key_size_bits: 2048,
        primitive: 'signature' as const,
        pqc_status: 'vulnerable_2030' as const,
        cnsa2_target: { untrusted: true as const, text: 'ML-DSA-65 / hybrid' },
        rule_id: 'pqc:jwt-rs256',
        finding_id: null,
        observed_at: '2026-12-19T12:00:00Z',
      },
      {
        id: 'pqc-2',
        repo_id: null,
        repo: 'demo/api-service',
        branch: 'main',
        source_path: { untrusted: true as const, text: 'src/cipher.ts' },
        line_number: 42,
        asset_type: 'algorithm' as const,
        algorithm: { untrusted: true as const, text: 'AES-256-GCM' },
        key_size_bits: 256,
        primitive: 'symmetric' as const,
        pqc_status: 'quantum_safe' as const,
        cnsa2_target: { untrusted: true as const, text: 'Compliant' },
        rule_id: null,
        finding_id: null,
        observed_at: '2026-12-19T12:00:00Z',
      },
    ];
    const probes = [
      {
        id: 'tls-1',
        domain_id: null,
        hostname: { untrusted: true as const, text: 'api.example.com' },
        port: 443,
        tls_version: { untrusted: true as const, text: 'TLSv1.3' },
        cipher_suite: { untrusted: true as const, text: 'TLS_AES_256_GCM_SHA384' },
        key_exchange_group: { untrusted: true as const, text: 'X25519MLKEM768' },
        key_exchange_code: 0x11ec,
        pqc_hybrid_negotiated: true,
        cert_sig_alg: { untrusted: true as const, text: 'ecdsa-with-SHA384' },
        cert_key_alg: { untrusted: true as const, text: 'EC' },
        cert_key_bits: 384,
        cnsa2_verdict: 'hybrid_ready' as const,
        error: null,
        probed_at: '2026-12-19T12:00:00Z',
      },
    ];
    expect(summarizePqcReadiness([], [])).toMatchObject({
      totalAssets: 0,
      readinessPct: null,
      tlsTotal: 0,
    });
    expect(summarizePqcReadiness(assets, probes)).toMatchObject({
      totalAssets: 2,
      safeOrHybrid: 1,
      vulnerable2030: 1,
      readinessPct: 50,
      tlsTotal: 1,
      tlsHybridPassing: 1,
    });
    expect(pqcStatusTone('quantum_safe')).toBe('go');
    expect(pqcStatusTone('vulnerable_2030')).toBe('warn');
    expect(pqcStatusTone('deprecated_now')).toBe('stop');
    expect(pqcStatusLabel('hybrid_ready')).toBe('Hybrid ready');

    const cbom = JSON.parse(buildCbomExportJson(assets, probes)) as {
      bomFormat: string;
      specVersion: string;
      cryptoAssets: unknown[];
      tlsProbes: unknown[];
    };
    expect(cbom.bomFormat).toBe('CycloneDX');
    expect(cbom.specVersion).toBe('1.7');
    expect(cbom.cryptoAssets).toHaveLength(2);
    expect(cbom.tlsProbes).toHaveLength(1);
  });

  it('renders /pqc screen with CNSA 2.0 milestones and honest Not run state', () => {
    const html = makeAppWrapper('admin', 'Posture', createElement(PqcReadinessScreen));
    expect(html).toContain('<h1>PQC readiness</h1>');
    expect(html).toContain('CNSA 2.0');
    expect(html).toContain('2027-01-01');
    expect(html).toContain('2031-12-31');
    expect(html).toContain('Not run');
    expect(html).toContain('Run PQC scan');
  });
});

describe('MITRE & Threat Model screen (/threat-model)', () => {
  it('parses MITRE matrix, 6-category STRIDE brief, tabletop scenarios, and LLM/MCP guardrails', () => {
    const techniques = extractMitreTechniques({
      framework_version: 'enterprise-v16',
      covered_techniques: 1,
      partial_techniques: 0,
      blind_spot_techniques: 1,
      techniques: [],
      matrix: {
        untrusted: true,
        text: JSON.stringify({
          techniques: [
            {
              id: 'T1528',
              name: 'Steal Application Access Token',
              tactic: 'Credential Access',
              status: 'covered',
              rules: ['share_token_probing'],
              active_rules: ['share_token_probing'],
              telemetry_sources: ['monitor-production'],
            },
            {
              id: 'T1059',
              name: 'Command and Scripting Interpreter',
              tactic: 'Execution',
              status: 'blind_spot',
              rules: [],
              active_rules: [],
              telemetry_sources: [],
              recommendation: 'Enable host CIS and runtime exec audit telemetry.',
            },
          ],
        }),
      },
      created_at: '2026-12-19T12:00:00Z',
    });
    expect(techniques).toHaveLength(2);
    expect(techniques[1]?.status).toBe('blind_spot');

    const snapshot = {
      id: 'tm-1',
      scope_kind: 'service' as const,
      scope_key: 'demo-api',
      generator: 'deterministic' as const,
      model_call_id: null,
      stride_matrix: {
        untrusted: true as const,
        text: JSON.stringify({
          Spoofing: {
            threats: ['Forged webhook signature'],
            mitigations: ['HMAC-SHA256 verification'],
            gaps: ['Rotate signing secret quarterly'],
          },
        }),
      },
      tabletop_scenarios: {
        untrusted: true as const,
        text: JSON.stringify([
          {
            title: 'Verify share token probing alert',
            hypothesis: 'Repeated invalid share token lookups trigger detection',
            detection_check: 'detections.replay share_token_probing',
            expected_alert: 'Medium alert in Detection -> Alerts',
            hardening_action: 'Confirm rate limits on edge proxy',
          },
        ]),
      },
      llm_mcp_audit: {
        untrusted: true as const,
        text: JSON.stringify({
          checks: [
            {
              id: 'LLM01',
              framework: 'owasp_llm',
              title: 'Prompt injection delimiters',
              status: 'pass',
              evidence: 'untrusted() enforced across prompts',
            },
          ],
        }),
      },
      evidence_hash: 'a'.repeat(64),
      created_at: '2026-12-19T12:00:00Z',
    };
    const stride = parseStrideMatrix(snapshot);
    expect(stride).toHaveLength(STRIDE_CATEGORIES.length);
    expect(stride[0]?.threats).toEqual(['Forged webhook signature']);
    expect(parseTabletopScenarios(snapshot)).toHaveLength(1);
    expect(parseGuardrailChecks(null, snapshot)).toHaveLength(1);

    const md = buildThreatModelMarkdown(snapshot);
    expect(md).toContain('Panoptes Defensive Threat Model Brief');
    expect(md).toContain('Zero offensive exploit payloads');
    expect(md).toContain('Verify share token probing alert');
  });

  it('renders /threat-model with defensive-only notice and interactive view tabs', () => {
    const html = makeAppWrapper('admin', 'Detection', createElement(ThreatModelScreen));
    expect(html).toContain('<h1>MITRE &amp; threat model</h1>');
    expect(html).toContain('zero offensive exploit payloads');
    expect(html).toContain('MITRE ATT&amp;CK matrix');
    expect(html).toContain('CTEM blast-radius');
    expect(html).toContain('STRIDE &amp; tabletop');
    expect(html).toContain('OWASP LLM &amp; MCP guardrails');
  });
});

describe('PTaaS Pentests & Retests screen (/pentests)', () => {
  it('detects all 7 multi-format pentest reports and computes SLA countdowns + SHA-256 attestation', async () => {
    expect(PENTEST_IMPORT_FORMATS).toEqual([
      'sarif',
      'burp',
      'zap',
      'nuclei',
      'trivy',
      'csv',
      'markdown',
    ]);
    expect(detectPentestReportFormat('{"runs": []}')).toBe('sarif');
    expect(detectPentestReportFormat('{"issues": []}')).toBe('burp');
    expect(
      detectPentestReportFormat('<issues><issue><serialNumber>1</serialNumber></issue></issues>')
    ).toBe('burp');
    expect(detectPentestReportFormat('{"site": []}')).toBe('zap');
    expect(detectPentestReportFormat('{"template-id": "http-missing-headers"}')).toBe('nuclei');
    expect(detectPentestReportFormat('{"Results": []}')).toBe('trivy');
    expect(detectPentestReportFormat('title,severity,asset\nSQLi,high,demo/api')).toBe('csv');
    expect(detectPentestReportFormat('### [HIGH] Missing HSTS header\nDetail')).toBe('markdown');

    const now = Date.parse('2026-12-19T12:00:00Z');
    expect(formatSlaCountdown('2026-12-18T10:00:00Z', true, now)).toMatchObject({
      tone: 'stop',
    });
    expect(formatSlaCountdown('2026-12-19T20:00:00Z', false, now)).toMatchObject({
      tone: 'warn',
    });
    expect(formatSlaCountdown('2026-12-25T12:00:00Z', false, now)).toMatchObject({
      tone: 'go',
    });
    expect(formatSlaCountdown(null, false, now)).toEqual({ label: 'No SLA', tone: 'neutral' });
    expect(retestTone('verified_fixed')).toBe('go');
    expect(retestTone('still_vulnerable')).toBe('stop');

    const attestation = await buildLocalAttestation(
      {
        id: 'eng-1',
        title: { untrusted: true, text: 'Northwind Q4 Gray-Box Audit' },
        vendor_or_team: { untrusted: true, text: 'Northwind Security' },
        methodology: 'gray_box',
        scope_summary: { untrusted: true, text: 'demo/api-service and api.example.com' },
        target_repos: [{ untrusted: true, text: 'demo/api-service' }],
        target_domains: [{ untrusted: true, text: 'api.example.com' }],
        status: 'retesting',
        started_at: null,
        ended_at: null,
        report_digest_sha256: null,
        open_findings: 1,
        overdue_findings: 0,
        verified_findings: 4,
        created_at: '2026-12-19T12:00:00Z',
      },
      [],
      'markdown'
    );
    expect(attestation.content).toContain('Northwind Q4 Gray-Box Audit');
    expect(attestation.digest).toMatch(/^[0-9a-f]{64}$/);
  });

  it('renders /pentests screen with safe proof-of-fix retest guardrails', () => {
    const html = makeAppWrapper('admin', 'Code', createElement(PentestsScreen));
    expect(html).toContain('<h1>Pentests &amp; retests</h1>');
    expect(html).toContain('Import report');
    expect(html).toContain('New engagement');
    expect(html).toContain('Proof-of-fix retests');
  });

  it('parses findings.search rows and formats accessible retest finding labels', () => {
    const parsed = retestFindingSchema.parse({
      id: '12345678-1111-4111-8111-111111111111',
      title: { untrusted: true, text: 'Unparameterized billing query' },
      severity: 'critical',
      extra_field_ignored: true,
    });
    expect(formatRetestFindingLabel(parsed)).toBe(
      '[critical] Unparameterized billing query (12345678)'
    );
    expect(
      formatRetestFindingLabel({
        ...parsed,
        title: { untrusted: true, text: '   ' },
      })
    ).toBe('[critical] Untitled finding (12345678)');
  });
});

describe('Upgraded screens: 10 scanner engines, 7 frameworks, 5 LLMs, 16 feeds & 6 alert sinks', () => {
  it('surfaces all 10 pinned scanner engines and never marks disabled engines as pass', () => {
    expect(TEN_SCANNER_ENGINES).toHaveLength(10);
    const merged = mergeScannerEngines([
      {
        engine: 'opengrep',
        enabled: true,
        status: 'pass',
        version: '2.2.0',
        license: 'LGPL-2.1',
        last_run_at: '2026-12-19T12:00:00Z',
        note: null,
      },
      {
        engine: 'nuclei_passive',
        enabled: false,
        status: 'pass',
        version: '3.11.1',
        license: 'MIT',
        last_run_at: null,
        note: null,
      },
    ]);
    expect(merged).toHaveLength(10);
    expect(merged.find((e) => e.engine === 'opengrep')?.status).toBe('pass');
    // Disabled engine MUST stay not_run even if server sent a stale pass value.
    expect(merged.find((e) => e.engine === 'nuclei_passive')?.status).toBe('not_run');

    const repoHtml = makeAppWrapper('admin', 'Inventory', createElement(RepositoriesScreen));
    expect(repoHtml).toContain('Scanner engines (10)');
    expect(repoHtml).toContain('SBOM &amp; CBOM');
  });

  it('surfaces all 7 compliance frameworks with SHA-256 audit evidence bundles', async () => {
    expect(SEVEN_FRAMEWORKS.map(([id]) => id)).toEqual(COMPLIANCE_FRAMEWORKS);
    expect(SEVEN_FRAMEWORKS).toHaveLength(7);
    expect(controlStatusLabel('unverified')).toBe('Not run');
    expect(controlStatusTone('unverified')).toBe('neutral');
    expect(
      frameworkReadinessPct({
        framework: 'cnsa2_pqc',
        total_controls: 6,
        passing_controls: 0,
        failing_controls: 0,
        warn_controls: 0,
        unverified_controls: 6,
        open_findings: 0,
        sla_breaches: 0,
        readiness_pct: null,
        controls: [],
      })
    ).toBeNull();

    const bundle = await buildAuditEvidenceBundle('cnsa2_pqc', null, [], 'markdown');
    expect(bundle.content).toContain('CNSA 2.0 PQC');
    expect(bundle.content).toContain('Not run');
    expect(bundle.digest).toMatch(/^[0-9a-f]{64}$/);

    const fwHtml = makeAppWrapper('admin', 'Posture', createElement(FrameworkCoveragePanel));
    for (const [, title] of SEVEN_FRAMEWORKS) {
      expect(fwHtml).toContain(title);
    }
    expect(fwHtml).toContain('Export bundle (MD)');
    expect(fwHtml).toContain('Export bundle (JSON)');
    expect(fwHtml).toContain('Remediation &amp; retest SLA rules');
  });

  it('validates all 5 LLM providers and custom Ollama endpoints safely', () => {
    expect(Object.keys(LLM_PROVIDER_META)).toEqual([...MODEL_PROVIDERS]);
    expect(validateProviderKey('openrouter', 'sk-or-v1-' + 'a'.repeat(32)).ok).toBe(true);
    expect(validateProviderKey('openrouter', 'bad').ok).toBe(false);
    expect(validateProviderKey('anthropic', 'sk-ant-' + 'a'.repeat(32)).ok).toBe(true);
    expect(validateProviderKey('openai', 'sk-proj-' + 'a'.repeat(32)).ok).toBe(true);
    expect(validateProviderKey('gemini', 'AIza' + 'A'.repeat(35)).ok).toBe(true);
    expect(validateProviderKey('ollama', '').ok).toBe(true);

    expect(validateOllamaEndpoint('http://127.0.0.1:11434').ok).toBe(true);
    expect(validateOllamaEndpoint('http://192.168.1.25:11434').ok).toBe(true);
    expect(validateOllamaEndpoint('https://ollama.example.com').ok).toBe(true);
    expect(validateOllamaEndpoint('http://ollama.example.com').ok).toBe(false);
    expect(validateOllamaEndpoint('http://user:pass@127.0.0.1:11434').ok).toBe(false);

    const modelsHtml = makeAppWrapper('admin', 'Settings', createElement(ModelsScreen));
    expect(modelsHtml).toContain('<h1>Models &amp; budget</h1>');
  });

  it('covers all 16 read-only provider feeds and all 6 encrypted alert & ticketing sinks', () => {
    expect(Object.keys(PROVIDER_SETUP_GUIDE).sort()).toEqual([...PROVIDER_NAMES].sort());
    expect(PROVIDER_NAMES).toHaveLength(16);
    expect(Object.keys(SINK_META)).toEqual([...ALERT_SINK_KINDS]);
    expect(ALERT_SINK_KINDS).toHaveLength(6);
    expect(deliveryTone('sent')).toBe('go');
    expect(deliveryTone('failed')).toBe('stop');
    expect(deliveryTone('rate_limited')).toBe('warn');
    expect(isCapabilityNotWired('not_found')).toBe(true);
    expect(isCapabilityNotWired('internal')).toBe(false);

    const sinksHtml = makeAppWrapper('admin', 'Settings', createElement(AlertSinksPanel));
    for (const kind of ALERT_SINK_KINDS) {
      expect(sinksHtml).toContain(SINK_META[kind].name);
    }
    expect(sinksHtml).toContain('Add sink');

    const providersHtml = makeAppWrapper('member', 'Settings', createElement(ProvidersScreen));
    expect(providersHtml).toContain('<h1>Integrations</h1>');
    expect(providersHtml).toContain('Alert &amp; ticketing sinks');
    expect(providersHtml).not.toContain('Add sink');
  });

  it('renders upgraded Attack paths and AI posture screens cleanly', () => {
    const apHtml = makeAppWrapper('admin', 'Inventory', createElement(AttackPathsScreen));
    expect(apHtml).toContain('<h1>Attack paths</h1>');
    expect(apHtml).toContain('Crown-jewel paths');
    expect(apHtml).toContain('MITRE &amp; CTEM hub');

    const aiHtml = makeAppWrapper('admin', 'Posture', createElement(AiPostureScreen));
    expect(aiHtml).toContain('<h1>AI posture</h1>');
    expect(aiHtml).toContain('OWASP LLM Top 10 &amp; MCP guardrail scorecard');
    expect(aiHtml).toContain('Run guardrail audit');
  });
});
