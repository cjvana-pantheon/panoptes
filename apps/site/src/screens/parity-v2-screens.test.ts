// Comprehensive component render and logic tests for Panoptes Wave 2 Enterprise Parity UI:
// brand emblem & instance name, 4 dedicated screens (/cloud-posture, /pqc, /threat-model, /pentests),
// and upgrades across /repositories, /controls, /models, /providers, /attack-paths, and /ai-posture.
import { COMPLIANCE_FRAMEWORKS, MODEL_PROVIDERS, PROVIDER_NAMES } from '@panoptes/core';
import { ALERT_SINK_KINDS } from '@panoptes/core/parity-v2';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import { type Account, type ApiClient, ApiError } from '../api.js';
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
  NOT_AUDIT_ATTESTATION_HEADING,
  SEVEN_FRAMEWORKS,
  buildAuditEvidenceBundle,
  controlStatusLabel,
  controlStatusTone,
  exportEvidenceBundle,
  frameworkCoverageTone,
  frameworkReadinessPct,
  validateDrillRecordInput,
} from './framework-coverage.js';
import { WorkflowScreen, groupTicketsByDuplicate } from './workflow.js';
import { ModelsScreen, validateProviderKey } from './models.js';
import {
  LLM_PROVIDER_META,
  MAX_LISTED_ROWS,
  complianceScorecardFrameworkSchema,
  isCapabilityNotWired,
  validateLiteLlmEndpoint,
  validateLlamaCppEndpoint,
  validateOllamaEndpoint,
} from './parity-v2-api.js';
import {
  PENTEST_IMPORT_FORMATS,
  PentestsScreen,
  buildLocalAttestation,
  detectPentestReportFormat,
  extractPentestReportPayload,
  formatRetestFindingLabel,
  formatSlaCountdown,
  retestFindingSchema,
  retestTone,
} from './pentests.js';
import {
  CNSA2_MILESTONES,
  PqcReadinessScreen,
  buildCbomExportJson,
  buildPqcSummaryMarkdown,
  classifyAssetHndl,
  hndlUrgencyLabel,
  hndlUrgencyTone,
  loadPqcInventory,
  loadPqcProbes,
  pqcPartialNote,
  pqcStatusLabel,
  pqcStatusTone,
  summarizePqcReadiness,
} from './pqc.js';
import { PROVIDER_SETUP_GUIDE, ProvidersScreen } from './providers.js';
import { ScannerJobsSection } from './jobs.js';
import {
  RepositoriesScreen,
  SCANNER_ENGINE_CATALOG,
  ScanDegradedEngineList,
  ScanJobStatusBadge,
  ScannerEngineCard,
  TEN_SCANNER_ENGINES,
  engineStatusLabel,
  engineTone,
  mergeScannerEngines,
} from './repositories.js';
import {
  BulkTriageDialog,
  SCANNER_FAMILIES,
  findingsQuery,
  applyBaseReasonToBlankRows,
  scannerFamilyOf,
  validateBulkTriageDrafts,
} from './findings.js';
import { DualClocksPanel } from './findings-detail.js';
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
    mcpOnboarding: vi.fn(() => neverPromise()),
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

  const cryptoAsset = (index: number, pqc_status = 'quantum_safe') => ({
    id: `asset-${index}`,
    source_path: { untrusted: true, text: `src/ledger/hash-${index}.ts` },
    asset_type: 'algorithm',
    algorithm: { untrusted: true, text: pqc_status === 'deprecated_now' ? 'MD5' : 'AES-256-GCM' },
    primitive: 'hash',
    pqc_status,
    observed_at: '2026-12-19T12:00:00Z',
  });
  const tlsProbe = (
    id: string,
    probed_at: string,
    hybrid: boolean,
    hostname = 'api.example.com'
  ) => ({
    id,
    hostname: { untrusted: true, text: hostname },
    port: 443,
    pqc_hybrid_negotiated: hybrid,
    cnsa2_verdict: hybrid ? 'hybrid_ready' : 'classical_only',
    probed_at,
  });
  /** Serves rows as the API does: newest first, at most 200 a page, with a cursor. */
  function pagedApi(rows: Record<string, unknown[]>, summary?: unknown) {
    const calls: string[] = [];
    const api = {
      call: (
        name: string,
        input: { limit?: number; cursor?: string },
        schema: { parse: (value: unknown) => unknown }
      ) => {
        calls.push(name);
        if (name === 'pqc.summary_get') return Promise.resolve(schema.parse(summary));
        const from = Number(input.cursor ?? 0);
        const to = from + Math.min(input.limit ?? 50, 200);
        const all = rows[name] ?? [];
        const next_cursor = to < all.length ? String(to) : null;
        return Promise.resolve(schema.parse({ items: all.slice(from, to), next_cursor }));
      },
    } as unknown as ApiClient;
    return { api, calls };
  }

  it('counts only the newest probe of an endpoint', async () => {
    const { api } = pagedApi({
      'pqc.tls_probes_list': [
        tlsProbe('new', '2026-12-19T12:00:00Z', true),
        tlsProbe('old', '2026-12-01T12:00:00Z', false),
      ],
    });
    const { items } = await loadPqcProbes(api);
    expect(items).toHaveLength(2);
    // The order of the list must not decide.
    for (const probes of [items, items.toReversed()]) {
      expect(summarizePqcReadiness([], probes)).toMatchObject({ tlsTotal: 1, tlsHybridPassing: 1 });
    }
    const markdown = buildPqcSummaryMarkdown([], items, '2026-12-19T18:00:00Z');
    expect(markdown).toContain('1 / 1 hybrid negotiated');
    expect(markdown).not.toContain('Classical only');
  });

  it('reads every page, so older deprecated assets still count', async () => {
    const summary = {
      total_assets: 250,
      by_status: { quantum_safe: 200, hybrid_ready: 0, vulnerable_2030: 0, deprecated_now: 50 },
      tls_endpoints_probed: 0,
    };
    const rows = {
      'pqc.inventory_list': [
        ...Array.from({ length: 200 }, (_, i) => cryptoAsset(i)),
        ...Array.from({ length: 50 }, (_, i) => cryptoAsset(200 + i, 'deprecated_now')),
      ],
    };
    const { api, calls } = pagedApi(rows, summary);
    const { items, totals } = await loadPqcInventory(api);
    const metrics = summarizePqcReadiness(items, [], totals);
    expect(metrics).toMatchObject({
      totalAssets: 250,
      deprecatedNow: 50,
      readinessPct: 80,
      hndlImmediate: 50,
      hndlReadinessPct: 80,
    });
    expect(pqcPartialNote(items, metrics)).toBeNull();
    expect(calls).toEqual(['pqc.inventory_list', 'pqc.inventory_list', 'pqc.summary_get']);
    const cbom = JSON.parse(buildCbomExportJson(items, [], totals)) as Record<string, unknown[]>;
    expect(cbom.cryptoAssets).toHaveLength(250);
    expect(cbom).not.toHaveProperty('partial');

    // A scan that commits between two pages moves its rows ahead of the cursor, so page 2 lacks them.
    const moved = { ...summary, total_assets: 350 };
    moved.by_status = { ...summary.by_status, deprecated_now: 150 };
    const during = await loadPqcInventory(pagedApi(rows, moved).api);
    const partial = summarizePqcReadiness(during.items, [], during.totals);
    expect(partial).toMatchObject({ totalAssets: 350, deprecatedNow: 150, hndlReadinessPct: null });
    expect(pqcPartialNote(during.items, partial)).toContain('Showing 250 of 350 crypto assets');

    // One page is one consistent read and needs no second request.
    const small = pagedApi({ 'pqc.inventory_list': [cryptoAsset(1)] });
    expect((await loadPqcInventory(small.api)).totals).toBeNull();
    expect(small.calls).toEqual(['pqc.inventory_list']);
  });

  it('says what is left out when the inventory is longer than the list', async () => {
    const summary = {
      total_assets: MAX_LISTED_ROWS + 450,
      by_status: {
        quantum_safe: MAX_LISTED_ROWS,
        hybrid_ready: 0,
        vulnerable_2030: 50,
        deprecated_now: 400,
      },
      tls_endpoints_probed: 1,
    };
    const { api } = pagedApi(
      {
        'pqc.inventory_list': [
          ...Array.from({ length: MAX_LISTED_ROWS }, (_, i) => cryptoAsset(i)),
          ...Array.from({ length: 450 }, (_, i) =>
            cryptoAsset(MAX_LISTED_ROWS + i, 'deprecated_now')
          ),
        ],
      },
      summary
    );
    const { items, totals } = await loadPqcInventory(api);
    expect(items).toHaveLength(MAX_LISTED_ROWS);
    const metrics = summarizePqcReadiness(items, [], totals);
    // The listed assets alone would report 100% and nothing deprecated.
    expect(metrics).toMatchObject({
      totalAssets: 2450,
      deprecatedNow: 400,
      vulnerable2030: 50,
      readinessPct: 82,
      hndlReadinessPct: null,
    });
    const note = 'Showing 2,000 of 2,450 crypto assets, newest first.';
    expect(pqcPartialNote(items, metrics)).toContain(note);
    expect(JSON.parse(buildCbomExportJson(items, [], totals))).toMatchObject({
      partial: { note, crypto_assets_total: 2450, tls_endpoints_total: 0 },
    });
    expect(buildPqcSummaryMarkdown(items, [], '2026-12-19T18:00:00Z', totals)).toContain(note);

    // A long probe history that still covers every endpoint is complete.
    const history = Array.from({ length: MAX_LISTED_ROWS + 1 }, (_, i) =>
      tlsProbe(`p-${i}`, new Date(Date.UTC(2026, 11, 19) - i * 60_000).toISOString(), true)
    );
    const probes = await loadPqcProbes(pagedApi({ 'pqc.tls_probes_list': history }, summary).api);
    expect(probes.items).toHaveLength(MAX_LISTED_ROWS);
    expect(
      pqcPartialNote([], summarizePqcReadiness([], probes.items, null, probes.totals))
    ).toBeNull();
    const missing = await loadPqcProbes(
      pagedApi({ 'pqc.tls_probes_list': history }, { ...summary, tls_endpoints_probed: 3 }).api
    );
    expect(
      pqcPartialNote([], summarizePqcReadiness([], missing.items, null, missing.totals))
    ).toContain('Showing 1 of 3 TLS endpoints.');
  });

  it('renders /pqc screen with CNSA 2.0 milestones and honest Not run state', () => {
    const html = makeAppWrapper('admin', 'Posture', createElement(PqcReadinessScreen));
    expect(html).toContain('<h1>PQC readiness</h1>');
    expect(html).toContain('do not apply <code>.panoptes-hndl.json</code>');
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
  it('detects all 8 multi-format pentest reports (including dogfood v1) and computes SLA countdowns + SHA-256 attestation', async () => {
    expect(PENTEST_IMPORT_FORMATS).toEqual([
      'sarif',
      'dogfood',
      'burp',
      'zap',
      'nuclei',
      'trivy',
      'csv',
      'markdown',
    ]);
    expect(detectPentestReportFormat('{"runs": []}')).toBe('sarif');
    expect(
      detectPentestReportFormat('{"schema": "panoptes-ptaas-dogfood-v1", "findings": []}')
    ).toBe('dogfood');
    expect(detectPentestReportFormat('{"issues": []}')).toBe('burp');
    expect(
      detectPentestReportFormat('<issues><issue><serialNumber>1</serialNumber></issue></issues>')
    ).toBe('burp');
    expect(detectPentestReportFormat('{"site": []}')).toBe('zap');
    expect(detectPentestReportFormat('{"template-id": "http-missing-headers"}')).toBe('nuclei');
    expect(detectPentestReportFormat('{"Results": []}')).toBe('trivy');
    expect(detectPentestReportFormat('title,severity,asset\nSQLi,high,demo/api')).toBe('csv');
    expect(detectPentestReportFormat('### [HIGH] Missing HSTS header\nDetail')).toBe('markdown');

    const dogfoodWithTemplate = extractPentestReportPayload(
      JSON.stringify({
        schema: 'panoptes-ptaas-dogfood-v1',
        report_import_template: {
          repository: 'demo/api-service',
          workspace: 'prod',
          branch: 'main',
          commit_sha: 'a'.repeat(40),
          report: {
            version: '2.1.0',
            runs: [{ tool: { driver: { name: 'panoptes-dogfood' } }, results: [] }],
          },
        },
      })
    );
    expect(dogfoodWithTemplate.format).toBe('dogfood');
    expect(dogfoodWithTemplate.repository).toBe('demo/api-service');
    expect(dogfoodWithTemplate.workspace).toBe('prod');
    expect(dogfoodWithTemplate.branch).toBe('main');
    expect(dogfoodWithTemplate.commitSha).toBe('a'.repeat(40));
    expect(JSON.parse(dogfoodWithTemplate.reportText)).toMatchObject({ version: '2.1.0' });

    const dogfoodWithStringReport = extractPentestReportPayload(
      JSON.stringify({
        schema: 'panoptes-ptaas-dogfood-v1',
        report_import_template: {
          repository: 'demo/api-service',
          report: JSON.stringify({
            version: '2.1.0',
            runs: [{ tool: { driver: { name: 'panoptes-dogfood' } }, results: [] }],
          }),
        },
      })
    );
    expect(dogfoodWithStringReport.format).toBe('dogfood');
    expect(dogfoodWithStringReport.repository).toBe('demo/api-service');
    expect(JSON.parse(dogfoodWithStringReport.reportText)).toMatchObject({ version: '2.1.0' });

    const dogfoodFromFindings = extractPentestReportPayload(
      JSON.stringify({
        schema: 'panoptes-ptaas-dogfood-v1',
        findings: [
          {
            rule_id: 'pentest:panoptes-dogfood:headers',
            title: 'Missing CSP header on staging',
            severity: 'high',
            location: { path: '/login', start_line: 12 },
          },
        ],
      })
    );
    expect(dogfoodFromFindings.format).toBe('dogfood');
    const synthesized = JSON.parse(dogfoodFromFindings.reportText) as {
      runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
    };
    expect(synthesized.runs[0]?.results[0]).toMatchObject({
      ruleId: 'pentest:panoptes-dogfood:headers',
      level: 'error',
    });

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

describe('Upgraded screens: 14 scanner engines, HNDL-PQC, 7 frameworks, 5 LLMs, 16 feeds & 6 alert sinks', () => {
  it('surfaces all 14 scanner engines with distinct ok/partial/failing/not_run states and never renders green for degraded engines', () => {
    expect(SCANNER_ENGINE_CATALOG).toHaveLength(14);
    expect(TEN_SCANNER_ENGINES).toHaveLength(14);
    expect(
      SCANNER_ENGINE_CATALOG.filter((e) => e.category === 'native_analyzer').map((e) => e.engine)
    ).toEqual(['pqc', 'agent-guard', 'intent-drift', 'auth-parity', 'attack-delta']);
    const merged = mergeScannerEngines([
      {
        engine: 'opengrep',
        enabled: true,
        status: 'ok',
        version: '2.2.0',
        license: 'LGPL-2.1',
        last_run_at: '2026-12-19T12:00:00Z',
        last_success_at: '2026-12-19T12:00:00Z',
        last_failure_at: null,
        last_failure_reason: null,
        partial_coverage: false,
        last_job_state: 'done',
        recent_failures: [],
        note: null,
      },
      {
        engine: 'gitleaks',
        enabled: true,
        status: 'partial',
        version: '8.30.1',
        license: 'MIT',
        last_run_at: '2026-12-19T12:00:00Z',
        last_success_at: '2026-12-18T12:00:00Z',
        last_failure_at: null,
        last_failure_reason: 'truncated_tree',
        partial_coverage: true,
        last_job_state: 'done',
        recent_failures: [],
        note: null,
      },
      {
        engine: 'trivy',
        enabled: true,
        status: 'failing',
        version: '0.77.0',
        license: 'Apache-2.0',
        last_run_at: '2026-12-19T12:05:00Z',
        last_success_at: '2026-12-18T10:00:00Z',
        last_failure_at: '2026-12-19T12:05:00Z',
        last_failure_reason: 'trivy_db_unavailable',
        partial_coverage: true,
        last_job_state: 'done',
        recent_failures: [
          {
            repo_name: 'demo/api-service',
            branch: 'staging',
            finished_at: '2026-12-19T12:05:00Z',
            reason: 'trivy_db_unavailable',
          },
        ],
        note: null,
      },
      {
        engine: 'nuclei_passive',
        enabled: false,
        status: 'ok',
        version: '3.11.1',
        license: 'MIT',
        last_run_at: null,
        note: null,
      },
    ]);
    expect(merged).toHaveLength(14);
    expect(merged.find((e) => e.engine === 'opengrep')?.status).toBe('ok');
    expect(merged.find((e) => e.engine === 'gitleaks')?.status).toBe('partial');
    expect(merged.find((e) => e.engine === 'trivy')?.status).toBe('failing');
    // Disabled engine MUST stay not_run even if server sent a stale ok value.
    expect(merged.find((e) => e.engine === 'nuclei_passive')?.status).toBe('not_run');

    expect(engineTone('ok')).toBe('go');
    expect(engineTone('partial')).toBe('warn');
    expect(engineTone('failing')).toBe('stop');
    expect(engineTone('not_run')).toBe('neutral');
    expect(engineStatusLabel('ok')).toBe('OK');
    expect(engineStatusLabel('partial')).toBe('Partial');
    expect(engineStatusLabel('failing')).toBe('Failing');
    expect(engineStatusLabel('not_run')).toBe('Not run');

    // Failing & partial engine cards MUST never contain green (`data-tone="go"`) pills.
    const trivyCard = renderToStaticMarkup(
      createElement(ScannerEngineCard, { eng: merged.find((e) => e.engine === 'trivy')! })
    );
    expect(trivyCard).toContain('Failing');
    expect(trivyCard).toContain('Degraded');
    expect(trivyCard).toContain('trivy_db_unavailable');
    expect(trivyCard).toContain('demo/api-service@staging');
    expect(trivyCard).toContain('data-tone="stop"');
    expect(trivyCard).not.toContain('data-tone="go"');

    const gitleaksCard = renderToStaticMarkup(
      createElement(ScannerEngineCard, { eng: merged.find((e) => e.engine === 'gitleaks')! })
    );
    expect(gitleaksCard).toContain('Partial');
    expect(gitleaksCard).toContain('Partial coverage');
    expect(gitleaksCard).toContain('truncated_tree');
    expect(gitleaksCard).toContain('data-tone="warn"');
    expect(gitleaksCard).not.toContain('data-tone="go"');

    const opengrepCard = renderToStaticMarkup(
      createElement(ScannerEngineCard, { eng: merged.find((e) => e.engine === 'opengrep')! })
    );
    expect(opengrepCard).toContain('OK');
    expect(opengrepCard).toContain('data-tone="go"');

    const repoHtml = makeAppWrapper('admin', 'Inventory', createElement(RepositoriesScreen));
    expect(repoHtml).toContain('Scanner engines (14)');
    // This render has no engine data yet, so the summary must not count zero enabled engines.
    expect(repoHtml).toContain('<dt>Scanner engines</dt><dd data-tone="neutral">-</dd>');
    expect(repoHtml).toContain('SBOM &amp; CBOM');

    // Degraded code.scan jobs MUST render Degraded coverage (never green Done/Complete) with
    // failed engine names, sanitized failure reasons, and Last good run timestamps.
    const degradedScanJob = {
      id: '11111111-1111-4111-8111-111111111111',
      kind: 'code.scan',
      state: 'done',
      coverage_status: 'degraded' as const,
      repo: 'demo/api-service',
      branch: 'staging',
      domain: null,
      attempts: 1,
      created_at: '2026-12-20T12:00:00Z',
      started_at: '2026-12-20T12:00:05Z',
      finished_at: '2026-12-20T12:01:00Z',
      counts: { files: 42 },
      partial_coverage: true,
      failed_engines: ['trivy'],
      engine_failure_reasons: { trivy: 'trivy_db_unavailable' },
      last_good_engine_runs: {
        trivy: {
          finished_at: '2026-12-19T12:00:00Z',
          job_id: '22222222-2222-4222-8222-222222222222',
          commit: 'abcdef1234567890abcdef1234567890abcdef12',
        },
      },
      error: null,
    };
    const degradedBadgeHtml = renderToStaticMarkup(
      createElement(ScanJobStatusBadge, { job: degradedScanJob })
    );
    expect(degradedBadgeHtml).toContain('Degraded coverage');
    expect(degradedBadgeHtml).toContain('data-tone="stop"');
    expect(degradedBadgeHtml).not.toContain('data-tone="go"');
    expect(degradedBadgeHtml).not.toContain('Done');

    const degradedDetailHtml = renderToStaticMarkup(
      createElement(ScanDegradedEngineList, {
        failedEngines: degradedScanJob.failed_engines,
        failureReasons: degradedScanJob.engine_failure_reasons,
        lastGoodEngineRuns: degradedScanJob.last_good_engine_runs,
      })
    );
    expect(degradedDetailHtml).toContain('trivy');
    expect(degradedDetailHtml).toContain('trivy_db_unavailable');
    expect(degradedDetailHtml).toContain('Last good run');
    expect(degradedDetailHtml).toContain('abcdef1');

    const jobsSectionHtml = renderToStaticMarkup(
      createElement(ScannerJobsSection, { items: [degradedScanJob] })
    );
    expect(jobsSectionHtml).toContain('Scanner jobs');
    expect(jobsSectionHtml).toContain('demo/api-service@staging');
    expect(jobsSectionHtml).toContain('Degraded coverage');
    expect(jobsSectionHtml).toContain('trivy_db_unavailable');
    expect(jobsSectionHtml).toContain('Last good run');
    expect(jobsSectionHtml).not.toContain('data-tone="go"');
  });

  it('classifies Mosca HNDL urgency tiers and novel scanner finding rule families accurately', () => {
    const baseAsset = {
      id: 'a-1',
      repo_id: null,
      repo: 'demo/api',
      branch: 'main',
      line_number: 10,
      algorithm: { untrusted: true as const, text: 'RSA-2048' },
      key_size_bits: 2048,
      cnsa2_target: null,
      rule_id: 'pqc:rsa-2048',
      finding_id: null,
      observed_at: '2026-12-19T12:00:00Z',
    };
    const regulated = classifyAssetHndl({
      ...baseAsset,
      source_path: { untrusted: true, text: 'services/billing/vault_key.pem' },
      asset_type: 'key',
      primitive: 'kem',
      pqc_status: 'vulnerable_2030',
    });
    expect(regulated.urgency).toBe('immediate_hndl');
    expect(regulated.marginYears).toBeLessThan(0);
    expect(hndlUrgencyTone('immediate_hndl')).toBe('stop');
    expect(hndlUrgencyLabel('immediate_hndl')).toBe('Immediate HNDL');

    const testAsset = classifyAssetHndl({
      ...baseAsset,
      source_path: { untrusted: true, text: 'src/__tests__/mock_rsa.test.ts' },
      asset_type: 'algorithm',
      primitive: 'signature',
      pqc_status: 'vulnerable_2030',
    });
    expect(testAsset.urgency).toBe('ephemeral_low_risk');

    const safeAsset = classifyAssetHndl({
      ...baseAsset,
      source_path: { untrusted: true, text: 'src/crypto/kem.ts' },
      asset_type: 'algorithm',
      primitive: 'kem',
      pqc_status: 'quantum_safe',
    });
    expect(safeAsset.urgency).toBe('quantum_safe');
    expect(hndlUrgencyTone('quantum_safe')).toBe('go');

    const summary = summarizePqcReadiness(
      [
        {
          ...baseAsset,
          source_path: { untrusted: true, text: 'services/billing/vault_key.pem' },
          asset_type: 'key',
          primitive: 'kem',
          pqc_status: 'vulnerable_2030',
        },
        {
          ...baseAsset,
          id: 'a-2',
          source_path: { untrusted: true, text: 'src/__tests__/mock_rsa.test.ts' },
          asset_type: 'algorithm',
          primitive: 'signature',
          pqc_status: 'vulnerable_2030',
        },
      ],
      []
    );
    expect(summary.hndlImmediate).toBe(1);
    expect(summary.hndlNoiseSuppressed).toBe(1);

    expect(SCANNER_FAMILIES.map((f) => f.id)).toEqual([
      'agent-guard',
      'intent-drift',
      'auth-parity',
      'attack-delta',
      'hndl-pqc',
      'dogfood',
    ]);
  });

  it.each([
    ['agent-guard', 'panoptes:agent-guardrail-bypass-directive'],
    ['agent-guard', 'panoptes:mcp-rug-pull-schema-drift'],
    ['agent-guard', 'panoptes:ide-devcontainer-unsafe-hook'],
    ['agent-guard', 'ci:agent-unicode-tag-smuggling'],
    ['intent-drift', 'supply:intent-drift-patch-install-script'],
    ['intent-drift', 'ci:intent-drift-patch-install-script'],
    ['auth-parity', 'panoptes:auth-parity-sibling-outlier'],
    ['attack-delta', 'ci:panoptes-attack-delta:new-attack-path'],
    ['attack-delta', 'ci:attack-delta:new-public-route'],
    ['hndl-pqc', 'pqc_tls:no_pqc_kex'],
    ['hndl-pqc', 'ci:pqc_hndl:long-lived-data'],
    ['hndl-pqc', 'pqc:classical_rsa_key'],
    ['dogfood', 'pentest:panoptes-dogfood-headers'],
    ['dogfood', 'ci:panoptes-dogfood-headers'],
    // Older spellings that a report may still use.
    ['agent-guard', 'agent_guard:tool-poisoning'],
    ['intent-drift', 'intent_drift:policy-bypass'],
    ['auth-parity', 'auth_parity:missing-tenant-guard'],
  ])('labels a %s finding by its stored rule ID %s', (family, rule) => {
    expect(scannerFamilyOf(rule)?.id).toBe(family);
  });

  it.each([
    'opengrep:sql-injection',
    'panoptes:mcp-tool-poisoning-pattern',
    'panoptes:mcp-write-tool-unconfirmed',
    'host_cis:sshd_pqc_kex',
    'supply:new-dependency',
  ])('leaves %s without a scanner family', (rule) => {
    expect(scannerFamilyOf(rule)).toBeNull();
  });

  it('asks the server for the selected family and keeps the search text', () => {
    const none = {
      q: '',
      severity: '',
      source: '',
      family: '',
      repo: '',
      branch: '',
      workspace: '',
      status: '',
      overdue: false,
    };
    expect(findingsQuery({ ...none, family: 'agent-guard' }, false)).toEqual({
      family: 'agent-guard',
    });
    expect(
      findingsQuery({ ...none, family: 'hndl-pqc', q: 'gateway', status: 'open' }, true)
    ).toEqual({ family: 'hndl-pqc', q: 'gateway', status: 'open' });
    // Groups hold open records only, and a repository name with a space is not sent.
    expect(findingsQuery({ ...none, status: 'open', repo: 'acme cloud' }, false)).toEqual({});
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
    expect(bundle.content).toContain('Not an Audit Attestation');
    expect(bundle.content).toContain('Not run');
    expect(bundle.digest).toMatch(/^[0-9a-f]{64}$/);

    const warned = complianceScorecardFrameworkSchema.parse({
      framework: 'soc2',
      total_controls: 28,
      pass_controls: 1,
      fail_controls: 0,
      warn_controls: 5,
      not_run_controls: 22,
      open_findings: 0,
      controls: [],
    });
    const warnedMd = await buildAuditEvidenceBundle('soc2', warned, [], 'markdown');
    expect(warnedMd.content).toContain('1 pass, 5 warn, 0 fail, 22 not run (28 total)');
    expect(warnedMd.content).toContain('Not recorded on the server');
    const warnedJson = await buildAuditEvidenceBundle('soc2', warned, [], 'json');
    expect(JSON.parse(warnedJson.content)).toMatchObject({
      recorded_on_server: false,
      summary: { warn_controls: 5 },
    });
    expect(frameworkCoverageTone(warned)).toBe('warn');
    expect(frameworkCoverageTone({ ...warned, failing_controls: 1 })).toBe('stop');
    expect(frameworkCoverageTone({ ...warned, warn_controls: 0 })).toBe('go');
    expect(frameworkCoverageTone({ ...warned, passing_controls: 0, warn_controls: 0 })).toBe(
      'neutral'
    );
    expect(frameworkCoverageTone(null)).toBe('neutral');

    const fwHtml = makeAppWrapper('admin', 'Posture', createElement(FrameworkCoveragePanel));
    for (const [, title] of SEVEN_FRAMEWORKS) {
      expect(fwHtml).toContain(title);
    }
    expect(fwHtml).toContain(NOT_AUDIT_ATTESTATION_HEADING);
    expect(fwHtml).not.toContain('Audit Ready');
    expect(fwHtml).toContain('Framework Remediation SLA');
    expect(fwHtml).toContain('57.6h');
    expect(fwHtml).toContain('Work Queue Deadline');
    expect(fwHtml).toContain('due=week');
    expect(fwHtml).toContain('Operational drills &amp; tabletops');
    expect(fwHtml).toContain('Record drill');
    expect(fwHtml).toContain('Export bundle (MD)');
    expect(fwHtml).toContain('Export bundle (JSON)');
    expect(fwHtml).toContain('Remediation &amp; retest SLA rules');

    const memberFwHtml = makeAppWrapper(
      'member',
      'Posture',
      createElement(FrameworkCoveragePanel, {
        serviceId: '22222222-2222-4222-8222-222222222222',
        serviceName: 'Payments Core',
      })
    );
    expect(memberFwHtml).toContain('Payments Core');
    expect(memberFwHtml).not.toContain('Record drill');

    expect(
      validateDrillRecordInput({
        controlId: 'CC6.1',
        availableControlIds: ['CC6.1', 'CC7.2'],
        title: 'Q4 Postgres restore drill',
        performedDate: '2026-12-21',
        nextDueDate: '2027-03-21',
        validThrough: '2027-06-21',
        evidenceRef: 'DRILL-2026-Q4',
        notes: 'Completed in 18 minutes.',
      })
    ).toBeNull();
    expect(
      validateDrillRecordInput({
        controlId: 'CC6.1',
        availableControlIds: ['CC6.1'],
        title: 'Drill with past next due',
        performedDate: '2026-12-21',
        nextDueDate: '2026-12-20',
        validThrough: '',
        evidenceRef: '',
        notes: '',
      })
    ).toContain('Next drill due date');
    expect(
      validateDrillRecordInput({
        controlId: 'CC6.1',
        availableControlIds: ['CC6.1'],
        title: 'Drill with invalid ref',
        performedDate: '2026-12-21',
        nextDueDate: '',
        validThrough: '',
        evidenceRef: 'https://example.invalid/not-allowed!',
        notes: '',
      })
    ).toContain('Evidence reference');
    expect(
      validateDrillRecordInput({
        controlId: 'UNKNOWN-99',
        availableControlIds: ['CC6.1'],
        title: 'Drill for undeclared control',
        performedDate: '2026-12-21',
        nextDueDate: '',
        validThrough: '',
        evidenceRef: '',
        notes: '',
      })
    ).toContain('declared control');

    // Work queue renders explicit at_risk (57.6h / 80%) vs due=week (7 days) clock policy banner.
    const workHtml = makeAppWrapper('admin', 'Work', createElement(WorkflowScreen));
    expect(workHtml).toContain('Work queue deadline (workflow_policy):');
    expect(workHtml).toContain('Framework SLA (compliance_sla_rules):');
    expect(workHtml).toContain('57.6h');
    expect(workHtml).toContain('due=week');
    expect(workHtml).toContain('View compliance SLAs');
    expect(workHtml).toContain('Group duplicates');

    // Reviewed bulk triage helpers and role-aware dialog rendering.
    const drafts = [
      {
        finding_id: '11111111-1111-4111-8111-111111111111',
        title: 'Unparameterized ledger query',
        severity: 'high' as const,
        current_status: 'open' as const,
        rule_id: 'opengrep:sql-injection',
        asset_key: 'repo:acme/payments',
        status: 'triaged' as const,
        reason: 'Custom per-record reason already entered.',
      },
      {
        finding_id: '22222222-2222-4222-8222-222222222222',
        title: 'Fixture secret in unit helper',
        severity: 'medium' as const,
        current_status: 'open' as const,
        rule_id: 'gitleaks:generic-api-key',
        asset_key: 'repo:acme/payments',
        status: 'false_positive' as const,
        reason: '',
      },
    ];
    expect(validateBulkTriageDrafts(drafts).valid).toBe(false);
    expect(validateBulkTriageDrafts(drafts).invalidIds).toEqual([
      '22222222-2222-4222-8222-222222222222',
    ]);
    const filled = applyBaseReasonToBlankRows(
      drafts,
      'Verified synthetic fixture with no live credential.'
    );
    // Custom authored reason stays intact; blank row gets base reason.
    expect(filled[0]?.reason).toBe('Custom per-record reason already entered.');
    expect(filled[1]?.reason).toBe('Verified synthetic fixture with no live credential.');
    expect(validateBulkTriageDrafts(filled).valid).toBe(true);
    expect(validateBulkTriageDrafts([filled[0]!, filled[0]!]).valid).toBe(false);

    const adminBulkHtml = makeAppWrapper(
      'admin',
      'Code',
      createElement(BulkTriageDialog, {
        open: true,
        drafts: filled,
        onChangeDrafts: () => {},
        onClose: () => {},
        onCommitted: () => {},
      })
    );
    expect(adminBulkHtml).toContain('Reviewed bulk triage (2)');
    expect(adminBulkHtml).toContain('Apply base reason to blank rows');
    expect(adminBulkHtml).toContain('Preview changes');
    expect(adminBulkHtml).toContain('Accepted risk');

    const memberBulkHtml = makeAppWrapper(
      'member',
      'Code',
      createElement(BulkTriageDialog, {
        open: true,
        drafts: filled,
        onChangeDrafts: () => {},
        onClose: () => {},
        onCommitted: () => {},
      })
    );
    expect(memberBulkHtml).toContain('Reviewed bulk triage (2)');
    expect(memberBulkHtml).not.toContain('value="accepted_risk"');

    // Admin bypass optional review-evidence inputs render when an admin chooses accepted_risk.
    const adminBypassHtml = makeAppWrapper(
      'admin',
      'Code',
      createElement(BulkTriageDialog, {
        open: true,
        drafts: [{ ...filled[0]!, status: 'accepted_risk' }],
        onChangeDrafts: () => {},
        onClose: () => {},
        onCommitted: () => {},
      })
    );
    expect(adminBypassHtml).toContain('Exception-review reference (optional for admin bypass)');

    // DualClocksPanel renders earliest applicable deadline, policy divergence warning, 24h retest, and PR-only note.
    const dualClocksHtml = makeAppWrapper(
      'admin',
      'Code',
      createElement(DualClocksPanel, {
        clocks: {
          lifecycle_state: 'fixed_pending_verification',
          is_pr_only: true,
          pr_scope_note: 'Pull-request asset (pull:acme/payments#77): active in workflow and SLA.',
          mapped_frameworks: ['soc2'],
          reopened_at: null,
          reopen_rule_note: null,
          workflow_clock: {
            window_hours: 168,
            start_at: '2026-12-19T00:00:00Z',
            due_at: '2026-12-26T00:00:00Z',
            included: true,
            exclusion_reason: null,
            overdue: false,
          },
          framework_sla_clock: {
            framework: 'global',
            remediate_within_hours: 72,
            retest_within_hours: 24,
            escalate_at_pct: 80,
            at_risk_after_hours: 57.6,
            start_at: '2026-12-19T00:00:00Z',
            due_at: '2026-12-22T00:00:00Z',
            retest_due_at: '2026-12-20T00:00:00Z',
            included: true,
            exclusion_reason: null,
            breached: false,
            at_risk: false,
          },
          earliest_applicable_due_at: '2026-12-22T00:00:00Z',
          governing_clock: 'framework_sla',
          policy_divergence_warning: true,
          policy_divergence_note: 'Policy divergence for critical: 168h (7d) vs 72h.',
        },
      })
    );
    expect(dualClocksHtml).toContain('Dual-clock SLA &amp; deadline reconciliation');
    expect(dualClocksHtml).toContain('Framework SLA governs');
    expect(dualClocksHtml).toContain('Policy divergence');
    expect(dualClocksHtml).toContain('Retest verification due (24h window):');
    expect(dualClocksHtml).toContain('pull:acme/payments#77');

    const grouped = groupTicketsByDuplicate([
      {
        kind: 'finding',
        id: '11111111-1111-4111-8111-111111111111',
        title: { untrusted: true, text: 'Lodash CVE in web' },
        severity: 'critical',
        status: 'open',
        owner_account_id: null,
        owner_name: null,
        owner_inactive: false,
        opened_at: '2026-12-19T00:00:00Z',
        due_at: '2026-12-26T00:00:00Z',
        overdue: false,
        comments: 0,
        labels: [],
        repository: null,
        workspace: null,
        asset_key: { untrusted: true, text: 'repo:acme/payments' },
        asset_kind: 'repo',
        source: 'scanner',
        rule_id: { untrusted: true, text: 'osv:GHSA-1234' },
        source_path: { untrusted: true, text: 'apps/web/pnpm-lock.yaml' },
        source_branch: { untrusted: true, text: 'main' },
        source_commit: 'a'.repeat(40),
        duplicate_group_key: { untrusted: true, text: 'osv:ghsa-1234@repo:acme/payments' },
        duplicate_count: 2,
      },
      {
        kind: 'finding',
        id: '22222222-2222-4222-8222-222222222222',
        title: { untrusted: true, text: 'Lodash CVE in api' },
        severity: 'critical',
        status: 'open',
        owner_account_id: null,
        owner_name: null,
        owner_inactive: false,
        opened_at: '2026-12-19T00:00:00Z',
        due_at: '2026-12-26T00:00:00Z',
        overdue: false,
        comments: 0,
        labels: [],
        repository: null,
        workspace: null,
        asset_key: { untrusted: true, text: 'repo:acme/payments' },
        asset_kind: 'repo',
        source: 'scanner',
        rule_id: { untrusted: true, text: 'osv:GHSA-1234' },
        source_path: { untrusted: true, text: 'apps/api/pnpm-lock.yaml' },
        source_branch: { untrusted: true, text: 'main' },
        source_commit: 'a'.repeat(40),
        duplicate_group_key: { untrusted: true, text: 'osv:ghsa-1234@repo:acme/payments' },
        duplicate_count: 2,
      },
    ]);
    expect(grouped).toHaveLength(1);
    expect(grouped[0]?.items.map((i) => i.source_path?.text)).toEqual([
      'apps/web/pnpm-lock.yaml',
      'apps/api/pnpm-lock.yaml',
    ]);
    expect(grouped[0]?.totalActive).toBe(2);
  });

  it('saves an evidence bundle only when the server returns one', async () => {
    const request = { framework: 'soc2', format: 'markdown' } as const;
    // compliance.evidence_export also answers not_found for a service that no longer exists.
    for (const code of ['internal', 'unauthorized', 'not_found'] as const) {
      const download = vi.fn();
      const api = {
        call: () => Promise.reject(new ApiError(code, 500)),
      } as unknown as ApiClient;
      await expect(exportEvidenceBundle(api, request, download)).rejects.toMatchObject({ code });
      expect(download).not.toHaveBeenCalled();
    }

    const download = vi.fn();
    const call = vi.fn(
      (_name: string, _input: object, schema: { parse: (v: unknown) => unknown }) =>
        Promise.resolve(
          schema.parse({
            digest_sha256: 'a'.repeat(64),
            content: { untrusted: true, text: '# Evidence' },
          })
        )
    );
    await expect(
      exportEvidenceBundle({ call } as unknown as ApiClient, request, download)
    ).resolves.toBe('a'.repeat(64));
    expect(call.mock.calls[0]?.slice(0, 2)).toEqual(['compliance.evidence_export', request]);
    expect(download).toHaveBeenCalledExactlyOnceWith(
      expect.stringMatching(/^panoptes-evidence-soc2-\d{4}-\d{2}-\d{2}\.md$/),
      '# Evidence',
      'text/markdown'
    );
  });

  it('validates all 7 LLM providers and custom Ollama / llama.cpp / LiteLLM endpoints safely', () => {
    expect(Object.keys(LLM_PROVIDER_META)).toEqual([...MODEL_PROVIDERS]);
    expect(validateProviderKey('openrouter', 'sk-or-v1-' + 'a'.repeat(32)).ok).toBe(true);
    expect(validateProviderKey('openrouter', 'bad').ok).toBe(false);
    expect(validateProviderKey('anthropic', 'sk-ant-' + 'a'.repeat(32)).ok).toBe(true);
    expect(validateProviderKey('openai', 'sk-proj-' + 'a'.repeat(32)).ok).toBe(true);
    expect(validateProviderKey('gemini', 'AIza' + 'A'.repeat(35)).ok).toBe(true);
    expect(validateProviderKey('ollama', '').ok).toBe(true);
    expect(validateProviderKey('llamacpp', '').ok).toBe(true);
    expect(validateProviderKey('llamacpp', 'llamacpp-token-1234').ok).toBe(true);
    expect(validateProviderKey('llamacpp', 'short').ok).toBe(false);
    expect(validateProviderKey('litellm', 'sk-virtual-key-12345678').ok).toBe(true);
    expect(validateProviderKey('litellm', '').ok).toBe(false);
    expect(validateProviderKey('litellm', 'short').ok).toBe(false);

    expect(validateLiteLlmEndpoint('https://gateway.example.com/proxy/v1')).toEqual({
      ok: true,
      url: 'https://gateway.example.com/proxy',
    });
    expect(validateLiteLlmEndpoint('http://127.0.0.1:4000/v1')).toEqual({
      ok: true,
      url: 'http://127.0.0.1:4000',
    });
    expect(validateLiteLlmEndpoint('').ok).toBe(false);
    expect(validateLiteLlmEndpoint('http://gateway.example.com').ok).toBe(false);
    expect(validateLiteLlmEndpoint('https://gateway.example.com/a/../b').ok).toBe(false);
    expect(validateLiteLlmEndpoint('http://169.254.169.254').ok).toBe(false);
    expect(validateLiteLlmEndpoint('https://metadata.google.internal').ok).toBe(false);

    expect(validateOllamaEndpoint('http://127.0.0.1:11434').ok).toBe(true);
    expect(validateOllamaEndpoint('http://192.168.1.25:11434').ok).toBe(true);
    expect(validateOllamaEndpoint('https://ollama.example.com').ok).toBe(true);
    expect(validateOllamaEndpoint('https://ollama.example.com/v1').ok).toBe(true);
    expect(validateOllamaEndpoint('http://ollama.example.com').ok).toBe(false);
    expect(validateOllamaEndpoint('http://user:pass@127.0.0.1:11434').ok).toBe(false);
    expect(validateOllamaEndpoint('https://ollama.example.com?debug=1').ok).toBe(false);
    expect(validateOllamaEndpoint('https://ollama.example.com#frag').ok).toBe(false);
    expect(validateOllamaEndpoint('https://ollama.example.com/api/tags').ok).toBe(false);
    expect(validateOllamaEndpoint('http://169.254.169.254:11434').ok).toBe(false);

    expect(validateLlamaCppEndpoint('')).toEqual({ ok: true, url: 'http://127.0.0.1:8080' });
    expect(validateLlamaCppEndpoint('http://127.0.0.1:8080/v1')).toEqual({
      ok: true,
      url: 'http://127.0.0.1:8080',
    });
    expect(validateLlamaCppEndpoint('http://192.168.1.25:8080').ok).toBe(true);
    expect(validateLlamaCppEndpoint('https://llama.example.com/v1').ok).toBe(true);
    expect(validateLlamaCppEndpoint('http://llama.example.com:8080').ok).toBe(false);
    expect(validateLlamaCppEndpoint('http://169.254.169.254:8080').ok).toBe(false);
    expect(validateLlamaCppEndpoint('http://[fe80::1]:8080').ok).toBe(false);
    expect(validateLlamaCppEndpoint('http://[fd00:ec2::254]:8080').ok).toBe(false);
    expect(validateLlamaCppEndpoint('http://127.0.0.1:8080/health').ok).toBe(false);
    expect(validateLlamaCppEndpoint('http://127.0.0.1:8080?x=1').ok).toBe(false);
    expect(validateLlamaCppEndpoint('http://127.0.0.1:8080#frag').ok).toBe(false);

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
    expect(apHtml).toContain('Findings reaching crown jewels');
    expect(apHtml).toContain('MITRE &amp; CTEM hub');

    const aiHtml = makeAppWrapper('admin', 'Posture', createElement(AiPostureScreen));
    expect(aiHtml).toContain('<h1>AI posture</h1>');
    expect(aiHtml).toContain('OWASP LLM Top 10 &amp; MCP guardrail scorecard');
    expect(aiHtml).toContain('Run guardrail audit');
  });
});
