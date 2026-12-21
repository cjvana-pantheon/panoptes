// Strict Wave 2 UI <-> Backend contract verification.
// Proves every capability name referenced in apps/site/src/screens/parity-v2-api.ts exists in
// packages/capabilities/src/index.ts `registry`, verifies zero name or MCP tool collisions,
// and verifies request payloads + JSON-round-tripped backend response envelopes against both
// backend capability Zod schemas and UI decoder schemas.
import {
  alertSinksCapabilities,
  complianceV2Capabilities,
  ctemThreatCapabilities,
  mcpCapabilities,
  mcpToolName,
  modelsMultiCapabilities,
  ptaasCapabilities,
  registry,
  scannersV2Capabilities,
} from '@panoptes/capabilities';
import { describe, expect, it } from 'vitest';
import {
  PARITY_V2_CAPABILITIES,
  alertSinkDeleteResultSchema,
  alertSinkDeliveriesListSchema,
  alertSinkTestResultSchema,
  alertSinkUpsertResultSchema,
  alertSinksListSchema,
  cloudAccountsListSchema,
  cloudResourcesListSchema,
  complianceEvidenceExportResultSchema,
  complianceScorecardSchema,
  complianceSlaListSchema,
  ctemPrioritiesListSchema,
  launchedScanJobsSchema,
  llmGuardrailAuditSchema,
  mitreCoverageSchema,
  modelsProviderKeyClearResultSchema,
  modelsProviderKeySetResultSchema,
  modelsProviderSelectResultSchema,
  modelsProviderTestResultSchema,
  modelsProvidersListSchema,
  pentestEngagementItemSchema,
  pentestEngagementsListSchema,
  pentestRetestsListSchema,
  postureChecksListSchema,
  pqcInventoryListSchema,
  pqcTlsProbesListSchema,
  ptaasAttestationExportSchema,
  ptaasEngagementDetailSchema,
  ptaasReportImportResultSchema,
  ptaasRetestRecordResultSchema,
  ptaasRetestRequestResultSchema,
  sbomSnapshotDetailSchema,
  sbomSnapshotsListSchema,
  scannerEnginesStatusSchema,
  threatModelGenerateResultSchema,
  threatModelListSchema,
} from '../apps/site/src/screens/parity-v2-api.js';

const byName = new Map(registry.map((cap) => [cap.name, cap] as const));

function requireCapability(name: string) {
  const cap = byName.get(name);
  if (!cap) throw new Error(`Capability ${name} is not registered in packages/capabilities`);
  return cap;
}

function wireJson<T>(value: T): unknown {
  return JSON.parse(JSON.stringify(value));
}

const SAMPLE_UUID = '11111111-1111-4111-8111-111111111111';
const SAMPLE_SHA = 'a'.repeat(64);
const SAMPLE_COMMIT = 'b'.repeat(40);
const SAMPLE_DATE = new Date('2026-12-19T12:00:00.000Z');

describe('Wave 2 capability registry & UI contract reconciliation', () => {
  it('registers all 48 Wave 2 capabilities with zero duplicate names or MCP tool collisions', () => {
    const wave2 = [
      ...scannersV2Capabilities,
      ...alertSinksCapabilities,
      ...modelsMultiCapabilities,
      ...complianceV2Capabilities,
      ...ctemThreatCapabilities,
      ...ptaasCapabilities,
    ];
    expect(wave2).toHaveLength(48);

    const names = registry.map((c) => c.name);
    expect(new Set(names).size).toBe(registry.length);

    const mcpNames = mcpCapabilities.map((c) => mcpToolName(c));
    expect(new Set(mcpNames).size).toBe(mcpCapabilities.length);

    for (const cap of wave2) {
      expect(byName.has(cap.name), `missing ${cap.name} in registry`).toBe(true);
    }
  });

  it('proves EVERY capability name in PARITY_V2_CAPABILITIES is registered in packages/capabilities', () => {
    const entries = Object.entries(PARITY_V2_CAPABILITIES);
    expect(entries.length).toBeGreaterThanOrEqual(32);
    for (const [key, capName] of entries) {
      expect(
        byName.has(capName),
        `PARITY_V2_CAPABILITIES.${key} references unregistered capability "${capName}"`
      ).toBe(true);
    }
  });

  it('validates every Wave 2 UI request payload against the exact backend capability input schema', () => {
    const validRequests: ReadonlyArray<readonly [string, unknown]> = [
      [PARITY_V2_CAPABILITIES.cloudAccountsList, {}],
      [
        PARITY_V2_CAPABILITIES.cloudAccountUpsert,
        {
          provider: 'aws',
          account_key: 'acme-prod-aws',
          display_name: 'Acme Cloud AWS',
          environment: 'production',
          enabled: true,
        },
      ],
      [PARITY_V2_CAPABILITIES.cloudResourcesList, { limit: 200 }],
      [PARITY_V2_CAPABILITIES.cloudChecksList, { limit: 200 }],
      [PARITY_V2_CAPABILITIES.cloudScanRun, { lane: 'all' }],
      [PARITY_V2_CAPABILITIES.cloudScanRun, { lane: 'cloud', cloud_account_id: SAMPLE_UUID }],
      [PARITY_V2_CAPABILITIES.scannerEnginesStatus, {}],
      [PARITY_V2_CAPABILITIES.sbomSnapshotsList, { limit: 100 }],
      [PARITY_V2_CAPABILITIES.sbomSnapshotGet, { id: SAMPLE_UUID }],
      [PARITY_V2_CAPABILITIES.sbomGenerateRun, {}],
      [PARITY_V2_CAPABILITIES.pqcSummaryGet, {}],
      [PARITY_V2_CAPABILITIES.pqcInventoryList, { limit: 200 }],
      [PARITY_V2_CAPABILITIES.pqcTlsProbesList, { limit: 100 }],
      [PARITY_V2_CAPABILITIES.pqcScanRun, { mode: 'all' }],
      [PARITY_V2_CAPABILITIES.modelsProvidersList, {}],
      [PARITY_V2_CAPABILITIES.modelsProviderSelect, { revision: 1, provider: 'anthropic' }],
      [
        PARITY_V2_CAPABILITIES.modelsProviderKeySet,
        { provider: 'ollama', endpoint_url: 'http://127.0.0.1:11434', zdr_enforced: true },
      ],
      [PARITY_V2_CAPABILITIES.modelsProviderKeyClear, { provider: 'ollama' }],
      [PARITY_V2_CAPABILITIES.modelsProviderTest, { provider: 'ollama' }],
      [PARITY_V2_CAPABILITIES.sinksList, {}],
      [
        PARITY_V2_CAPABILITIES.sinksUpsert,
        {
          kind: 'jira',
          name: 'secops-jira',
          enabled: true,
          min_severity: 'high',
          topics: ['finding', 'alert', 'case_opened', 'overdue', 'autoupdate'],
          target_config: { site_url: 'https://acme.atlassian.net', project_key: 'SEC' },
          secret: 'security-bot@example.com:ATATT3x123456789',
        },
      ],
      [PARITY_V2_CAPABILITIES.sinksTest, { id: SAMPLE_UUID }],
      [PARITY_V2_CAPABILITIES.sinksDelete, { id: SAMPLE_UUID }],
      [PARITY_V2_CAPABILITIES.sinksDeliveriesList, { limit: 25 }],
      [PARITY_V2_CAPABILITIES.complianceScorecardGet, {}],
      [PARITY_V2_CAPABILITIES.complianceSlaList, {}],
      [
        PARITY_V2_CAPABILITIES.complianceSlaSet,
        {
          framework: 'soc2',
          severity: 'critical',
          remediate_within_hours: 72,
          retest_within_hours: 24,
          escalate_at_pct: 80,
        },
      ],
      [PARITY_V2_CAPABILITIES.complianceEvidenceExport, { framework: 'soc2', format: 'markdown' }],
      [PARITY_V2_CAPABILITIES.ctemPrioritiesList, { limit: 100 }],
      [PARITY_V2_CAPABILITIES.ctemRecompute, {}],
      [PARITY_V2_CAPABILITIES.mitreCoverageGet, {}],
      [PARITY_V2_CAPABILITIES.mitreCoverageRefresh, {}],
      [PARITY_V2_CAPABILITIES.threatModelList, { limit: 25 }],
      [PARITY_V2_CAPABILITIES.threatModelGet, { id: SAMPLE_UUID }],
      [
        PARITY_V2_CAPABILITIES.threatModelGenerate,
        { scope_kind: 'workspace', scope_key: 'default' },
      ],
      [PARITY_V2_CAPABILITIES.guardrailsLlmMcpAudit, {}],
      [PARITY_V2_CAPABILITIES.ptaasEngagementsList, {}],
      [
        PARITY_V2_CAPABILITIES.ptaasEngagementCreate,
        {
          title: 'Q4 Gray-Box Audit',
          vendor_or_team: 'Northwind Security',
          methodology: 'gray_box',
          scope_summary: 'API and auth endpoints',
          target_repos: ['demo/api-service'],
          target_domains: ['api.example.com'],
        },
      ],
      [PARITY_V2_CAPABILITIES.ptaasEngagementUpdate, { id: SAMPLE_UUID, status: 'remediation' }],
      [PARITY_V2_CAPABILITIES.ptaasEngagementGet, { id: SAMPLE_UUID }],
      [
        PARITY_V2_CAPABILITIES.ptaasReportImport,
        {
          engagement_id: SAMPLE_UUID,
          repository: 'demo/api-service',
          workspace: '.',
          branch: 'main',
          commit_sha: SAMPLE_COMMIT,
          report: '{"runs":[]}',
        },
      ],
      [
        PARITY_V2_CAPABILITIES.ptaasRetestRequest,
        {
          engagement_id: SAMPLE_UUID,
          finding_id: SAMPLE_UUID,
          verification_mode: 'static_scan',
        },
      ],
      [
        PARITY_V2_CAPABILITIES.ptaasRetestRecord,
        {
          retest_id: SAMPLE_UUID,
          status: 'verified_fixed',
          evidence_summary: 'Verified on commit ' + SAMPLE_COMMIT,
          evidence_digest_sha256: SAMPLE_SHA,
        },
      ],
      [PARITY_V2_CAPABILITIES.ptaasRetestsList, { limit: 150 }],
      [
        PARITY_V2_CAPABILITIES.ptaasAttestationExport,
        { engagement_id: SAMPLE_UUID, format: 'markdown' },
      ],
    ];

    for (const [capName, payload] of validRequests) {
      const cap = requireCapability(capName);
      const parsed = cap.input.safeParse(payload);
      expect(
        parsed.success,
        `Input contract mismatch for ${capName}: ${parsed.success ? '' : JSON.stringify(parsed.error.issues)}`
      ).toBe(true);
    }
  });

  it('proves UI response decoders accept JSON-round-tripped backend capability output payloads', () => {
    const untrusted = (text: string) => ({ untrusted: true as const, text });

    const pairs: ReadonlyArray<{
      cap: string;
      backendOutput: unknown;
      uiSchema: { safeParse: (v: unknown) => { success: boolean; error?: unknown } };
    }> = [
      {
        cap: PARITY_V2_CAPABILITIES.cloudAccountsList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              provider: 'aws',
              account_key: 'acme-prod',
              display_name: untrusted('Acme Prod'),
              environment: 'production',
              scope_config: untrusted('{}'),
              enabled: true,
              last_scanned_at: SAMPLE_DATE,
              last_status: 'ok',
              created_by: null,
              created_at: SAMPLE_DATE,
              updated_at: SAMPLE_DATE,
            },
          ],
          next_cursor: null,
        },
        uiSchema: cloudAccountsListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.cloudResourcesList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              cloud_account_id: SAMPLE_UUID,
              asset_id: null,
              provider: 'aws',
              resource_kind: 'storage_bucket',
              resource_uid: untrusted('arn:aws:s3:::acme-ledger'),
              name: untrusted('acme-ledger'),
              region: untrusted('us-east-1'),
              exposure: 'private',
              crown_jewel: true,
              tags: untrusted('{}'),
              posture_attrs: untrusted('{}'),
              first_seen_at: SAMPLE_DATE,
              last_seen_at: SAMPLE_DATE,
            },
          ],
          next_cursor: null,
        },
        uiSchema: cloudResourcesListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.cloudChecksList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              cloud_account_id: SAMPLE_UUID,
              cloud_resource_id: SAMPLE_UUID,
              repo_id: null,
              engine: 'cspm',
              check_id: 'cspm:aws:s3_public',
              title: untrusted('Public S3 bucket'),
              severity: 'high',
              status: 'fail',
              finding_id: null,
              evidence: untrusted('{}'),
              checked_at: SAMPLE_DATE,
            },
          ],
          next_cursor: null,
        },
        uiSchema: postureChecksListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.cloudScanRun,
        backendOutput: {
          jobs: [{ id: SAMPLE_UUID, kind: 'posture.cloud', state: 'queued', deduplicated: false }],
        },
        uiSchema: launchedScanJobsSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.scannerEnginesStatus,
        backendOutput: {
          engines: [
            {
              engine: 'opengrep',
              pinned_version: '2.2.0',
              license: 'LGPL-2.1',
              job_kind: 'code.scan',
              status: 'ok',
              last_run_at: SAMPLE_DATE,
              last_success_at: SAMPLE_DATE,
              last_failure_at: null,
              last_failure_reason: null,
              partial_coverage: false,
              last_job_state: 'done',
              recent_failures: [],
            },
            {
              engine: 'trivy',
              pinned_version: '0.77.0',
              license: 'Apache-2.0',
              job_kind: 'code.scan',
              status: 'failing',
              last_run_at: SAMPLE_DATE,
              last_success_at: null,
              last_failure_at: SAMPLE_DATE,
              last_failure_reason: 'trivy_db_unavailable',
              partial_coverage: true,
              last_job_state: 'done',
              recent_failures: [
                {
                  repo_name: 'demo/api-service',
                  branch: 'main',
                  finished_at: SAMPLE_DATE,
                  reason: 'trivy_db_unavailable',
                },
              ],
            },
            {
              engine: 'gitleaks',
              pinned_version: '8.30.1',
              license: 'MIT',
              job_kind: 'code.scan',
              status: 'partial',
              last_run_at: SAMPLE_DATE,
              last_success_at: null,
              last_failure_at: null,
              last_failure_reason: 'truncated_tree',
              partial_coverage: true,
              last_job_state: 'done',
              recent_failures: [],
            },
            {
              engine: 'nuclei_passive',
              pinned_version: '3.11.1',
              license: 'MIT',
              job_kind: 'surface.nuclei_passive',
              status: 'not_run',
              last_run_at: null,
              last_success_at: null,
              last_failure_at: null,
              last_failure_reason: null,
              partial_coverage: false,
              last_job_state: null,
              recent_failures: [],
            },
          ],
        },
        uiSchema: scannerEnginesStatusSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.sbomSnapshotsList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              repo_id: SAMPLE_UUID,
              repo: 'demo/api-service',
              branch: 'main',
              commit_sha: SAMPLE_COMMIT,
              image_ref: null,
              format: 'cyclonedx_1_7',
              generator: 'syft',
              generator_version: '1.58.0',
              digest_sha256: SAMPLE_SHA,
              component_count: 42,
              license_summary: untrusted('{}'),
              vuln_summary: untrusted('{}'),
              created_at: SAMPLE_DATE,
            },
          ],
          next_cursor: null,
        },
        uiSchema: sbomSnapshotsListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.sbomSnapshotGet,
        backendOutput: {
          id: SAMPLE_UUID,
          repo_id: SAMPLE_UUID,
          repo: 'demo/api-service',
          branch: 'main',
          commit_sha: SAMPLE_COMMIT,
          image_ref: null,
          format: 'cyclonedx_1_7',
          generator: 'syft',
          generator_version: '1.58.0',
          digest_sha256: SAMPLE_SHA,
          component_count: 42,
          license_summary: untrusted('{}'),
          vuln_summary: untrusted('{}'),
          document: untrusted('{"bomFormat":"CycloneDX"}'),
          created_at: SAMPLE_DATE,
        },
        uiSchema: sbomSnapshotDetailSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.pqcInventoryList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              repo_id: SAMPLE_UUID,
              repo: 'demo/api-service',
              branch: 'main',
              source_path: untrusted('src/jwt.ts'),
              line_number: 12,
              asset_type: 'jwt',
              algorithm: untrusted('RS256'),
              key_size_bits: 2048,
              primitive: 'signature',
              pqc_status: 'vulnerable_2030',
              cnsa2_target: untrusted('ML-DSA-65'),
              rule_id: 'pqc:jwt-rs256',
              finding_id: null,
              observed_at: SAMPLE_DATE,
            },
          ],
          next_cursor: null,
        },
        uiSchema: pqcInventoryListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.pqcTlsProbesList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              domain_id: null,
              hostname: untrusted('api.example.com'),
              port: 443,
              tls_version: untrusted('TLSv1.3'),
              cipher_suite: untrusted('TLS_AES_256_GCM_SHA384'),
              key_exchange_group: untrusted('X25519MLKEM768'),
              key_exchange_code: 0x11ec,
              pqc_hybrid_negotiated: true,
              cert_sig_alg: untrusted('ecdsa-with-SHA384'),
              cert_key_alg: untrusted('EC'),
              cert_key_bits: 384,
              cnsa2_verdict: 'hybrid_ready',
              error: null,
              probed_at: SAMPLE_DATE,
            },
          ],
          next_cursor: null,
        },
        uiSchema: pqcTlsProbesListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.modelsProvidersList,
        backendOutput: {
          as_of: SAMPLE_DATE,
          revision: 1,
          enabled: false,
          active_provider: 'openrouter',
          ui_key_available: true,
          providers: [
            {
              provider: 'openrouter',
              display_name: 'OpenRouter',
              active: true,
              requires_api_key: true,
              key_present: false,
              key_source: 'none',
              key_masked: null,
              key_updated_at: null,
              endpoint_url: null,
              zdr_enforced: true,
              default_model: 'anthropic/claude-sonnet-5.5',
              last_check: null,
              last_checked_at: null,
            },
          ],
        },
        uiSchema: modelsProvidersListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.modelsProviderSelect,
        backendOutput: {
          revision: 2,
          active_provider: 'anthropic',
          key_present: true,
          changed_at: SAMPLE_DATE,
        },
        uiSchema: modelsProviderSelectResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.modelsProviderKeySet,
        backendOutput: {
          provider: 'anthropic',
          key_source: 'ui_encrypted',
          key_present: true,
          key_masked: 'sk-ant-...demo',
          key_fingerprint: SAMPLE_SHA,
          endpoint_url: null,
          zdr_enforced: true,
          default_model: null,
          updated_at: SAMPLE_DATE,
        },
        uiSchema: modelsProviderKeySetResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.modelsProviderKeyClear,
        backendOutput: {
          provider: 'anthropic',
          cleared: true,
          key_source: 'none',
          key_present: false,
        },
        uiSchema: modelsProviderKeyClearResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.modelsProviderTest,
        backendOutput: {
          provider: 'ollama',
          ready: true,
          key_source: 'none',
          zdr_enforced: true,
          check: 'ok',
          checked_at: SAMPLE_DATE,
        },
        uiSchema: modelsProviderTestResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.sinksList,
        backendOutput: {
          as_of: SAMPLE_DATE,
          ui_key_available: true,
          items: [
            {
              id: SAMPLE_UUID,
              kind: 'slack',
              name: untrusted('secops-slack'),
              enabled: true,
              min_severity: 'high',
              topics: ['finding', 'alert'],
              target_config: untrusted('{}'),
              last_delivery_at: null,
              last_error: null,
              created_by: null,
              created_at: SAMPLE_DATE,
              updated_at: SAMPLE_DATE,
              secret_present: true,
              secret_masked: 'hooks...demo',
              secret_updated_at: SAMPLE_DATE,
            },
          ],
        },
        uiSchema: alertSinksListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.sinksUpsert,
        backendOutput: {
          sink: {
            id: SAMPLE_UUID,
            kind: 'slack',
            name: untrusted('secops-slack'),
            enabled: true,
            min_severity: 'high',
            topics: ['finding'],
            target_config: untrusted('{}'),
            last_delivery_at: null,
            last_error: null,
            created_by: null,
            created_at: SAMPLE_DATE,
            updated_at: SAMPLE_DATE,
            secret_present: true,
            secret_masked: 'hooks...demo',
            secret_updated_at: SAMPLE_DATE,
          },
          secret_fingerprint: SAMPLE_SHA,
        },
        uiSchema: alertSinkUpsertResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.sinksTest,
        backendOutput: {
          delivery_id: SAMPLE_UUID,
          sink_id: SAMPLE_UUID,
          dedup_key: 'test:1',
          status: 'queued',
        },
        uiSchema: alertSinkTestResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.sinksDelete,
        backendOutput: { id: SAMPLE_UUID, deleted: true, secret_cleared: true },
        uiSchema: alertSinkDeleteResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.sinksDeliveriesList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              sink_id: SAMPLE_UUID,
              notice_id: null,
              subject_kind: 'test',
              subject_id: null,
              dedup_key: untrusted('test:1'),
              status: 'sent',
              http_status: 200,
              external_ref: null,
              attempts: 1,
              error_class: null,
              delivered_at: SAMPLE_DATE,
            },
          ],
          next_cursor: null,
        },
        uiSchema: alertSinkDeliveriesListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.complianceScorecardGet,
        backendOutput: {
          as_of: SAMPLE_DATE,
          note: 'Automated summary.',
          frameworks: [
            {
              framework: 'soc2',
              name: 'SOC 2',
              version: '2017',
              url: 'https://example.com/soc2',
              description: 'Trust Services Criteria',
              total_controls: 1,
              pass_controls: 0,
              fail_controls: 0,
              warn_controls: 0,
              not_run_controls: 1,
              readiness_pct: 0,
              open_findings: 0,
              sla_breaches: 0,
              sla_at_risk: 0,
              milestones: [],
              controls: [
                {
                  control_id: 'CC6.1',
                  control_title: untrusted('Logical access'),
                  category: 'Security',
                  description: 'Access control',
                  status: 'not_run',
                  desk_control_id: null,
                  desk_approved_evidence: 0,
                  evidence_count: 0,
                  open_findings: 0,
                  accepted_risk_findings: 0,
                  sla_breaches: 0,
                  sla_at_risk: 0,
                  posture_passed: 0,
                  posture_failed: 0,
                  posture_warned: 0,
                  rule_prefixes: ['ciem:'],
                  by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
                },
              ],
            },
          ],
        },
        uiSchema: complianceScorecardSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.complianceSlaList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              framework: null,
              severity: 'critical',
              remediate_within_hours: 72,
              retest_within_hours: 24,
              escalate_at_pct: 80,
              updated_by: null,
              updated_at: SAMPLE_DATE,
            },
          ],
        },
        uiSchema: complianceSlaListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.complianceEvidenceExport,
        backendOutput: {
          export: {
            id: SAMPLE_UUID,
            framework: 'soc2',
            format: 'markdown',
            digest_sha256: SAMPLE_SHA,
            summary: untrusted('{}'),
            created_by: null,
            created_at: SAMPLE_DATE,
          },
          filename: 'panoptes-compliance-soc2-2026-12-19.md',
          digest_sha256: SAMPLE_SHA,
          note: 'Not an external attestation.',
          content: untrusted('# Evidence'),
        },
        uiSchema: complianceEvidenceExportResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.ctemPrioritiesList,
        backendOutput: {
          items: [
            {
              finding_id: SAMPLE_UUID,
              composite_score: 88.5,
              blast_radius_nodes: 4,
              reachable_crown_jewels: 2,
              crown_jewel_weight: 1.5,
              exposure_multiplier: 1.75,
              sla_due_at: SAMPLE_DATE,
              sla_breached: true,
              factors: untrusted('{}'),
              computed_at: SAMPLE_DATE,
              title: untrusted('Unauthenticated API route'),
              severity: 'critical',
              status: 'open',
              source: 'scanner',
              rule_id: 'panoptes:supabase-verify-jwt-off',
              asset_key: 'repo:demo/api-service',
            },
          ],
          next_cursor: null,
        },
        uiSchema: ctemPrioritiesListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.mitreCoverageGet,
        backendOutput: {
          stored: false,
          snapshot: null,
          coverage: {
            framework_version: 'enterprise-v16',
            url: 'https://attack.mitre.org/',
            total_rules_yaml: 17,
            enabled_rules_count: 5,
            total_techniques: 1,
            covered_techniques: 1,
            partial_techniques: 0,
            blind_spot_techniques: 0,
            coverage_pct: 100,
            tactics: [
              {
                id: 'TA0006',
                name: 'Credential Access',
                short_name: 'credential-access',
                total_techniques: 1,
                covered: 1,
                partial: 0,
                blind_spot: 0,
                coverage_pct: 100,
              },
            ],
            techniques: [
              {
                id: 'T1528',
                name: 'Steal Application Access Token',
                tactics: ['TA0006'],
                status: 'covered',
                active_rules: 1,
                installed_rules: 1,
                posture_signals: 0,
                rules: [
                  {
                    key: 'share_token_probing',
                    title: 'Share token probing',
                    severity: 'medium',
                    installed: true,
                    enabled: true,
                    last_run_at: null,
                  },
                ],
                recommendation: 'Monitor token usage.',
              },
            ],
            blind_spot_recommendations: [],
            unmapped_rules: [],
          },
        },
        uiSchema: mitreCoverageSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.threatModelList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              scope_kind: 'workspace',
              scope_key: 'default',
              generator: 'deterministic',
              model_call_id: null,
              stride_matrix: untrusted('{"categories":[]}'),
              tabletop_scenarios: untrusted('[]'),
              llm_mcp_audit: untrusted('{"checks":[]}'),
              evidence_hash: SAMPLE_SHA,
              created_by: null,
              created_at: SAMPLE_DATE,
            },
          ],
          next_cursor: null,
        },
        uiSchema: threatModelListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.threatModelGenerate,
        backendOutput: {
          snapshot: {
            id: SAMPLE_UUID,
            scope_kind: 'workspace',
            scope_key: 'default',
            generator: 'deterministic',
            model_call_id: null,
            stride_matrix: untrusted('{"categories":[]}'),
            tabletop_scenarios: untrusted('[]'),
            llm_mcp_audit: untrusted('{"checks":[]}'),
            evidence_hash: SAMPLE_SHA,
            created_by: null,
            created_at: SAMPLE_DATE,
          },
          stride_matrix: {
            scope_kind: 'workspace',
            scope_key: 'default',
            generated_at: SAMPLE_DATE.toISOString(),
            safety_statement: 'Defensive only.',
            posture_counts: {
              active_assets: 0,
              open_findings: 0,
              open_attack_paths: 0,
              ciem_overly_permissive: 0,
              dspm_public_sensitive: 0,
              cloud_public_resources: 0,
              failed_posture_checks: 0,
              pqc_vulnerable_assets: 0,
              mitre_blind_spots: 0,
            },
            categories: [
              'spoofing',
              'tampering',
              'repudiation',
              'information_disclosure',
              'denial_of_service',
              'elevation_of_privilege',
            ].map((category) => ({
              category,
              title: category,
              risk_level: 'not_assessed',
              signal_count: 0,
              threats: [],
              existing_controls: [],
              control_gaps: [],
              defensive_mitigations: [],
            })),
            llm_narrative: null,
          },
          tabletop_scenarios: [],
          llm_mcp_audit: {
            audited_at: SAMPLE_DATE.toISOString(),
            score_pct: 100,
            passed: 1,
            warned: 0,
            failed: 0,
            not_run: 0,
            inventory: {
              ai_enabled: false,
              active_provider: 'openrouter',
              configured_providers: 0,
              zdr_enforced_providers: 0,
              repos_with_ai_surface: 0,
              ai_functions: 0,
              ai_write_tools: 0,
              mcp_tools_discovered: 0,
              open_ai_mcp_findings: 0,
            },
            checks: [],
          },
        },
        uiSchema: threatModelGenerateResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.guardrailsLlmMcpAudit,
        backendOutput: {
          checks_recorded: 1,
          findings_recorded: 0,
          scorecard: {
            audited_at: SAMPLE_DATE.toISOString(),
            score_pct: 100,
            passed: 1,
            warned: 0,
            failed: 0,
            not_run: 0,
            inventory: {
              ai_enabled: false,
              active_provider: 'openrouter',
              configured_providers: 0,
              zdr_enforced_providers: 0,
              repos_with_ai_surface: 0,
              ai_functions: 0,
              ai_write_tools: 0,
              mcp_tools_discovered: 0,
              open_ai_mcp_findings: 0,
            },
            checks: [
              {
                check_id: 'owasp_llm:llm01_prompt_injection',
                control_id: 'LLM01',
                title: 'Prompt injection boundary',
                severity: 'high',
                status: 'pass',
                detail: 'Untrusted delimiters active.',
                recommendation: 'Keep untrusted delimiters.',
              },
            ],
          },
        },
        uiSchema: llmGuardrailAuditSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.ptaasEngagementsList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              title: untrusted('Q4 Audit'),
              vendor_or_team: untrusted('Northwind Security'),
              methodology: 'gray_box',
              scope_summary: untrusted('API scope'),
              target_repos: [untrusted('demo/api-service')],
              target_domains: [untrusted('api.example.com')],
              status: 'planned',
              started_at: null,
              ended_at: null,
              report_digest_sha256: null,
              intake_report_id: null,
              created_by: null,
              created_at: SAMPLE_DATE,
              updated_at: SAMPLE_DATE,
            },
          ],
          next_cursor: null,
        },
        uiSchema: pentestEngagementsListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.ptaasEngagementCreate,
        backendOutput: {
          id: SAMPLE_UUID,
          title: untrusted('Q4 Audit'),
          vendor_or_team: untrusted('Northwind Security'),
          methodology: 'gray_box',
          scope_summary: untrusted('API scope'),
          target_repos: [],
          target_domains: [],
          status: 'planned',
          started_at: null,
          ended_at: null,
          report_digest_sha256: null,
          intake_report_id: null,
          created_by: null,
          created_at: SAMPLE_DATE,
          updated_at: SAMPLE_DATE,
        },
        uiSchema: pentestEngagementItemSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.ptaasEngagementGet,
        backendOutput: {
          engagement: {
            id: SAMPLE_UUID,
            title: untrusted('Q4 Audit'),
            vendor_or_team: untrusted('Northwind Security'),
            methodology: 'gray_box',
            scope_summary: untrusted('API scope'),
            target_repos: [],
            target_domains: [],
            status: 'remediation',
            started_at: null,
            ended_at: null,
            report_digest_sha256: null,
            intake_report_id: null,
            created_by: null,
            created_at: SAMPLE_DATE,
            updated_at: SAMPLE_DATE,
          },
          metrics: {
            total_findings: 1,
            open_findings: 1,
            fixed_findings: 0,
            accepted_risk_findings: 0,
            sla_breached: 0,
            sla_at_risk: 0,
            retests_total: 0,
            retests_verified_fixed: 0,
            retests_still_vulnerable: 0,
            retests_pending: 0,
            by_severity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
          },
          findings: [],
          retests: [],
        },
        uiSchema: ptaasEngagementDetailSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.ptaasReportImport,
        backendOutput: {
          engagement: {
            id: SAMPLE_UUID,
            title: untrusted('Q4 Audit'),
            vendor_or_team: untrusted('Northwind Security'),
            methodology: 'gray_box',
            scope_summary: untrusted('API scope'),
            target_repos: [],
            target_domains: [],
            status: 'remediation',
            started_at: null,
            ended_at: null,
            report_digest_sha256: SAMPLE_SHA,
            intake_report_id: SAMPLE_UUID,
            created_by: null,
            created_at: SAMPLE_DATE,
            updated_at: SAMPLE_DATE,
          },
          intake_report_id: SAMPLE_UUID,
          format: 'sarif',
          channel: untrusted('sarif'),
          digest: SAMPLE_SHA,
          reused: false,
          imported_count: 1,
          created_findings: 1,
          skipped: 0,
          duplicates: 0,
          finding_ids: [SAMPLE_UUID],
        },
        uiSchema: ptaasReportImportResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.ptaasRetestRequest,
        backendOutput: {
          retest: {
            id: SAMPLE_UUID,
            engagement_id: SAMPLE_UUID,
            finding_id: SAMPLE_UUID,
            verification_mode: 'static_scan',
            scan_job_id: SAMPLE_UUID,
            status: 'requested',
            requested_by: null,
            verified_by: null,
            evidence_summary: null,
            evidence_digest_sha256: null,
            requested_at: SAMPLE_DATE,
            completed_at: null,
          },
          queued_scan_kind: 'code.scan',
        },
        uiSchema: ptaasRetestRequestResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.ptaasRetestRecord,
        backendOutput: {
          retest: {
            id: SAMPLE_UUID,
            engagement_id: SAMPLE_UUID,
            finding_id: SAMPLE_UUID,
            verification_mode: 'static_scan',
            scan_job_id: SAMPLE_UUID,
            status: 'verified_fixed',
            requested_by: null,
            verified_by: null,
            evidence_summary: untrusted('Verified fixed'),
            evidence_digest_sha256: SAMPLE_SHA,
            requested_at: SAMPLE_DATE,
            completed_at: SAMPLE_DATE,
          },
          finding_status: 'fixed',
        },
        uiSchema: ptaasRetestRecordResultSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.ptaasRetestsList,
        backendOutput: {
          items: [
            {
              id: SAMPLE_UUID,
              engagement_id: SAMPLE_UUID,
              finding_id: SAMPLE_UUID,
              verification_mode: 'manual_attestation',
              scan_job_id: null,
              status: 'requested',
              requested_by: null,
              verified_by: null,
              evidence_summary: null,
              evidence_digest_sha256: null,
              requested_at: SAMPLE_DATE,
              completed_at: null,
            },
          ],
          next_cursor: null,
        },
        uiSchema: pentestRetestsListSchema,
      },
      {
        cap: PARITY_V2_CAPABILITIES.ptaasAttestationExport,
        backendOutput: {
          engagement_id: SAMPLE_UUID,
          format: 'markdown',
          filename: 'panoptes-pentest-attestation-11111111-2026-12-19.md',
          digest_sha256: SAMPLE_SHA,
          note: 'Internal remediation record.',
          content: untrusted('# Attestation'),
        },
        uiSchema: ptaasAttestationExportSchema,
      },
    ];

    for (const { cap, backendOutput, uiSchema } of pairs) {
      const capability = requireCapability(cap);
      const checkedBackend = capability.output.safeParse(backendOutput);
      expect(
        checkedBackend.success,
        `Sample output violates backend schema for ${cap}: ${checkedBackend.success ? '' : JSON.stringify(checkedBackend.error.issues)}`
      ).toBe(true);
      const decodedUi = uiSchema.safeParse(wireJson(backendOutput));
      expect(
        decodedUi.success,
        `UI decoder failed on backend wire JSON for ${cap}: ${decodedUi.success ? '' : JSON.stringify(decodedUi.error)}`
      ).toBe(true);
    }
  });
});
