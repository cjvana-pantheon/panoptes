import { describe, expect, it } from 'vitest';
import { readReportContainer } from './intake.js';
import {
  CYCLONEDX_1_6_SCHEMA,
  CYCLONEDX_1_6_SPEC_VERSION,
  SARIF_2_1_0_SCHEMA,
  SARIF_2_1_0_VERSION,
  type ExportableFinding,
  exportFindingsToCycloneDxVex,
  exportFindingsToSarif,
  sanitizeExportText,
} from './sarif-export.js';

describe('exportFindingsToSarif', () => {
  it('produces strict SARIF 2.1.0 with deduplicated rules, physical locations, fingerprints, and composite risk properties', () => {
    const findings: ExportableFinding[] = [
      {
        id: '11111111-1111-4111-8111-111111111111',
        fingerprint: 'fp-sqli-1',
        rule_id: 'panoptes:sql-injection',
        rule_name: 'SQL Injection',
        title: 'Unsanitized query interpolation in order lookup',
        description: 'User input flows into raw SQL statement.',
        severity: 'critical',
        status: 'open',
        path: './apps\\api/src/orders.ts',
        start_line: 48,
        start_column: 12,
        end_line: 50,
        asset_key: 'repo:northwind/ledger',
        branch: 'main',
        cwes: ['CWE-89'],
        tags: ['sqli', 'owasp-a03'],
        riskInput: {
          inKev: true,
          internetExposed: true,
          reachability: 'direct_reachable',
        },
      },
      {
        id: '22222222-2222-4222-8222-222222222222',
        rule_id: 'panoptes:sql-injection',
        title: 'Unsanitized query interpolation in invoice search',
        severity: 'high',
        status: 'false_positive',
        suppressed_reason: 'Parameterized via prepared statement wrapper.',
        path: '../../etc/passwd/../../../apps/api/src/invoices.ts?token=secret123',
        start_line: 91,
        asset_key: 'repo:northwind/ledger',
        cwes: [89],
      },
      {
        id: '33333333-3333-4333-8333-333333333333',
        rule_id: 'panoptes:weak-tls',
        title: 'Legacy TLS 1.1 cipher enabled',
        severity: 'medium',
        status: 'accepted_risk',
        suppressed_reason: 'Mitigated behind edge WAF allowlist until Q3 cutover.',
        asset_key: 'site:api.example.com',
      },
      {
        id: '44444444-4444-4444-8444-444444444444',
        rule_id: 'panoptes:debug-banner',
        title: 'Server header exposes version',
        severity: 'info',
        status: 'retired',
        asset_key: 'host:legacy-batch-01',
      },
    ];

    const sarif = exportFindingsToSarif(findings, {
      toolName: 'Panoptes',
      toolVersion: '2.0.0',
      informationUri: 'https://example.com/panoptes',
      generatedAt: '2026-06-01T12:00:00Z',
      repository: 'https://github.com/northwind/ledger',
      commitSha: 'a'.repeat(40),
    });

    expect(sarif.$schema).toBe(SARIF_2_1_0_SCHEMA);
    expect(sarif.version).toBe(SARIF_2_1_0_VERSION);
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0];
    expect(run.tool.driver.name).toBe('Panoptes');
    expect(run.tool.driver.version).toBe('2.0.0');
    expect(run.invocations[0].executionSuccessful).toBe(true);
    expect(run.versionControlProvenance?.[0].revisionId).toBe('a'.repeat(40));

    // Rules are strictly deduplicated: 4 results across 3 unique rules.
    expect(run.tool.driver.rules).toHaveLength(3);
    expect(run.tool.driver.rules.map((r) => r.id)).toEqual([
      'panoptes:sql-injection',
      'panoptes:weak-tls',
      'panoptes:debug-banner',
    ]);

    expect(run.results).toHaveLength(4);
    const first = run.results[0];
    expect(first?.ruleId).toBe('panoptes:sql-injection');
    expect(first?.ruleIndex).toBe(0);
    expect(first?.level).toBe('error');
    expect(first?.properties['security-severity']).toBe('9.5');
    expect(first?.properties.panoptesRiskScore).toBe(98); // 55 + 25 + 12 + 6
    expect(first?.properties.panoptesRiskTier).toBe('p0_immediate');
    expect(first?.properties.panoptesRiskFactors.length).toBe(4);
    expect(first?.locations[0].physicalLocation.artifactLocation.uri).toBe(
      'apps/api/src/orders.ts'
    );
    expect(first?.locations[0].physicalLocation.region).toEqual({
      startLine: 48,
      startColumn: 12,
      endLine: 50,
    });
    expect(first?.partialFingerprints.primaryLocationLineHash).toMatch(/^[0-9a-f]{64}$/);
    expect(first?.partialFingerprints.panoptesFingerprint).toBe('fp-sqli-1');

    // Second finding shares ruleIndex 0, has traversal & query stripped, and carries suppression.
    const second = run.results[1];
    expect(second?.ruleIndex).toBe(0);
    expect(second?.locations[0].physicalLocation.artifactLocation.uri).not.toContain('..');
    expect(second?.locations[0].physicalLocation.artifactLocation.uri).not.toContain('secret123');
    expect(second?.suppressions?.[0]).toEqual({
      kind: 'external',
      status: 'accepted',
      justification: 'Parameterized via prepared statement wrapper.',
    });

    // Third & fourth map medium -> warning and info -> none.
    expect(run.results[2]?.level).toBe('warning');
    expect(run.results[2]?.suppressions?.[0]?.justification).toContain('Risk accepted');
    expect(run.results[3]?.level).toBe('none');
    expect(run.results[3]?.suppressions?.[0]?.justification).toContain('Asset retired');

    // Recognized by Panoptes's own intake report container parser.
    const container = readReportContainer(JSON.stringify(sarif));
    expect('format' in container && container.format).toBe('sarif');
  });
});

describe('exportFindingsToCycloneDxVex', () => {
  it('maps every Panoptes status accurately in CycloneDX 1.6 VEX and never counts retired as resolved', () => {
    const basePkg = {
      ecosystem: 'npm',
      package: 'demo-http-client',
      package_version: '2.4.1',
    };

    const findings: ExportableFinding[] = [
      {
        rule_id: 'CVE-2025-0001',
        cve: 'CVE-2025-0001',
        title: 'Open unconfirmed SSRF advisory',
        severity: 'high',
        status: 'open',
        cwes: ['CWE-918'],
        ...basePkg,
      },
      {
        rule_id: 'CVE-2025-0002',
        cve: 'CVE-2025-0002',
        title: 'Open KEV actively exploited RCE',
        severity: 'critical',
        status: 'open',
        riskInput: { inKev: true },
        ...basePkg,
      },
      {
        rule_id: 'CVE-2025-0003',
        cve: 'CVE-2025-0003',
        title: 'Triaged confirmed prototype pollution',
        severity: 'high',
        status: 'triaged',
        ...basePkg,
      },
      {
        rule_id: 'CVE-2025-0004',
        cve: 'CVE-2025-0004',
        title: 'Patch merged on staging awaiting prod promotion',
        severity: 'medium',
        status: 'awaiting_promotion',
        ...basePkg,
      },
      {
        rule_id: 'CVE-2025-0005',
        cve: 'CVE-2025-0005',
        title: 'Patched header injection',
        severity: 'high',
        status: 'fixed',
        resolution_reason: 'Upgraded to 2.4.2 in release v1.9.',
        ...basePkg,
      },
      {
        rule_id: 'CVE-2025-0006',
        cve: 'CVE-2025-0006',
        title: 'False positive regex ReDoS alert',
        severity: 'medium',
        status: 'false_positive',
        suppressed_reason: 'Vulnerable code path is unused in strict parser mode.',
        ...basePkg,
      },
      {
        rule_id: 'CVE-2025-0007',
        cve: 'CVE-2025-0007',
        title: 'Accepted risk legacy cipher on isolated intranet',
        severity: 'medium',
        status: 'accepted_risk',
        suppressed_reason: 'Protected behind mTLS gateway.',
        ...basePkg,
      },
      {
        rule_id: 'CVE-2025-0008',
        cve: 'CVE-2025-0008',
        title: 'Finding on decommissioned worker service',
        severity: 'critical',
        status: 'retired',
        resolution_reason: 'Service decommissioned on 2026-05-01.',
        ecosystem: 'pypi',
        package: 'legacy-worker',
        package_version: '0.9.0',
      },
      {
        rule_id: 'CVE-2025-0009',
        cve: 'CVE-2025-0009',
        title: 'Open finding whose asset was retired',
        severity: 'high',
        status: 'open',
        assetRetired: true,
        ecosystem: 'cargo',
        package: 'old-daemon',
        package_version: '1.0.0',
      },
    ];

    const vex = exportFindingsToCycloneDxVex(findings, {
      toolName: 'Panoptes',
      toolVersion: '2.0.0',
      timestamp: '2026-06-01T12:00:00Z',
      subject: { name: 'Northwind Ledger', version: '4.2.0', type: 'application' },
    });

    expect(vex.$schema).toBe(CYCLONEDX_1_6_SCHEMA);
    expect(vex.bomFormat).toBe('CycloneDX');
    expect(vex.specVersion).toBe(CYCLONEDX_1_6_SPEC_VERSION);
    expect(vex.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/);
    expect(vex.metadata.component).toEqual({
      type: 'application',
      name: 'Northwind Ledger',
      version: '4.2.0',
    });

    // Deduplicated components: 3 unique packages referenced by 9 vulnerabilities.
    expect(vex.components).toHaveLength(3);
    const componentRefs = new Set(vex.components.map((c) => c['bom-ref']));
    for (const v of vex.vulnerabilities) {
      expect(componentRefs.has(v.affects[0].ref)).toBe(true);
    }
    expect(vex.components[0]?.purl).toBe('pkg:npm/demo-http-client@2.4.1');

    const byId = new Map(vex.vulnerabilities.map((v) => [v.id, v]));

    // open -> in_triage (affected), open + KEV -> exploitable (affected)
    expect(byId.get('CVE-2025-0001')?.analysis.state).toBe('in_triage');
    expect(byId.get('CVE-2025-0001')?.cwes).toEqual([918]);
    expect(byId.get('CVE-2025-0001')?.affects[0].versions?.[0].status).toBe('affected');

    expect(byId.get('CVE-2025-0002')?.analysis.state).toBe('exploitable');
    expect(byId.get('CVE-2025-0002')?.affects[0].versions?.[0].status).toBe('affected');

    // triaged -> exploitable (affected)
    expect(byId.get('CVE-2025-0003')?.analysis.state).toBe('exploitable');
    expect(byId.get('CVE-2025-0003')?.affects[0].versions?.[0].status).toBe('affected');

    // awaiting_promotion -> in_triage with update response (affected)
    expect(byId.get('CVE-2025-0004')?.analysis.state).toBe('in_triage');
    expect(byId.get('CVE-2025-0004')?.analysis.response).toEqual(['update']);
    expect(byId.get('CVE-2025-0004')?.affects[0].versions?.[0].status).toBe('affected');

    // fixed -> resolved (unaffected)
    expect(byId.get('CVE-2025-0005')?.analysis.state).toBe('resolved');
    expect(byId.get('CVE-2025-0005')?.affects[0].versions?.[0].status).toBe('unaffected');

    // false_positive -> false_positive with detail (unaffected)
    expect(byId.get('CVE-2025-0006')?.analysis.state).toBe('false_positive');
    expect(byId.get('CVE-2025-0006')?.analysis.detail).toContain('strict parser mode');
    expect(byId.get('CVE-2025-0006')?.affects[0].versions?.[0].status).toBe('unaffected');

    // accepted_risk -> not_affected + protected_at_perimeter + will_not_fix + clearly distinguished detail
    const accepted = byId.get('CVE-2025-0007');
    expect(accepted?.analysis.state).toBe('not_affected');
    expect(accepted?.analysis.justification).toBe('protected_at_perimeter');
    expect(accepted?.analysis.response).toEqual(['will_not_fix']);
    expect(accepted?.analysis.detail).toContain('Accepted risk');
    expect(accepted?.properties.find((p) => p.name === 'panoptes:status')?.value).toBe(
      'accepted_risk'
    );

    // retired (explicit status and assetRetired flag) -> not_affected + code_not_reachable, NEVER resolved!
    for (const retiredId of ['CVE-2025-0008', 'CVE-2025-0009']) {
      const retired = byId.get(retiredId);
      expect(retired?.analysis.state).toBe('not_affected');
      expect(retired?.analysis.state).not.toBe('resolved');
      expect(retired?.analysis.state).not.toBe('resolved_with_pedigree');
      expect(retired?.analysis.justification).toBe('code_not_reachable');
      expect(retired?.analysis.detail.toLowerCase()).toContain('decommissioned');
      expect(retired?.properties.find((p) => p.name === 'panoptes:status')?.value).toBe('retired');
    }

    // Recognized by Panoptes's own intake report container parser.
    const container = readReportContainer(JSON.stringify(vex));
    expect('format' in container && container.format).toBe('cyclonedx');
  });
});

describe('SARIF and CycloneDX VEX sanitization and redaction guarantees', () => {
  it('redacts secrets, tokens, PEM blocks, JWTs, URL credentials, and raw evidence without corrupting CVE/CWE IDs', () => {
    const fakeGithubToken = ['ghp', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6'].join('_');
    const fakeAwsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const fakeStripeKey = ['sk', 'live', '51H8xY2zAbCdEfGhIjKlMnOpQr'].join('_');
    const fakeJwt = [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiIxMjM0NTY3ODkwIn0',
      'signaturePart1234567890',
    ].join('.');
    const fakePem = [
      '-----BEGIN RSA PRIVATE KEY-----',
      'MIIEowIBAAKCAQEA1234567890abcdef',
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');
    const fakeEvidenceSecret = ['npm', 'SecretTokenValue9988776655443322'].join('_');

    const leakyFinding: ExportableFinding = {
      rule_id: 'panoptes:secret-exposure',
      cve: 'CVE-2025-42424',
      cwes: ['CWE-798'],
      title: `Leaked credentials in config (${fakeGithubToken}) for CVE-2025-42424`,
      description: [
        `Authorization: Bearer superSecretBearerToken998877`,
        `Cookie: session=topSecretCookieValue`,
        `URL https://dbadmin:hunter2pass@db.example.com/prod?api_key=querySecret999`,
        `password="inlinePasswordValue"`,
        `AWS=${fakeAwsKey}`,
        `Stripe=${fakeStripeKey}`,
        `JWT=${fakeJwt}`,
        fakePem,
      ].join(' | '),
      remediation: 'Rotate credentials and move secrets to server-side vault.',
      suppressed_reason: `Verified rotated key ${fakeStripeKey} and token ${fakeGithubToken}`,
      severity: 'critical',
      status: 'accepted_risk',
      path: 'apps/api/src/config.ts',
      start_line: 14,
      ecosystem: 'npm',
      package: 'acme-config',
      package_version: '1.0.0',
      evidence: {
        matched_text: fakeEvidenceSecret,
        raw_token: fakeGithubToken,
      },
    };

    const sarifJson = JSON.stringify(exportFindingsToSarif([leakyFinding]));
    const vexJson = JSON.stringify(exportFindingsToCycloneDxVex([leakyFinding]));

    const forbiddenSecrets = [
      fakeGithubToken,
      fakeAwsKey,
      fakeStripeKey,
      fakeJwt,
      'MIIEowIBAAKCAQEA',
      'superSecretBearerToken998877',
      'topSecretCookieValue',
      'hunter2pass',
      'querySecret999',
      'inlinePasswordValue',
      fakeEvidenceSecret,
    ];

    for (const secret of forbiddenSecrets) {
      expect(sarifJson).not.toContain(secret);
      expect(vexJson).not.toContain(secret);
    }

    // Legitimate identifiers remain intact.
    expect(sarifJson).toContain('CVE-2025-42424');
    expect(sarifJson).toContain('CWE-798');
    expect(sarifJson).toContain('apps/api/src/config.ts');
    expect(sarifJson).toContain('[REDACTED]');

    expect(vexJson).toContain('CVE-2025-42424');
    expect(vexJson).toContain('[REDACTED]');

    // Control and bidi override characters are stripped cleanly.
    const bidiCleaned = sanitizeExportText('safe\u202Eevil\u0000text');
    expect(bidiCleaned).toBe('safeeviltext');

    // Adversarial repetitive URI / PEM inputs stay strictly linear-time (ReDoS-safe).
    const adversarial = exportFindingsToSarif([
      {
        rule_id: 'panoptes:redos-check',
        title: '-----BEGIN '.repeat(500),
        severity: 'low',
        path: 'src/index.ts' + '#'.repeat(20_000),
      },
    ]);
    expect(adversarial.runs[0].results[0]?.locations[0].physicalLocation.artifactLocation.uri).toBe(
      'src/index.ts'
    );
  });
});
