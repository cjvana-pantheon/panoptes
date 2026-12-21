// Exhaustive tests for Panoptes "Harvest-Now, Decrypt-Later" (HNDL) Cryptographic Lifespan &
// Data-Sensitivity Urgency Scanner (`hndl.ts`) and its integration with `cbom.ts` and `tls-probe.ts`.

import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { readReportContainer } from '@panoptes/core/intake';
import { describe, expect, it } from 'vitest';
import { buildCbomDocument, scanPqcFiles, scanPqcFilesWithHndl } from './cbom.js';
import {
  HNDL_MAX_POLICY_BYTES,
  HNDL_POLICY_FILENAME,
  HNDL_SARIF_SCHEMA_URI,
  HndlPolicyError,
  assessHndlExposure,
  classifyDataSensitivity,
  computeMoscaMargin,
  formatHndlRoadmapMarkdown,
  hndlToSarif,
  loadHndlPolicySync,
  matchGlobPattern,
  normalizePosixPath,
  parseHndlPolicy,
  parseHndlPolicyText,
  tlsEndpointSarifUri,
} from './hndl.js';
import {
  evaluateTlsHandshake,
  evaluateTlsHandshakeWithHndl,
  type TlsHandshakeReading,
  type TlsProbeResult,
} from './tls-probe.js';

const FIXED_NOW = new Date('2026-12-19T12:00:00.000Z');

function makeTlsReading(overrides: Partial<TlsHandshakeReading>): TlsHandshakeReading {
  return {
    hostname: 'api.northwind.example',
    port: 443,
    tlsVersion: 'TLSv1.3',
    cipherSuite: 'TLS_AES_256_GCM_SHA384',
    keyExchangeGroup: 'X25519',
    keyExchangeCode: 0x001d,
    certSigAlg: 'ecdsa-with-SHA384',
    certKeyAlg: 'EC-P-384',
    certKeyBits: 384,
    error: null,
    ...overrides,
  };
}

function assertPureAscii(text: string): void {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    const ok = code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126);
    if (!ok) {
      throw new Error(`Non-ASCII character code ${code} at index ${i}`);
    }
  }
}

describe('Mosca theorem math and policy posture boundaries', () => {
  it('computes exact Mosca margin (X + Y - Z) and horizon flags', () => {
    expect(computeMoscaMargin(10, 2, 7)).toEqual({
      shelfLifeYears: 10,
      migrationLeadYears: 2,
      threatHorizonYears: 7,
      moscaMarginYears: 5,
      exceedsHorizon: true,
      meetsOrExceedsHorizon: true,
    });
    expect(computeMoscaMargin(5, 2, 7)).toEqual({
      shelfLifeYears: 5,
      migrationLeadYears: 2,
      threatHorizonYears: 7,
      moscaMarginYears: 0,
      exceedsHorizon: false,
      meetsOrExceedsHorizon: true,
    });
    expect(computeMoscaMargin(4.9, 2, 7)).toEqual({
      shelfLifeYears: 4.9,
      migrationLeadYears: 2,
      threatHorizonYears: 7,
      moscaMarginYears: -0.1,
      exceedsHorizon: false,
      meetsOrExceedsHorizon: false,
    });
  });

  it('transitions confidentiality assets cleanly across Mosca boundary thresholds (+2, 0, <0)', () => {
    const probe = makeTlsReading({ hostname: 'service.acme.example', keyExchangeGroup: 'X25519' });

    const immediate = assessHndlExposure({
      tlsProbes: [probe],
      policy: {
        threatHorizonYears: 7,
        overrides: [
          { hostPattern: 'service.acme.example', shelfLifeYears: 7, migrationLeadYears: 2 },
        ],
      },
      now: FIXED_NOW,
    });
    expect(immediate.assessments[0]?.mosca.moscaMarginYears).toBe(2);
    expect(immediate.assessments[0]?.tier).toBe('immediate_hndl');
    expect(immediate.assessments[0]?.severity).toBe('critical');

    const justBelowImmediate = assessHndlExposure({
      tlsProbes: [probe],
      policy: {
        threatHorizonYears: 7,
        overrides: [
          { hostPattern: 'service.acme.example', shelfLifeYears: 6.9, migrationLeadYears: 2 },
        ],
      },
      now: FIXED_NOW,
    });
    expect(justBelowImmediate.assessments[0]?.mosca.moscaMarginYears).toBe(1.9);
    expect(justBelowImmediate.assessments[0]?.tier).toBe('urgent_migration');
    expect(justBelowImmediate.assessments[0]?.severity).toBe('high');

    const exactZero = assessHndlExposure({
      tlsProbes: [probe],
      policy: {
        threatHorizonYears: 7,
        overrides: [
          { hostPattern: 'service.acme.example', shelfLifeYears: 5, migrationLeadYears: 2 },
        ],
      },
      now: FIXED_NOW,
    });
    expect(exactZero.assessments[0]?.mosca.moscaMarginYears).toBe(0);
    expect(exactZero.assessments[0]?.tier).toBe('urgent_migration');

    const negativeMargin = assessHndlExposure({
      tlsProbes: [probe],
      policy: {
        threatHorizonYears: 7,
        overrides: [
          { hostPattern: 'service.acme.example', shelfLifeYears: 4.9, migrationLeadYears: 2 },
        ],
      },
      now: FIXED_NOW,
    });
    expect(negativeMargin.assessments[0]?.mosca.moscaMarginYears).toBe(-0.1);
    expect(negativeMargin.assessments[0]?.tier).toBe('plan_transition');
    expect(negativeMargin.assessments[0]?.severity).toBe('medium');
  });

  it('escalates customer API TLS from urgent_migration (standard Z=7) to immediate_hndl (cnsa_2_0_strict Z=5)', () => {
    const apiProbe = makeTlsReading({
      hostname: 'api.northwind.example',
      keyExchangeGroup: 'X25519',
    });

    const standard = assessHndlExposure({
      tlsProbes: [apiProbe],
      policy: { posture: 'standard' },
      now: FIXED_NOW,
    });
    expect(standard.summary.threatHorizonYears).toBe(7);
    expect(standard.assessments[0]?.dataClassification).toBe('customer_application_traffic');
    expect(standard.assessments[0]?.mosca.moscaMarginYears).toBe(0);
    expect(standard.assessments[0]?.tier).toBe('urgent_migration');

    const strict = assessHndlExposure({
      tlsProbes: [apiProbe],
      policy: { posture: 'cnsa_2_0_strict' },
      now: FIXED_NOW,
    });
    expect(strict.summary.threatHorizonYears).toBe(5);
    expect(strict.assessments[0]?.mosca.moscaMarginYears).toBe(2);
    expect(strict.assessments[0]?.tier).toBe('immediate_hndl');
    expect(strict.assessments[0]?.severity).toBe('critical');
  });
});

describe('signal-over-noise real-world HNDL scenarios', () => {
  it('flags classical-only regulated TLS as immediate_hndl (critical) ONLY with explicit policy or verified schema evidence, and upgrades to quantum_safe with X25519MLKEM768', () => {
    const billingClassical = makeTlsReading({
      hostname: 'billing.northwind.example',
      keyExchangeGroup: 'X25519',
      keyExchangeCode: 0x001d,
    });
    const declaredBillingPolicy = {
      version: 1 as const,
      overrides: [
        {
          hostPattern: 'billing.northwind.example',
          dataClassification: 'regulated_health_finance_pii' as const,
          reason: 'PCI-DSS declared cardholder boundary',
        },
      ],
    };

    // Without declared policy or verified schema evidence, hostname alone NEVER fabricates regulated PII.
    const unverified = assessHndlExposure({ tlsProbes: [billingClassical], now: FIXED_NOW });
    expect(unverified.assessments[0]?.dataClassification).toBe('customer_application_traffic');
    expect(unverified.assessments[0]?.evidenceBasis).toBe('unverified_default');
    expect(unverified.assessments[0]?.tier).toBe('urgent_migration');

    // With explicit .panoptes-hndl.json policy declaration, escalates cleanly with evidenceBasis = declared_policy.
    const before = assessHndlExposure({
      tlsProbes: [billingClassical],
      policy: declaredBillingPolicy,
      now: FIXED_NOW,
    });
    expect(before.assessments).toHaveLength(1);
    const b = before.assessments[0]!;
    expect(b.dataClassification).toBe('regulated_health_finance_pii');
    expect(b.evidenceBasis).toBe('declared_policy');
    expect(b.mosca.shelfLifeYears).toBe(10);
    expect(b.mosca.moscaMarginYears).toBe(5);
    expect(b.tier).toBe('immediate_hndl');
    expect(b.severity).toBe('critical');
    expect(b.wave).toBe('wave_0_immediate_hndl');
    expect(b.hndlConfidentialityExposed).toBe(true);
    expect(b.recommendation).toContain('X25519MLKEM768');

    const billingHybrid = makeTlsReading({
      hostname: 'billing.northwind.example',
      keyExchangeGroup: 'X25519MLKEM768',
      keyExchangeCode: 0x11ec,
    });
    const after = assessHndlExposure({
      tlsProbes: [billingHybrid],
      policy: declaredBillingPolicy,
      now: FIXED_NOW,
    });
    expect(after.assessments).toHaveLength(1);
    const a = after.assessments[0]!;
    expect(a.tier).toBe('quantum_safe');
    expect(a.cnsa20Status).toBe('hybrid_ready');
    expect(a.hndlConfidentialityExposed).toBe(false);
    expect(after.summary.immediateHndl).toBe(0);
    expect(after.summary.quantumSafe).toBe(1);
    expect(hndlToSarif(after).runs[0]?.results).toHaveLength(0);

    const billingFullPqc = makeTlsReading({
      hostname: 'billing.northwind.example',
      keyExchangeGroup: 'SecP384r1MLKEM1024',
      keyExchangeCode: 0x11ed,
      certSigAlg: 'ML-DSA-87',
    });
    const fullPqc = assessHndlExposure({
      tlsProbes: [billingFullPqc],
      policy: declaredBillingPolicy,
      now: FIXED_NOW,
    });
    expect(fullPqc.assessments[0]?.tier).toBe('quantum_safe');
    expect(fullPqc.assessments[0]?.cnsa20Status).toBe('compliant');
    expect(fullPqc.assessments[0]?.urgencyScore).toBe(0);
  });

  it('ranks classical Ed25519 offline release updater signer as urgent_migration (high) and hybrid Ed25519 + ML-DSA-65 as quantum_safe', () => {
    const classicalFiles = [
      {
        path: 'src/updater/release-signer.ts',
        content: [
          '// Signs desktop auto-updater release manifests for offline verification.',
          "export const RELEASE_SIGNATURE_ALG = 'Ed25519';",
        ].join('\n'),
      },
    ];
    const classical = scanPqcFilesWithHndl(classicalFiles, { now: FIXED_NOW });
    expect(classical.hndl.assessments).toHaveLength(1);
    const sig = classical.hndl.assessments[0]!;
    expect(sig.algorithm).toBe('Ed25519');
    expect(sig.dataClassification).toBe('long_lived_trust_roots_and_signing');
    expect(sig.mosca.shelfLifeYears).toBe(8);
    expect(sig.mosca.migrationLeadYears).toBe(3);
    expect(sig.mosca.moscaMarginYears).toBe(4);
    expect(sig.hndlConfidentialityExposed).toBe(false);
    expect(sig.tier).toBe('urgent_migration');
    expect(sig.severity).toBe('high');
    expect(sig.wave).toBe('wave_1_urgent_trust_roots');
    expect(sig.recommendation).toContain('ML-DSA-65');

    const hybridFiles = [
      {
        path: 'src/updater/release-signer.ts',
        content: [
          '// Dual-sign desktop auto-updater release artifacts with Ed25519 + ML-DSA-65 (FIPS 204).',
          "export const CLASSICAL_ALG = 'Ed25519';",
          "export const PQC_ALG = 'ML-DSA-65';",
        ].join('\n'),
      },
    ];
    const hybrid = scanPqcFilesWithHndl(hybridFiles, { now: FIXED_NOW });
    expect(hybrid.hndl.assessments).toHaveLength(2);
    expect(hybrid.hndl.assessments.every((item) => item.tier === 'quantum_safe')).toBe(true);
    const pairedClassical = hybrid.hndl.assessments.find((item) => item.algorithm === 'Ed25519');
    expect(pairedClassical?.hybridPairedWith).toBe('ML-DSA-65');
    expect(hybrid.hndl.summary.actionableCount).toBe(0);
    expect(hndlToSarif(hybrid.hndl).runs[0]?.results).toHaveLength(0);
  });

  it('suppresses ephemeral public static TLS and 5-minute non-sensitive tokens as ephemeral_low_risk (zero SARIF noise)', () => {
    const files = [
      {
        path: 'src/web/csrf-token.ts',
        content: [
          '// Short-lived ephemeral CSRF token (non-sensitive public form nonce).',
          "export const CSRF_SIGN_ALG = 'ES256';",
          "export const expiresIn = '5m';",
        ].join('\n'),
      },
    ];
    const staticTls = makeTlsReading({
      hostname: 'static.acme.example',
      keyExchangeGroup: 'X25519',
    });

    const cbom = scanPqcFiles(files);
    const report = assessHndlExposure({
      cbom,
      files,
      tlsProbes: [staticTls],
      now: FIXED_NOW,
    });

    expect(report.assessments).toHaveLength(2);
    for (const item of report.assessments) {
      expect(item.dataClassification).toBe('ephemeral_public');
      expect(item.mosca.shelfLifeYears).toBe(0.5);
      expect(item.tier).toBe('ephemeral_low_risk');
      expect(item.severity).toBe('info');
      expect(item.wave).toBe('noise_suppressed_ephemeral');
    }
    expect(report.summary.actionableCount).toBe(0);
    expect(report.summary.noiseSuppressedCount).toBe(2);
    expect(report.summary.noiseReductionPercent).toBe(100);

    const sarif = hndlToSarif(report);
    expect(sarif.runs[0]?.results).toHaveLength(0);
    expect(sarif.runs[0]?.invocations[0]?.properties.noiseSuppressedCount).toBe(2);
  });

  it('flags backup archives encrypted with RSA-2048, RSA-OAEP, and ECIES as immediate_hndl (critical)', () => {
    const files = [
      {
        path: 'scripts/backup/pg_dump_archive.sh',
        content: [
          '# Nightly pg_dump backup archive encrypted with RSA-2048 public key',
          'openssl pkeyutl -encrypt -pkeyopt rsa_padding_mode:oaep -inkey backup_RSA-2048.pub',
        ].join('\n'),
      },
      {
        path: 'src/backup/envelope-wrap.ts',
        content: [
          "export const BACKUP_WRAP_ALG = 'RSA-OAEP';",
          "export const FALLBACK_BOX = 'ECIES';",
        ].join('\n'),
      },
    ];
    const result = scanPqcFilesWithHndl(files, { now: FIXED_NOW });
    expect(result.hndl.assessments.length).toBeGreaterThanOrEqual(3);

    for (const item of result.hndl.assessments) {
      expect(item.dataClassification).toBe('auth_secrets_and_backups');
      expect(item.mosca.shelfLifeYears).toBe(7);
      expect(item.mosca.moscaMarginYears).toBe(2);
      expect(item.hndlConfidentialityExposed).toBe(true);
      expect(item.tier).toBe('immediate_hndl');
      expect(item.severity).toBe('critical');
      expect(item.wave).toBe('wave_0_immediate_hndl');
      expect(item.recommendation).toContain('ML-KEM-768');
    }
  });

  it('distinguishes classically broken primitives (immediate_hndl even on public paths) vs Grover AES-128 (plan_transition) vs AES-256/SHA-384 (quantum_safe)', () => {
    const files = [
      {
        path: 'src/public/legacy-cache.ts',
        content: [
          "const brokenHash = crypto.createHash('md5').update(payload);",
          "const brokenCipher = 'RC4';",
          "const brokenTls = 'TLSv1.1';",
        ].join('\n'),
      },
      {
        path: 'src/internal/storage-crypto.ts',
        content: [
          "export const GROVER_CIPHER = 'AES-128-GCM';",
          "export const SAFE_CIPHER = 'AES-256-GCM';",
          "export const SAFE_HASH = 'SHA-384';",
        ].join('\n'),
      },
    ];

    const result = scanPqcFilesWithHndl(files, { now: FIXED_NOW });
    const byAlg = new Map(result.hndl.assessments.map((a) => [a.algorithm, a]));

    expect(byAlg.get('MD5')?.tier).toBe('immediate_hndl');
    expect(byAlg.get('RC4')?.tier).toBe('immediate_hndl');
    expect(byAlg.get('TLS-1.1')?.tier).toBe('immediate_hndl');

    expect(byAlg.get('AES-128-GCM')?.tier).toBe('plan_transition');
    expect(byAlg.get('AES-128-GCM')?.cnsa20Status).toBe('grover_reduced');
    expect(byAlg.get('AES-128-GCM')?.cwe).toBe('CWE-326');
    expect(byAlg.get('AES-128-GCM')?.recommendation).toContain('AES-256-GCM');

    expect(byAlg.get('AES-256-GCM')?.tier).toBe('quantum_safe');
    expect(byAlg.get('AES-256-GCM')?.cnsa20Status).toBe('compliant');
    expect(byAlg.get('SHA-384')?.tier).toBe('quantum_safe');
    expect(byAlg.get('SHA-384')?.cnsa20Status).toBe('compliant');
  });

  it('elevates generic TLS/ingress and DB backups when SQL migrations contain HIPAA/PCI schemas without tainting static or metrics assets', () => {
    const files = [
      {
        path: 'supabase/migrations/001_patient_billing.sql',
        content:
          'CREATE TABLE patient_records (id uuid primary key, ssn text, diagnosis text, card_last4 text);',
      },
      {
        path: 'infra/nginx.conf',
        content: 'ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519;\n',
      },
      {
        path: 'src/metrics/telemetry-sign.ts',
        content: "export const METRICS_ALG = 'Ed25519';\n",
      },
    ];
    const staticProbe = makeTlsReading({
      hostname: 'static.northwind.example',
      keyExchangeGroup: 'X25519',
    });

    const cbom = scanPqcFiles(files);
    const report = assessHndlExposure({
      cbom,
      files,
      tlsProbes: [staticProbe],
      now: FIXED_NOW,
    });

    expect(report.repoContextSignals.length).toBeGreaterThan(0);
    const nginxTls = report.assessments.find((a) => a.sourcePath === 'infra/nginx.conf');
    expect(nginxTls?.dataClassification).toBe('regulated_health_finance_pii');
    expect(nginxTls?.tier).toBe('immediate_hndl');

    const metricsSig = report.assessments.find(
      (a) => a.sourcePath === 'src/metrics/telemetry-sign.ts'
    );
    expect(metricsSig?.dataClassification).toBe('operational_internal');
    expect(metricsSig?.tier).toBe('plan_transition');

    const staticAsset = report.assessments.find((a) => a.hostname === 'static.northwind.example');
    expect(staticAsset?.dataClassification).toBe('ephemeral_public');
    expect(staticAsset?.tier).toBe('ephemeral_low_risk');
  });

  it('records errored TLS probes in skippedProbes instead of counting them as quantum_safe', () => {
    const failedProbe = makeTlsReading({
      hostname: 'unreachable.acme.example',
      tlsVersion: null,
      cipherSuite: null,
      keyExchangeGroup: null,
      keyExchangeCode: null,
      error: 'tls handshake timed out',
    });
    const report = assessHndlExposure({ tlsProbes: [failedProbe], now: FIXED_NOW });
    expect(report.assessments).toHaveLength(0);
    expect(report.skippedProbes).toEqual([
      { hostname: 'unreachable.acme.example', port: 443, error: 'tls handshake timed out' },
    ]);
    expect(report.summary.quantumSafe).toBe(0);
    expect(report.summary.skippedTlsProbes).toBe(1);

    const hookResult = evaluateTlsHandshakeWithHndl(failedProbe, { now: FIXED_NOW });
    expect(hookResult.evaluation.cnsa2Verdict).toBe('error');
    expect(hookResult.hndl).toBeNull();
  });
});

describe('.panoptes-hndl.json policy loading, overrides, glob safety, and strict validation', () => {
  it('loads .panoptes-hndl.json from rootDir and applies custom retention overrides', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-hndl-policy-'));
    try {
      await mkdir(path.join(dir, 'services', 'ledger'), { recursive: true });
      await writeFile(
        path.join(dir, HNDL_POLICY_FILENAME),
        JSON.stringify({
          version: 1,
          posture: 'standard',
          threatHorizonYears: 8,
          overrides: [
            {
              pattern: 'services/ledger/**',
              dataClassification: 'regulated_health_finance_pii',
              shelfLifeYears: 15,
              migrationLeadYears: 2.5,
              reason: '15-year statutory financial ledger retention',
            },
            {
              hostPattern: 'payments.*.northwind.example',
              dataClassification: 'regulated_health_finance_pii',
              shelfLifeYears: 12,
              reason: 'PCI DSS regional payment edge',
            },
          ],
        })
      );
      const ledgerFile = {
        path: 'services/ledger/settlement-kex.ts',
        content: "export const kex = 'X25519';\n",
      };
      await writeFile(path.join(dir, ledgerFile.path), ledgerFile.content);

      const cbom = scanPqcFiles([ledgerFile]);
      const report = assessHndlExposure({
        cbom,
        tlsProbes: [
          makeTlsReading({
            hostname: 'payments.us.northwind.example',
            keyExchangeGroup: 'X25519',
          }),
        ],
        rootDir: dir,
        now: FIXED_NOW,
      });

      expect(report.policy.source).toBe('policy_file');
      expect(report.policy.threatHorizonYears).toBe(8);

      const ledger = report.assessments.find(
        (a) => a.sourcePath === 'services/ledger/settlement-kex.ts'
      );
      expect(ledger?.mosca.shelfLifeYears).toBe(15);
      expect(ledger?.mosca.migrationLeadYears).toBe(2.5);
      expect(ledger?.mosca.threatHorizonYears).toBe(8);
      expect(ledger?.mosca.moscaMarginYears).toBe(9.5);
      expect(ledger?.tier).toBe('immediate_hndl');
      expect(ledger?.policyOverrideApplied).toBe('15-year statutory financial ledger retention');

      const payments = report.assessments.find(
        (a) => a.hostname === 'payments.us.northwind.example'
      );
      expect(payments?.mosca.shelfLifeYears).toBe(12);
      expect(payments?.mosca.moscaMarginYears).toBe(6);
      expect(payments?.tier).toBe('immediate_hndl');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('rejects invalid policy documents, unknown keys, path traversal, symlinks, and oversize files', async () => {
    expect(() => parseHndlPolicy(null)).toThrow(HndlPolicyError);
    expect(() => parseHndlPolicy({ unknownField: true })).toThrow(/unknown field/);
    expect(() => parseHndlPolicy({ version: 2 })).toThrow(/only version 1/);
    expect(() => parseHndlPolicy({ posture: 'invalid' })).toThrow(/posture/);
    expect(() => parseHndlPolicy({ threatHorizonYears: 0.1 })).toThrow(/threatHorizonYears/);
    expect(() => parseHndlPolicy({ threatHorizonYears: 50 })).toThrow(/threatHorizonYears/);
    expect(() => parseHndlPolicy({ classificationDefaults: { nonexistent_class: 5 } })).toThrow(
      /classificationDefaults/
    );
    expect(() => parseHndlPolicy({ classificationDefaults: { ephemeral_public: -1 } })).toThrow(
      /classificationDefaults/
    );
    expect(() => parseHndlPolicy({ overrides: [{ shelfLifeYears: 10 }] })).toThrow(
      /pattern.*hostPattern/
    );
    expect(() =>
      parseHndlPolicy({ overrides: [{ pattern: '../etc/passwd', shelfLifeYears: 10 }] })
    ).toThrow(/path traversal/);
    expect(() => parseHndlPolicyText('{not valid json')).toThrow(/not valid JSON/);
    expect(() => parseHndlPolicyText(' '.repeat(HNDL_MAX_POLICY_BYTES + 10))).toThrow(/exceeds/);

    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-hndl-symlink-'));
    try {
      const target = path.join(dir, 'other.json');
      await writeFile(target, '{"version":1}');
      await symlink(target, path.join(dir, HNDL_POLICY_FILENAME));
      expect(() => loadHndlPolicySync(dir)).toThrow(/symlink/);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('matches globs accurately in linear time with zero ReDoS on pathological inputs', () => {
    expect(matchGlobPattern('services/ledger/**', 'services/ledger/billing.ts')).toBe(true);
    expect(matchGlobPattern('services/ledger/**', 'services/ledger/a/b/c.ts')).toBe(true);
    expect(matchGlobPattern('services/ledger/**', 'services/ledger-v2/billing.ts')).toBe(false);
    expect(matchGlobPattern('**/billing.ts', 'billing.ts')).toBe(true);
    expect(matchGlobPattern('**/billing.ts', 'a/b/billing.ts')).toBe(true);
    expect(matchGlobPattern('**/billing.ts', 'mybilling.ts')).toBe(false);
    expect(matchGlobPattern('payments.*.northwind.example', 'payments.eu.northwind.example')).toBe(
      true
    );
    expect(matchGlobPattern('api-?.acme.example', 'api-1.acme.example')).toBe(true);
    expect(matchGlobPattern('api-?.acme.example', 'api-12.acme.example')).toBe(false);

    // Pathological glob that catastrophically backtracks in naive regex engines:
    const start = Date.now();
    const matched = matchGlobPattern('*a*a*a*a*a*a*a*a*a*b', `${'a'.repeat(400)}c`);
    const elapsedMs = Date.now() - start;
    expect(matched).toBe(false);
    expect(elapsedMs).toBeLessThan(100);
  });
});

describe('CBOM + TLS bridge, CycloneDX 1.7 roundtrip, Markdown roadmap, and SARIF 2.1.0 validation', () => {
  it('bridges real cbom.ts + tls-probe.ts outputs into unified migration waves, Markdown, and valid SARIF 2.1.0', () => {
    const repoFiles = [
      {
        path: 'src/backup/archive-encrypt.ts',
        content: "export const ARCHIVE_ALG = 'RSA-OAEP';\n",
      },
      {
        path: 'src/updater/desktop-updater.ts',
        content: "export const RELEASE_SIGNER = 'Ed25519';\n",
      },
      {
        path: 'src/internal/metrics-cipher.ts',
        content: "export const METRICS_CIPHER = 'AES-128-GCM';\n",
      },
      {
        path: 'src/web/public-csrf.ts',
        content: "export const CSRF_ALG = 'ES256';\nexport const ttlSeconds = 300;\n",
      },
      {
        path: 'src/crypto/pqc-ready.ts',
        content: "export const KEM = 'ML-KEM-1024';\nexport const SIG = 'ML-DSA-87';\n",
      },
    ];

    const cbomReport = scanPqcFiles(repoFiles);
    const billingReading = makeTlsReading({
      hostname: 'billing.northwind.example',
      keyExchangeGroup: 'X25519',
    });
    const edgeReading = makeTlsReading({
      hostname: 'edge.northwind.example',
      keyExchangeGroup: 'X25519MLKEM768',
      keyExchangeCode: 0x11ec,
    });
    const staticReading = makeTlsReading({
      hostname: 'docs.northwind.example',
      keyExchangeGroup: 'X25519',
    });

    const tlsProbes: TlsProbeResult[] = [
      { ...billingReading, evaluation: evaluateTlsHandshake(billingReading) },
      { ...edgeReading, evaluation: evaluateTlsHandshake(edgeReading) },
      { ...staticReading, evaluation: evaluateTlsHandshake(staticReading) },
    ];

    const report = assessHndlExposure({
      cbom: cbomReport,
      tlsProbes,
      files: repoFiles,
      policy: {
        version: 1,
        overrides: [
          {
            hostPattern: 'billing.northwind.example',
            dataClassification: 'regulated_health_finance_pii',
            reason: 'Declared regulated billing edge',
          },
        ],
      },
      now: FIXED_NOW,
    });

    // Verify all 4 waves + quantum-safe breakdown
    expect(report.summary.totalAssets).toBe(9);
    expect(report.summary.immediateHndl).toBe(2); // billing TLS + RSA-OAEP archive
    expect(report.summary.urgentMigration).toBe(1); // Ed25519 desktop updater
    expect(report.summary.planTransition).toBe(1); // AES-128-GCM metrics
    expect(report.summary.ephemeralLowRisk).toBe(2); // public CSRF ES256 + docs static TLS
    expect(report.summary.quantumSafe).toBe(3); // ML-KEM-1024 + ML-DSA-87 + edge X25519MLKEM768
    expect(report.summary.actionableCount).toBe(4);
    expect(report.summary.noiseSuppressedCount).toBe(2);
    expect(report.summary.noiseReductionPercent).toBe(33);

    expect(report.waves.map((w) => w.label)).toEqual([
      'Wave 0: Immediate HNDL',
      'Wave 1: Urgent Trust Roots',
      'Wave 2: Planned CNSA 2.0 Transition',
      'Noise Suppressed: Ephemeral Classical',
    ]);
    expect(report.waves[0]?.count).toBe(2);
    expect(report.waves[1]?.count).toBe(1);
    expect(report.waves[2]?.count).toBe(1);
    expect(report.waves[3]?.count).toBe(2);

    // Verify CycloneDX 1.7 document bridge works cleanly and embeds HNDL summary properties
    const cbomDoc = buildCbomDocument({
      repo: 'northwind/core-api',
      branch: 'main',
      commitSha: 'a'.repeat(40),
      assets: cbomReport.assets,
      summary: cbomReport.summary,
      hndl: report.summary,
      now: FIXED_NOW,
    });
    const metadata = cbomDoc.document.metadata as {
      properties: Array<{ name: string; value: string }>;
    };
    expect(metadata.properties).toContainEqual({ name: 'panoptes:hndl:immediate', value: '2' });

    const fromCycloneDx = assessHndlExposure({
      cbom: cbomDoc.document,
      files: repoFiles,
      now: FIXED_NOW,
    });
    expect(fromCycloneDx.summary.totalAssets).toBe(cbomReport.assets.length);
    expect(fromCycloneDx.assessments.find((a) => a.algorithm === 'RSA-OAEP')?.tier).toBe(
      'immediate_hndl'
    );

    // Verify Markdown executive roadmap
    const markdown = formatHndlRoadmapMarkdown(report);
    assertPureAscii(markdown);
    expect(markdown).toContain('# Panoptes HNDL Post-Quantum Migration Roadmap');
    expect(markdown).toContain('## Wave 0: Immediate HNDL (2)');
    expect(markdown).toContain('## Wave 1: Urgent Trust Roots (1)');
    expect(markdown).toContain('## Wave 2: Planned CNSA 2.0 Transition (1)');
    expect(markdown).toContain('## Noise Suppressed: Ephemeral Classical (2)');
    expect(markdown).toContain('## Quantum-Safe / Hybrid Verified (3)');
    expect(markdown).toContain('billing.northwind.example:443');

    // Verify SARIF 2.1.0 schema, actionable-only filtering, CWE & CNSA/NIST metadata, and Panoptes intake parsing
    const sarif = hndlToSarif(report);
    const sarifText = JSON.stringify(sarif);
    assertPureAscii(sarifText);
    expect(sarif.$schema).toBe(HNDL_SARIF_SCHEMA_URI);
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0]!;
    expect(run.tool.driver.name).toBe('Panoptes HNDL');
    expect(run.invocations[0]?.executionSuccessful).toBe(true);
    expect(run.results).toHaveLength(4); // ONLY immediate + urgent + plan_transition; excludes ephemeral + quantum_safe!

    const ruleIds = run.tool.driver.rules.map((r) => r.id);
    expect(new Set(ruleIds).size).toBe(ruleIds.length);
    expect([...ruleIds].sort()).toEqual(ruleIds);

    for (const res of run.results) {
      expect(run.tool.driver.rules[res.ruleIndex]?.id).toBe(res.ruleId);
      expect(res.locations[0]?.physicalLocation.artifactLocation.uri).not.toMatch(/[:\\?%#]/);
      expect(res.locations[0]?.physicalLocation.region.startLine).toBeGreaterThanOrEqual(1);
      expect(res.partialFingerprints.primaryLocationLineHash).toMatch(/^[0-9a-f]{64}$/);
      expect(['CWE-327', 'CWE-326']).toContain(res.properties.cwe);
      expect(res.properties.standards).toEqual(['CNSA-2.0', 'NIST-IR-8547']);
      expect(['immediate_hndl', 'urgent_migration', 'plan_transition']).toContain(
        res.properties.tier
      );
    }

    // Verify Panoptes core intake recognizes the SARIF container cleanly
    const container = readReportContainer(sarifText);
    expect(container).not.toHaveProperty('error');
    if (!('error' in container)) {
      expect(container.format).toBe('sarif');
    }

    // Verify optional Wave 0+1 only SARIF mode (includePlanTransition: false)
    const urgentOnlySarif = hndlToSarif(report, { includePlanTransition: false });
    expect(urgentOnlySarif.runs[0]?.results).toHaveLength(3);
  });

  it('classifies data sensitivity across all 6 canonical classes cleanly and requires concrete schema evidence for regulated data', () => {
    // Weak filename/comment/variable hints without verified schema evidence MUST NOT fabricate regulated PII.
    const unverifiedPatient = classifyDataSensitivity({
      sourceKind: 'cbom',
      sourcePath: 'src/hipaa/patient-export.ts',
      contextText: '// HIPAA PCI-DSS GDPR comment\nconst patient = card;\n',
    });
    expect(unverifiedPatient.classification).toBe('customer_application_traffic');
    expect(unverifiedPatient.evidenceBasis).toBe('unverified_default');

    // Verified DDL/ORM schema evidence explicitly elevates with evidenceBasis = verified_schema_evidence.
    const verifiedSchema = classifyDataSensitivity({
      sourceKind: 'cbom',
      sourcePath: 'src/api/export.ts',
      repoRegulatedSignals: ['verified_schema:db/001_phi.sql:schema_phi:patients'],
    });
    expect(verifiedSchema.classification).toBe('regulated_health_finance_pii');
    expect(verifiedSchema.evidenceBasis).toBe('verified_schema_evidence');
    expect(
      classifyDataSensitivity({
        sourceKind: 'cbom',
        sourcePath: 'infra/pki/offline-root-ca.pem',
      }).classification
    ).toBe('long_lived_trust_roots_and_signing');
    expect(
      classifyDataSensitivity({
        sourceKind: 'cbom',
        sourcePath: 'ops/vault/kms-envelope.ts',
      }).classification
    ).toBe('auth_secrets_and_backups');
    expect(
      classifyDataSensitivity({
        sourceKind: 'tls_probe',
        sourcePath: 'tls-endpoints/app.northwind.example/port-443',
        hostname: 'app.northwind.example',
      }).classification
    ).toBe('customer_application_traffic');
    expect(
      classifyDataSensitivity({
        sourceKind: 'cbom',
        sourcePath: 'ops/monitoring/prometheus-exporter.ts',
      }).classification
    ).toBe('operational_internal');
    expect(
      classifyDataSensitivity({
        sourceKind: 'tls_probe',
        sourcePath: 'tls-endpoints/marketing.northwind.example/port-443',
        hostname: 'marketing.northwind.example',
      }).classification
    ).toBe('ephemeral_public');
  });

  it('provides evaluateTlsHandshakeWithHndl hook preserving evaluateTlsHandshake contract', () => {
    const reading = makeTlsReading({
      hostname: 'billing.northwind.example',
      keyExchangeGroup: 'X25519',
    });
    const { evaluation, hndl } = evaluateTlsHandshakeWithHndl(reading, {
      policy: {
        version: 1,
        overrides: [
          {
            hostPattern: 'billing.northwind.example',
            dataClassification: 'regulated_health_finance_pii',
          },
        ],
      },
      now: FIXED_NOW,
    });
    expect(evaluation.cnsa2Verdict).toBe('classical_only');
    expect(hndl?.tier).toBe('immediate_hndl');
    expect(hndl?.evidenceBasis).toBe('declared_policy');
    expect(hndl?.severity).toBe('critical');
    expect(hndl?.mosca.moscaMarginYears).toBe(5);
  });
});

describe('HNDL audit hardening regressions (P1-9, P1-10, P1-11, P1-13, P2-19, P2-20)', () => {
  it('never pairs TLS-1.2 or signature-primitive RSA keys with X25519MLKEM768 as quantum_safe (P1-9)', () => {
    const files = [
      {
        path: 'infra/nginx.conf',
        content: [
          'ssl_protocols TLSv1.2 TLSv1.3;',
          'ssl_ecdh_curve X25519MLKEM768:X25519;',
          'ssl_certificate_key /etc/ssl/rsa-2048.key;',
        ].join('\n'),
      },
      {
        path: 'src/auth/hybrid-kex.ts',
        content: [
          '// Hybrid key exchange configuration with X25519MLKEM768 alongside classical JWT signing.',
          "export const HYBRID_KEX = 'X25519MLKEM768';",
          "export const SIGN_KEY = 'RSA-2048';",
          "export const JWT_ALG = 'RS256';",
        ].join('\n'),
      },
    ];
    const result = scanPqcFilesWithHndl(files, { now: FIXED_NOW });

    const tls12 = result.hndl.assessments.find(
      (a) => a.sourcePath === 'infra/nginx.conf' && a.algorithm === 'TLS-1.2'
    );
    expect(tls12).toBeDefined();
    expect(tls12?.hybridPairedWith).toBeNull();
    expect(tls12?.tier).not.toBe('quantum_safe');
    expect(tls12?.hndlConfidentialityExposed).toBe(true);

    // X25519 on the same ssl_ecdh_curve directive still pairs with X25519MLKEM768.
    const x25519 = result.hndl.assessments.find(
      (a) => a.sourcePath === 'infra/nginx.conf' && a.algorithm === 'X25519'
    );
    expect(x25519?.hybridPairedWith).toBe('X25519MLKEM768');
    expect(x25519?.tier).toBe('quantum_safe');

    // Signature-primitive RSA keys/JWTs must never pair with ML-KEM.
    const rsaKey = result.hndl.assessments.find(
      (a) => a.sourcePath === 'src/auth/hybrid-kex.ts' && a.algorithm === 'RSA-2048'
    );
    expect(rsaKey?.hybridPairedWith).toBeNull();
    expect(rsaKey?.tier).not.toBe('quantum_safe');

    const jwtRs256 = result.hndl.assessments.find(
      (a) => a.sourcePath === 'src/auth/hybrid-kex.ts' && a.algorithm === 'JWT-RS256'
    );
    expect(jwtRs256?.hybridPairedWith).toBeNull();
    expect(jwtRs256?.tier).not.toBe('quantum_safe');

    const sarif = hndlToSarif(result.hndl);
    const sarifAlgs = sarif.runs[0]?.results.map((r) => r.properties.algorithm) ?? [];
    expect(sarifAlgs).toContain('TLS-1.2');
    expect(sarifAlgs).toContain('RSA-2048');
  });

  it('prevents path-only pattern overrides from matching tls_probe entries or shadowing hostPattern rules (P1-10)', () => {
    const policy = {
      version: 1 as const,
      overrides: [
        {
          pattern: '**',
          dataClassification: 'ephemeral_public' as const,
          reason: 'repo catch-all',
        },
        {
          hostPattern: 'payments.*.northwind.example',
          dataClassification: 'regulated_health_finance_pii' as const,
          shelfLifeYears: 12,
          reason: 'PCI edge',
        },
      ],
    };

    const files = [{ path: 'src/app/cipher.ts', content: "export const kex = 'X25519';\n" }];
    const report = assessHndlExposure({
      cbom: scanPqcFiles(files),
      files,
      tlsProbes: [
        makeTlsReading({ hostname: 'payments.us.northwind.example', keyExchangeGroup: 'X25519' }),
        makeTlsReading({ hostname: 'billing.northwind.example', keyExchangeGroup: 'X25519' }),
      ],
      policy,
      now: FIXED_NOW,
    });

    const cbomAsset = report.assessments.find((a) => a.sourceKind === 'cbom');
    expect(cbomAsset?.dataClassification).toBe('ephemeral_public');
    expect(cbomAsset?.policyOverrideApplied).toBe('repo catch-all');

    const paymentsTls = report.assessments.find(
      (a) => a.hostname === 'payments.us.northwind.example'
    );
    expect(paymentsTls?.dataClassification).toBe('regulated_health_finance_pii');
    expect(paymentsTls?.mosca.shelfLifeYears).toBe(12);
    expect(paymentsTls?.tier).toBe('immediate_hndl');
    expect(paymentsTls?.policyOverrideApplied).toBe('PCI edge');

    const billingTls = report.assessments.find((a) => a.hostname === 'billing.northwind.example');
    expect(billingTls?.dataClassification).toBe('customer_application_traffic');
    expect(billingTls?.evidenceBasis).toBe('unverified_default');
    expect(billingTls?.tier).toBe('urgent_migration');
    expect(billingTls?.policyOverrideApplied).toBeNull();
  });

  it('does not suppress AEAD nonce code, OIDC/SSO handlers, or www.* TLS endpoints as ephemeral_low_risk (P1-11)', () => {
    const files = [
      {
        path: 'supabase/migrations/001_phi.sql',
        content: 'CREATE TABLE patients (id uuid primary key, diagnosis text, ssn text);',
      },
      {
        path: 'src/crypto/message-box.ts',
        content: [
          'export function sealMessage(msg: Uint8Array, nonce: Uint8Array, pk: Uint8Array, sk: Uint8Array) {',
          '  return nacl.box(msg, nonce, pk, sk);',
          '}',
        ].join('\n'),
      },
      {
        path: 'src/auth/oidc-sso.ts',
        content: [
          '// OIDC SSO federation verifier checking ID token nonce and 10m expiry.',
          "export const OIDC_ALG = 'RS256';",
          "export const expiresIn = '10m';",
        ].join('\n'),
      },
    ];
    const wwwProbe = makeTlsReading({
      hostname: 'www.northwind.example',
      keyExchangeGroup: 'X25519',
    });

    const report = assessHndlExposure({
      cbom: scanPqcFiles(files),
      files,
      tlsProbes: [wwwProbe],
      now: FIXED_NOW,
    });

    const naclBox = report.assessments.find((a) => a.sourcePath === 'src/crypto/message-box.ts');
    expect(naclBox?.dataClassification).not.toBe('ephemeral_public');
    expect(naclBox?.tier).not.toBe('ephemeral_low_risk');

    const oidc = report.assessments.find((a) => a.sourcePath === 'src/auth/oidc-sso.ts');
    expect(oidc?.dataClassification).toBe('auth_secrets_and_backups');
    expect(oidc?.tier).not.toBe('ephemeral_low_risk');

    const wwwWithPhi = report.assessments.find((a) => a.hostname === 'www.northwind.example');
    expect(wwwWithPhi?.dataClassification).toBe('regulated_health_finance_pii');
    expect(wwwWithPhi?.tier).toBe('immediate_hndl');

    // Standalone www.* without PHI migrations is customer_application_traffic, never ephemeral_public.
    const wwwStandalone = assessHndlExposure({ tlsProbes: [wwwProbe], now: FIXED_NOW });
    expect(wwwStandalone.assessments[0]?.dataClassification).toBe('customer_application_traffic');
    expect(wwwStandalone.assessments[0]?.tier).toBe('urgent_migration');
  });

  it('validates Mosca inputs, avoids pre-rounding shift and -0, counts moscaViolations strictly, and preserves Grover horizon checks (P1-13)', () => {
    expect(() => computeMoscaMargin(Number.NaN, 2, 7)).toThrow(RangeError);
    expect(() => computeMoscaMargin(Number.POSITIVE_INFINITY, 2, 7)).toThrow(RangeError);
    expect(() => computeMoscaMargin(-1, 2, 7)).toThrow(RangeError);
    expect(() => computeMoscaMargin(5, -0.5, 7)).toThrow(RangeError);
    expect(() => computeMoscaMargin(5, 2, 0)).toThrow(RangeError);
    expect(() => computeMoscaMargin(5, 2, -3)).toThrow(RangeError);

    // Pre-rounding would turn (1.004, 1.004, 2.008) into 1.00 + 1.00 - 2.01 = -0.01 (wrong!).
    const exactZeroBoundary = computeMoscaMargin(1.004, 1.004, 2.008);
    expect(exactZeroBoundary.moscaMarginYears).toBe(0);
    expect(Object.is(exactZeroBoundary.moscaMarginYears, -0)).toBe(false);
    expect(exactZeroBoundary.exceedsHorizon).toBe(false);
    expect(exactZeroBoundary.meetsOrExceedsHorizon).toBe(true);

    // Pre-rounding would turn (1.005, 1.005, 2.014) into 1.01 + 1.01 - 2.01 = +0.01 (wrong!).
    const negativeSubCent = computeMoscaMargin(1.005, 1.005, 2.014);
    expect(negativeSubCent.moscaMarginYears).toBe(0);
    expect(Object.is(negativeSubCent.moscaMarginYears, -0)).toBe(false);
    expect(negativeSubCent.exceedsHorizon).toBe(false);
    expect(negativeSubCent.meetsOrExceedsHorizon).toBe(false);

    // IEEE-754 float noise (0.1 + 0.2 - 0.3, 0.3 + 0.6 - 0.9) snaps cleanly to exact 0.
    const floatNoisePos = computeMoscaMargin(0.1, 0.2, 0.3);
    expect(floatNoisePos.moscaMarginYears).toBe(0);
    expect(floatNoisePos.exceedsHorizon).toBe(false);
    expect(floatNoisePos.meetsOrExceedsHorizon).toBe(true);

    const floatNoiseNeg = computeMoscaMargin(0.3, 0.6, 0.9);
    expect(floatNoiseNeg.moscaMarginYears).toBe(0);
    expect(floatNoiseNeg.exceedsHorizon).toBe(false);
    expect(floatNoiseNeg.meetsOrExceedsHorizon).toBe(true);

    // Negative sub-cent margin on TLS probe must NOT enter urgent_migration.
    const probeReport = assessHndlExposure({
      tlsProbes: [
        makeTlsReading({ hostname: 'edge-check.acme.example', keyExchangeGroup: 'X25519' }),
      ],
      policy: {
        overrides: [
          {
            hostPattern: 'edge-check.acme.example',
            shelfLifeYears: 1.005,
            migrationLeadYears: 1.005,
            threatHorizonYears: 2.014,
          },
        ],
      },
      now: FIXED_NOW,
    });
    expect(probeReport.assessments[0]?.tier).toBe('plan_transition');
    expect(probeReport.summary.moscaViolations).toBe(0);

    // Broken crypto with negative Mosca margin is immediate_hndl but NOT a Mosca horizon violation.
    const brokenReport = scanPqcFilesWithHndl(
      [
        {
          path: 'src/static/checksum.ts',
          content: "const h = crypto.createHash('md5').update(data);\n",
        },
      ],
      { now: FIXED_NOW }
    );
    expect(brokenReport.hndl.summary.immediateHndl).toBe(1);
    expect(brokenReport.hndl.assessments[0]?.mosca.meetsOrExceedsHorizon).toBe(false);
    expect(brokenReport.hndl.summary.moscaViolations).toBe(0);

    // Grover AES-128 on ephemeral_public with a policy override meeting horizon must NOT be suppressed.
    const groverHorizonReport = scanPqcFilesWithHndl(
      [
        {
          path: 'src/static/public-cipher.ts',
          content: "export const CIPHER = 'AES-128-GCM';\n",
        },
      ],
      {
        policy: {
          posture: 'standard',
          threatHorizonYears: 7,
          overrides: [
            {
              pattern: 'src/static/**',
              dataClassification: 'ephemeral_public',
              shelfLifeYears: 8,
            },
          ],
        },
        now: FIXED_NOW,
      }
    );
    expect(groverHorizonReport.hndl.assessments[0]?.mosca.meetsOrExceedsHorizon).toBe(true);
    expect(groverHorizonReport.hndl.assessments[0]?.tier).toBe('plan_transition');
    expect(groverHorizonReport.hndl.summary.moscaViolations).toBe(1);
  });

  it('omits empty/whitespace override reasons and excludes .panoptes-hndl.json from scanPqcFilesWithHndl (P2-20)', () => {
    const parsed = parseHndlPolicy({
      version: 1,
      overrides: [{ pattern: 'services/ledger/**', shelfLifeYears: 12, reason: '   \t\n  ' }],
    });
    expect(parsed.overrides?.[0]?.reason).toBeUndefined();

    const files = [
      {
        path: HNDL_POLICY_FILENAME,
        content: JSON.stringify({
          version: 1,
          overrides: [
            {
              pattern: 'services/ledger/**',
              shelfLifeYears: 12,
              reason: '   ',
            },
            {
              pattern: 'services/archive/**',
              shelfLifeYears: 15,
              reason: 'Legacy RSA-OAEP and TLSv1.1 and MD5 archive retention policy',
            },
          ],
        }),
      },
      {
        path: 'services/ledger/kex.ts',
        content: "export const kex = 'X25519';\n",
      },
    ];
    const result = scanPqcFilesWithHndl(files, { now: FIXED_NOW });
    expect(result.assets.map((a) => a.sourcePath)).toEqual(['services/ledger/kex.ts']);
    expect(result.hndl.assessments).toHaveLength(1);
    expect(result.hndl.assessments[0]?.policyOverrideApplied).toBe('services/ledger/**');
  });

  it('sanitizes Unicode control/format chars, enforces 700-char cap, and rejects dot hosts in SARIF URIs (P2-19)', () => {
    const dirtyPath = `src/\u200b\ufeffsub\u0007dir/a<b%c?d#e:f.ts`;
    const cleanPath = normalizePosixPath(dirtyPath);
    expect(cleanPath).toBe('src/subdir/abcdef.ts');
    expect(cleanPath).not.toMatch(/[\p{Cc}\p{Cf}<>%?#:\\]/u);

    const longPath = `${'segment/'.repeat(120)}file.ts`;
    const cappedPath = normalizePosixPath(longPath);
    expect(cappedPath.length).toBeLessThanOrEqual(700);
    expect(cappedPath.split('/').every((s) => s !== '' && s !== '.' && s !== '..')).toBe(true);

    expect(tlsEndpointSarifUri('..', 443)).toBe('tls-endpoints/endpoint/port-443');
    expect(tlsEndpointSarifUri('.', 443)).toBe('tls-endpoints/endpoint/port-443');
    expect(tlsEndpointSarifUri('.\u200b.', 443)).toBe('tls-endpoints/endpoint/port-443');
    expect(tlsEndpointSarifUri('api\u200b.northwind.example', 443)).toBe(
      'tls-endpoints/api.northwind.example/port-443'
    );

    // End-to-end SARIF emission with adversarial path & dot hostnames must satisfy intake-document rules.
    const adversarialFiles = [
      {
        path: `${'nested-dir/'.repeat(90)}pay\u200bments?v=1:2.ts`,
        content: "export const ALG = 'RSA-OAEP';\n",
      },
    ];
    const report = assessHndlExposure({
      cbom: scanPqcFiles(adversarialFiles),
      files: adversarialFiles,
      tlsProbes: [
        makeTlsReading({ hostname: '..', keyExchangeGroup: 'X25519' }),
        makeTlsReading({ hostname: 'billing\u200b.northwind.example', keyExchangeGroup: 'X25519' }),
      ],
      now: FIXED_NOW,
    });
    const sarif = hndlToSarif(report);
    const results = sarif.runs[0]?.results ?? [];
    expect(results.length).toBeGreaterThanOrEqual(2);
    for (const res of results) {
      const uri = res.locations[0]?.physicalLocation.artifactLocation.uri ?? '';
      expect(uri.length).toBeGreaterThan(0);
      expect(uri.length).toBeLessThanOrEqual(700);
      expect(uri.isWellFormed()).toBe(true);
      expect(uri).not.toMatch(/[\p{Cc}\p{Cf}<>%?#:\\]/u);
      expect(uri.split('/').every((s) => s.trim() !== '' && s !== '.' && s !== '..')).toBe(true);
    }
    const container = readReportContainer(JSON.stringify(sarif));
    expect(container).not.toHaveProperty('error');
  });

  it('never fabricates regulated compliance claims from filenames, variables, comments, or generic SaaS billing tables, while honoring declared policy and verified DDL schemas', () => {
    const unbackedRepo = [
      {
        path: 'src/hipaa/patient-card.ts',
        content: [
          '// HIPAA / PCI-DSS / GDPR helper comment mentioning healthcare and financial records',
          'export const patient = { card: "ui-card-component" };',
          "export const kex = 'X25519';",
        ].join('\n'),
      },
      {
        path: 'supabase/migrations/001_billing.sql',
        content: [
          '-- Comment mentioning patient ssn card_number must be stripped and ignored',
          'CREATE TABLE public.invoices (',
          '  id uuid primary key,',
          '  stripe_customer_id text,',
          '  card_last4 text,',
          '  amount_cents integer',
          ');',
        ].join('\n'),
      },
      {
        path: 'deploy/nginx-floor.conf',
        content: 'ssl_protocols TLSv1.2 TLSv1.3;\n',
      },
      {
        path: 'deploy/nginx-only.conf',
        content: 'ssl_protocols TLSv1.2;\n',
      },
    ];

    const unbacked = scanPqcFilesWithHndl(unbackedRepo, { now: FIXED_NOW });
    expect(unbacked.hndl.repoContextSignals).toEqual([]);
    const kexAsset = unbacked.hndl.assessments.find(
      (a) => a.sourcePath === 'src/hipaa/patient-card.ts'
    );
    expect(kexAsset?.dataClassification).toBe('customer_application_traffic');
    expect(kexAsset?.evidenceBasis).toBe('unverified_default');
    expect(kexAsset?.mosca.shelfLifeYears).toBe(5);
    expect(kexAsset?.tier).toBe('urgent_migration');

    // TLS 1.2 min-floor stays lower-urgency plan_transition (low) vs TLS-1.2-only (urgent_migration / high).
    const floorAsset = unbacked.hndl.assessments.find(
      (a) => a.sourcePath === 'deploy/nginx-floor.conf'
    );
    const onlyAsset = unbacked.hndl.assessments.find(
      (a) => a.sourcePath === 'deploy/nginx-only.conf'
    );
    expect(floorAsset?.role).toBe('tls_min_floor');
    expect(floorAsset?.tier).toBe('plan_transition');
    expect(floorAsset?.severity).toBe('low');
    expect(onlyAsset?.role).toBe('tls_key_exchange');
    expect(onlyAsset?.tier).toBe('urgent_migration');
    expect((floorAsset?.urgencyScore ?? 100) < (onlyAsset?.urgencyScore ?? 0)).toBe(true);

    // Verified SQL DDL storing PHI/SSN escalates with explicit `verified_schema_evidence`.
    const verifiedDdl = scanPqcFilesWithHndl(
      [
        ...unbackedRepo,
        {
          path: 'supabase/migrations/002_clinical.sql',
          content: 'CREATE TABLE public.patients (id uuid primary key, diagnosis text, ssn text);',
        },
      ],
      { now: FIXED_NOW }
    );
    expect(verifiedDdl.hndl.repoContextSignals.length).toBeGreaterThanOrEqual(2);
    const kexWithSchema = verifiedDdl.hndl.assessments.find(
      (a) => a.sourcePath === 'src/hipaa/patient-card.ts'
    );
    expect(kexWithSchema?.dataClassification).toBe('regulated_health_finance_pii');
    expect(kexWithSchema?.evidenceBasis).toBe('verified_schema_evidence');
    expect(kexWithSchema?.tier).toBe('immediate_hndl');

    const sarif = hndlToSarif(verifiedDdl.hndl);
    const sarifItem = sarif.runs[0]?.results.find(
      (r) => r.locations[0]?.physicalLocation.artifactLocation.uri === 'src/hipaa/patient-card.ts'
    );
    expect(sarifItem?.properties.evidenceBasis).toBe('verified_schema_evidence');
  });
});
