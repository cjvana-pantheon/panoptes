// Unit and DB-backed tests for the Native Panoptes PQC Crypto-Agility Scanner:
// 1. Codebase CBOM scanner (`pqc.scan`) classifying classical, deprecated, hybrid, and quantum-safe primitives.
// 2. Live SSRF-guarded TLS 1.3 hybrid PQC key exchange probe (`pqc.tls_probe`, X25519MLKEM768 / 0x11ec).

import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { PQC_SCAN, PQC_TLS_PROBE } from '@panoptes/capabilities';
import { untrusted } from '@panoptes/core';
import { withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { buildCbomDocument, pqcScan, scanPqcFiles } from './cbom.js';
import {
  evaluateTlsHandshake,
  lookupKeyExchangeCode,
  pqcTlsProbe,
  probeTlsEndpoint,
} from './tls-probe.js';

const execFileAsync = promisify(execFile);

describe('native PQC CBOM scanner (cbom.ts)', () => {
  it('classifies deprecated, vulnerable-2030, hybrid-ready, and quantum-safe primitives across languages', () => {
    const { assets, summary } = scanPqcFiles([
      {
        path: 'src/auth/jwt.ts',
        content: [
          "const signAlg = 'RS256';",
          "const legacyHash = crypto.createHash('sha1').update(data);",
          "const aead = 'AES-256-GCM';",
          'const keygen = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });',
        ].join('\n'),
      },
      {
        path: 'infra/nginx.conf',
        content: ['ssl_protocols TLSv1.1 TLSv1.2;', 'ssl_ecdh_curve X25519MLKEM768:X25519;'].join(
          '\n'
        ),
      },
      {
        path: 'pkg/crypto/pqc.go',
        content: [
          'const kem = "ML-KEM-1024"',
          'const sig = "ML-DSA-87"',
          'const ec = "P-256"',
        ].join('\n'),
      },
      {
        path: 'certs/jwks.json',
        content: '{"keys":[{"kty":"EC","crv":"P-256"}]}',
      },
    ]);

    expect(summary.totalAssets).toBeGreaterThanOrEqual(8);
    expect(summary.deprecatedNow).toBeGreaterThanOrEqual(3); // SHA-1, RSA-1024, TLS-1.1
    expect(summary.vulnerable2030).toBeGreaterThanOrEqual(3); // JWT-RS256, ECDSA-P-256, TLS-1.2, JWK-EC
    expect(summary.hybridReady).toBeGreaterThanOrEqual(1); // X25519MLKEM768
    expect(summary.quantumSafe).toBeGreaterThanOrEqual(3); // AES-256-GCM, ML-KEM-1024, ML-DSA-87
    expect(summary.readinessScore).toBeGreaterThan(0);
    expect(summary.readinessScore).toBeLessThan(100);

    const byAlg = new Map(assets.map((a) => [a.algorithm, a]));
    expect(byAlg.get('TLS-1.1')?.pqcStatus).toBe('deprecated_now');
    expect(byAlg.get('RSA-1024')?.pqcStatus).toBe('deprecated_now');
    expect(byAlg.get('JWT-RS256')?.pqcStatus).toBe('vulnerable_2030');
    expect(byAlg.get('X25519MLKEM768')?.pqcStatus).toBe('hybrid_ready');
    expect(byAlg.get('ML-KEM-1024')?.pqcStatus).toBe('quantum_safe');
    expect(byAlg.get('ML-DSA-87')?.pqcStatus).toBe('quantum_safe');
    expect(byAlg.get('AES-256-GCM')?.pqcStatus).toBe('quantum_safe');

    const cbom = buildCbomDocument({
      repo: 'acme/ledger',
      branch: 'main',
      commitSha: 'a'.repeat(40),
      assets,
      summary,
      now: new Date('2026-12-19T12:00:00.000Z'),
    });
    expect(cbom.digestSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(cbom.document.bomFormat).toBe('CycloneDX');
    expect(cbom.document.specVersion).toBe('1.7');
  });

  it('executes pqc.scan end-to-end against Postgres persisting pqc_crypto_assets, CBOM snapshot, and findings', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-pqc-repo-'));
    try {
      const repoDir = path.join(dir, 'repo');
      const scratch = path.join(dir, 'scratch');
      await mkdir(path.join(repoDir, 'src'), { recursive: true });
      await mkdir(scratch, { recursive: true });
      await writeFile(
        path.join(repoDir, 'src', 'crypto.ts'),
        "export const proto = 'TLSv1.1';\nexport const jwtAlg = 'ES256';\nexport const pqc = 'ML-DSA-87';\n"
      );
      const gitEnv = {
        PATH: process.env.PATH,
        HOME: dir,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_GLOBAL: '/dev/null',
        GIT_AUTHOR_NAME: 'fixture',
        GIT_AUTHOR_EMAIL: 'fixture@example.test',
        GIT_COMMITTER_NAME: 'fixture',
        GIT_COMMITTER_EMAIL: 'fixture@example.test',
      };
      await execFileAsync('git', ['-C', repoDir, 'init', '-b', 'main'], { env: gitEnv });
      await execFileAsync('git', ['-C', repoDir, 'add', '.'], { env: gitEnv });
      await execFileAsync('git', ['-C', repoDir, 'commit', '-m', 'seed'], { env: gitEnv });

      await withScannerTestDb(async (scanner, owner) => {
        const [repo] = await owner<{ id: string }[]>`
          insert into repos (name, url, branches) values ('acme/pqc-demo', ${repoDir}, ${['main']})
          returning id`;
        const handler = pqcScan({
          scratchDir: scratch,
          now: () => new Date('2026-12-19T12:00:00.000Z'),
        });
        const result = (await handler(
          {
            id: '00000000-0000-0000-0000-000000000001',
            kind: PQC_SCAN,
            state: 'claimed',
            payload: untrusted(JSON.stringify({ repo: 'acme/pqc-demo', branch: 'main' })),
            priority: 0,
            run_after: new Date(),
            attempts: 1,
            max_attempts: 3,
            lease_seconds: 300,
            claimed_by: 'system/test',
            claimed_at: new Date(),
            heartbeat_at: new Date(),
            finished_at: null,
            result: null,
            error: null,
            dedupe_key: null,
            created_at: new Date(),
          },
          {
            db: scanner,
            signal: new AbortController().signal,
            heartbeat: () => Promise.resolve(),
          }
        )) as Record<string, unknown>;
        expect(result.assets).toBe(3);
        expect(result.deprecated_now).toBe(1);
        expect(result.vulnerable_2030).toBe(1);
        expect(result.quantum_safe).toBe(1);
        expect(result.findings_created).toBe(2);

        const storedAssets = await scanner<{ algorithm: string; pqc_status: string }[]>`
          select algorithm, pqc_status from pqc_crypto_assets where repo_id = ${repo!.id} order by algorithm`;
        expect(storedAssets).toEqual([
          { algorithm: 'JWT-ES256', pqc_status: 'vulnerable_2030' },
          { algorithm: 'ML-DSA-87', pqc_status: 'quantum_safe' },
          { algorithm: 'TLS-1.1', pqc_status: 'deprecated_now' },
        ]);

        const cboms = await scanner<
          { format: string; generator: string; component_count: number }[]
        >`
          select format, generator, component_count from sbom_snapshots where repo_id = ${repo!.id}`;
        expect(cboms).toEqual([
          { format: 'cbom_cyclonedx_1_7', generator: 'panoptes_pqc', component_count: 3 },
        ]);
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('live PQC TLS 1.3 probe (tls-probe.ts)', () => {
  it('classifies X25519MLKEM768 (0x11ec), compliant PQC certs, classical TLS, and legacy TLS accurately', () => {
    expect(lookupKeyExchangeCode('X25519MLKEM768')).toBe(0x11ec);
    expect(lookupKeyExchangeCode('SecP256r1MLKEM768')).toBe(0x11eb);

    const hybrid = evaluateTlsHandshake({
      hostname: 'edge.example.test',
      port: 443,
      tlsVersion: 'TLSv1.3',
      cipherSuite: 'TLS_AES_256_GCM_SHA384',
      keyExchangeGroup: 'X25519MLKEM768',
      keyExchangeCode: null,
      certSigAlg: 'ecdsa-with-SHA384',
      certKeyAlg: 'EC-P-384',
      certKeyBits: 384,
      error: null,
    });
    expect(hybrid).toEqual({
      pqcHybridNegotiated: true,
      keyExchangeCode: 4588,
      cnsa2Verdict: 'hybrid_ready',
      issues: [],
    });

    const classical = evaluateTlsHandshake({
      hostname: 'api.example.test',
      port: 443,
      tlsVersion: 'TLSv1.3',
      cipherSuite: 'TLS_AES_256_GCM_SHA384',
      keyExchangeGroup: 'X25519',
      keyExchangeCode: 29,
      certSigAlg: 'sha256WithRSAEncryption',
      certKeyAlg: 'RSA',
      certKeyBits: 2048,
      error: null,
    });
    expect(classical.cnsa2Verdict).toBe('classical_only');
    expect(classical.pqcHybridNegotiated).toBe(false);
    expect(classical.issues.map((i) => i.ruleId)).toEqual(['pqc_tls:no_pqc_kex']);

    const legacy = evaluateTlsHandshake({
      hostname: 'old.example.test',
      port: 443,
      tlsVersion: 'TLSv1.1',
      cipherSuite: 'ECDHE-RSA-AES128-SHA',
      keyExchangeGroup: 'P-256',
      keyExchangeCode: 23,
      certSigAlg: 'sha1WithRSAEncryption',
      certKeyAlg: 'RSA',
      certKeyBits: 1024,
      error: null,
    });
    expect(legacy.cnsa2Verdict).toBe('legacy_insecure');
    expect(legacy.issues.map((i) => i.ruleId)).toEqual([
      'pqc_tls:legacy_protocol',
      'pqc_tls:weak_cert_key',
    ]);
  });

  it('refuses private/metadata/unallowlisted targets via SSRF guard and persists probes + findings', async () => {
    await expect(
      probeTlsEndpoint('internal.example.test', {
        allowlist: ['internal.example.test'],
        resolve: () => Promise.resolve(['169.254.169.254']),
        signal: new AbortController().signal,
      })
    ).rejects.toThrow(/private or reserved/);

    await expect(
      probeTlsEndpoint('other.example.test', {
        allowlist: ['allowed.example.test'],
        resolve: () => Promise.resolve(['93.184.216.34']),
        signal: new AbortController().signal,
      })
    ).rejects.toThrow(/not in the engine allowlist/);

    await expect(
      probeTlsEndpoint('allowed.example.test', {
        allowlist: ['allowed.example.test'],
        port: 8443,
        resolve: () => Promise.resolve(['93.184.216.34']),
        signal: new AbortController().signal,
      })
    ).rejects.toThrow(/port 443/);

    await withScannerTestDb(async (scanner, owner) => {
      await owner`insert into domains (name, added_by_kind) values ('app.example.com', 'system')`;
      let hybridMode = false;
      const handler = pqcTlsProbe({
        enabled: true,
        allowlist: ['app.example.com'],
        now: () => new Date('2026-12-19T12:00:00.000Z'),
        probe: (hostname) =>
          Promise.resolve({
            hostname,
            port: 443,
            tlsVersion: 'TLSv1.3',
            cipherSuite: 'TLS_AES_256_GCM_SHA384',
            keyExchangeGroup: hybridMode ? 'X25519MLKEM768' : 'X25519',
            keyExchangeCode: hybridMode ? 0x11ec : 29,
            certSigAlg: 'ecdsa-with-SHA384',
            certKeyAlg: 'EC-P-384',
            certKeyBits: 384,
            error: null,
          }),
      });
      const fakeJob = {
        id: '00000000-0000-0000-0000-000000000002',
        kind: PQC_TLS_PROBE,
        state: 'claimed' as const,
        payload: untrusted(JSON.stringify({ domain: 'app.example.com' })),
        priority: 0,
        run_after: new Date(),
        attempts: 1,
        max_attempts: 3,
        lease_seconds: 300,
        claimed_by: 'system/test',
        claimed_at: new Date(),
        heartbeat_at: new Date(),
        finished_at: null,
        result: null,
        error: null,
        dedupe_key: null,
        created_at: new Date(),
      };
      const jobCtx = {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      };

      const first = await handler(fakeJob, jobCtx);
      expect(first).toEqual({
        probed: 1,
        hybrid_negotiated: 0,
        findings_created: 1,
        findings_closed: 0,
      });

      // Second probe after enabling X25519MLKEM768 closes the classical_only finding automatically.
      hybridMode = true;
      const second = await handler(fakeJob, jobCtx);
      expect(second).toEqual({
        probed: 1,
        hybrid_negotiated: 1,
        findings_created: 0,
        findings_closed: 1,
      });

      const probes = await scanner<{ cnsa2_verdict: string; pqc_hybrid_negotiated: boolean }[]>`
        select cnsa2_verdict, pqc_hybrid_negotiated from pqc_tls_probes order by id`;
      expect(probes).toHaveLength(2);
      expect(probes.map((p) => p.cnsa2_verdict).sort()).toEqual(['classical_only', 'hybrid_ready']);
    });
  });
});
