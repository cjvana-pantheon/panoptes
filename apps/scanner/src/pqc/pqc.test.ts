// Unit and DB-backed tests for the Native Panoptes PQC Crypto-Agility Scanner:
// 1. Codebase CBOM scanner (`pqc.scan`) classifying classical, deprecated, hybrid, and quantum-safe primitives.
// 2. Live SSRF-guarded TLS 1.3 hybrid PQC key exchange probe (`pqc.tls_probe`, X25519MLKEM768 / 0x11ec).

import { execFile } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { promisify } from 'node:util';
import { PQC_SCAN, PQC_TLS_PROBE } from '@panoptes/capabilities';
import { untrusted } from '@panoptes/core';
import { withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import {
  PQC_MAX_FILE_BYTES,
  buildCbomDocument,
  isPqcScannablePath,
  pqcScan,
  scanPqcFiles,
  scanPqcFilesWithHndl,
} from './cbom.js';
import { HNDL_POLICY_FILENAME } from './hndl.js';
import {
  PREFERRED_PQC_ECDH_CURVES,
  STEPDOWN_PQC_ECDH_CURVES,
  evaluateTlsHandshake,
  extractCertSignatureAlgorithm,
  lookupKeyExchangeCode,
  parseX509SignatureAlgorithmDer,
  parseX509SignatureAlgorithmOidDer,
  pqcTlsProbe,
  probeTlsEndpoint,
} from './tls-probe.js';

const execFileAsync = promisify(execFile);

function encodeDerLength(len: number): number[] {
  if (len < 0x80) return [len];
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return [0x80 | bytes.length, ...bytes];
}

function encodeDerTlv(tag: number, content: readonly number[]): number[] {
  return [tag, ...encodeDerLength(content.length), ...content];
}

function encodeBase128(value: number): number[] {
  if (value === 0) return [0];
  const out: number[] = [];
  let n = value;
  while (n > 0) {
    out.unshift(n & 0x7f);
    n = Math.floor(n / 128);
  }
  for (let i = 0; i < out.length - 1; i += 1) {
    out[i] = (out[i] ?? 0) | 0x80;
  }
  return out;
}

function buildSyntheticCertDer(oid: string): Uint8Array {
  const arcs = oid.split('.').map(Number);
  const first = (arcs[0] ?? 0) * 40 + (arcs[1] ?? 0);
  const oidBody: number[] = [...encodeBase128(first)];
  for (let i = 2; i < arcs.length; i += 1) {
    oidBody.push(...encodeBase128(arcs[i] ?? 0));
  }
  const oidTlv = encodeDerTlv(0x06, oidBody);
  const nullTlv = encodeDerTlv(0x05, []);
  const sigAlgSeq = encodeDerTlv(0x30, [...oidTlv, ...nullTlv]);
  const tbsSeq = encodeDerTlv(0x30, encodeDerTlv(0x02, [0x01]));
  const sigVal = encodeDerTlv(0x03, [0x00, 0x00]);
  return Uint8Array.from(encodeDerTlv(0x30, [...tbsSeq, ...sigAlgSeq, ...sigVal]));
}

async function createSelfSignedCert(
  dir: string,
  name: string,
  extraArgs: readonly string[]
): Promise<{ key: string; cert: string }> {
  const keyPath = path.join(dir, `${name}.key`);
  const certPath = path.join(dir, `${name}.crt`);
  await execFileAsync('openssl', [
    'req',
    '-x509',
    ...extraArgs,
    '-keyout',
    keyPath,
    '-out',
    certPath,
    '-days',
    '1',
    '-nodes',
    '-subj',
    '/CN=localhost',
    '-addext',
    'subjectAltName=DNS:localhost',
  ]);
  const [key, cert] = await Promise.all([readFile(keyPath, 'utf8'), readFile(certPath, 'utf8')]);
  return { key, cert };
}

async function withLocalTlsServer<T>(
  options: tls.TlsOptions,
  fn: (port: number) => Promise<T>
): Promise<T> {
  const server = tls.createServer(options, (socket) => {
    socket.end();
  });
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as AddressInfo;
  try {
    return await fn(addr.port);
  } finally {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  }
}

function makeFakeJob(id: string, kind: string, payload: Record<string, unknown>) {
  return {
    id,
    kind,
    state: 'claimed' as const,
    payload: untrusted(JSON.stringify(payload)),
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
}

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

  it('excludes .panoptes-hndl.json, reports 1024-bit SecP384r1MLKEM1024, tracks truncation, and embeds per-component HNDL metadata', () => {
    expect(isPqcScannablePath(HNDL_POLICY_FILENAME)).toBe(false);
    expect(isPqcScannablePath(`nested/${HNDL_POLICY_FILENAME}`)).toBe(false);
    expect(isPqcScannablePath('certs/jwks.json')).toBe(true);

    const policyScan = scanPqcFilesWithHndl([
      {
        path: HNDL_POLICY_FILENAME,
        content: JSON.stringify({
          version: 1,
          overrides: [
            {
              pattern: 'infra/**',
              reason: 'Tracks RSA-OAEP, MD5, and TLSv1.1 retirement',
            },
          ],
        }),
      },
      {
        path: 'infra/nginx.conf',
        content: ['ssl_ecdh_curve SecP384r1MLKEM1024;', 'ssl_ecdh_curve X25519MLKEM768;'].join(
          '\n'
        ),
      },
    ]);
    expect(policyScan.assets.every((a) => a.sourcePath !== HNDL_POLICY_FILENAME)).toBe(true);
    const byAlg = new Map(policyScan.assets.map((a) => [a.algorithm, a]));
    expect(byAlg.get('SecP384r1MLKEM1024')?.keySizeBits).toBe(1024);
    expect(byAlg.get('X25519MLKEM768')?.keySizeBits).toBe(768);

    const cbomWithHndl = buildCbomDocument({
      repo: 'acme/ledger',
      branch: 'main',
      commitSha: 'b'.repeat(40),
      assets: policyScan.assets,
      summary: policyScan.summary,
      hndl: policyScan.hndl.summary,
      assessments: policyScan.hndl.assessments,
      now: new Date('2026-12-19T12:00:00.000Z'),
    });
    const components = cbomWithHndl.document.components as Array<{
      properties: Array<{ name: string; value: string }>;
    }>;
    expect(components[0]?.properties).toContainEqual({
      name: 'panoptes:hndl_tier',
      value: 'quantum_safe',
    });

    // Truncation tracking when exceeding maxAssets cap.
    const manyFiles = [
      { path: 'src/a.ts', content: "export const a = 'RSA-OAEP';\n" },
      { path: 'src/b.ts', content: "export const b = 'ECIES';\n" },
      { path: 'src/c.ts', content: "export const c = 'Ed25519';\n" },
      { path: 'src/d.ts', content: "export const d = 'AES-128-GCM';\n" },
    ];
    const exactFit = scanPqcFiles(manyFiles, { maxAssets: 4 });
    expect(exactFit.truncated).toBe(false);
    expect(exactFit.assets).toHaveLength(4);

    const truncated = scanPqcFiles(manyFiles, { maxAssets: 2 });
    expect(truncated.truncated).toBe(true);
    expect(truncated.assets).toHaveLength(2);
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

        // Verify per-asset HNDL metadata and escalated severity on pqc:* findings.
        const filed = await scanner<
          { rule_id: string; severity: string; evidence: Record<string, unknown> }[]
        >`
          select rule_id, severity, evidence from findings
          where source = 'pqc' order by rule_id`;
        const tlsFinding = filed.find((f) => f.rule_id === 'pqc:legacy_tls_protocol');
        expect(tlsFinding?.severity).toBe('critical');
        expect(tlsFinding?.evidence.hndl_tier).toBe('immediate_hndl');
        expect(typeof tlsFinding?.evidence.hndl_urgency_score).toBe('number');
        expect(typeof tlsFinding?.evidence.hndl_mosca_margin_years).toBe('number');
        expect(tlsFinding?.evidence.hndl_classification).toBe('customer_application_traffic');
        expect(tlsFinding?.evidence.hndl_data_classification).toBe('customer_application_traffic');
        expect(tlsFinding?.evidence.hndl_shelf_life_years).toBe(5);
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('enforces HNDL severity/suppression, branch-scoped closure, oversized file skip, and truncation guard in pqc.scan', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-pqc-branch-'));
    try {
      const repoDir = path.join(dir, 'repo');
      const scratch = path.join(dir, 'scratch');
      await mkdir(path.join(repoDir, 'src', 'aaa'), { recursive: true });
      await mkdir(path.join(repoDir, 'src', 'backup'), { recursive: true });
      await mkdir(path.join(repoDir, 'src', 'web'), { recursive: true });
      await mkdir(path.join(repoDir, 'src', 'updater'), { recursive: true });
      await mkdir(scratch, { recursive: true });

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

      // Seed `main` branch with:
      // - aaa/safe.ts (AES-256-GCM, scanned first so maxAssets: 1 truncates before RSA-OAEP)
      // - backup RSA-OAEP (immediate_hndl -> critical)
      // - ephemeral CSRF ES256 (ephemeral_low_risk -> suppressed from findings)
      // - hybrid Ed25519 + ML-DSA-65 (quantum_safe -> suppressed from findings)
      // - oversized file (> PQC_MAX_FILE_BYTES -> skipped before read)
      await writeFile(
        path.join(repoDir, 'src', 'aaa', 'safe.ts'),
        "export const SAFE = 'AES-256-GCM';\n"
      );
      await writeFile(
        path.join(repoDir, 'src', 'backup', 'archive.ts'),
        "export const WRAP = 'RSA-OAEP';\n"
      );
      await writeFile(
        path.join(repoDir, 'src', 'web', 'csrf-token.ts'),
        "// Ephemeral CSRF token\nexport const CSRF = 'ES256';\nexport const expiresIn = '5m';\n"
      );
      await writeFile(
        path.join(repoDir, 'src', 'updater', 'release-signer.ts'),
        "// Dual-sign with Ed25519 + ML-DSA-65\nexport const C = 'Ed25519';\nexport const P = 'ML-DSA-65';\n"
      );
      await writeFile(
        path.join(repoDir, 'src', 'oversized.ts'),
        `${'// '.padEnd(PQC_MAX_FILE_BYTES + 1024, 'a')}\nexport const OVERSIZE = 'RC4';\n`
      );

      await execFileAsync('git', ['-C', repoDir, 'init', '-b', 'main'], { env: gitEnv });
      await execFileAsync('git', ['-C', repoDir, 'add', '.'], { env: gitEnv });
      await execFileAsync('git', ['-C', repoDir, 'commit', '-m', 'seed main'], { env: gitEnv });

      // Create `staging` branch where backup RSA-OAEP is fixed (replaced with ML-KEM-1024).
      await execFileAsync('git', ['-C', repoDir, 'checkout', '-b', 'staging'], { env: gitEnv });
      await writeFile(
        path.join(repoDir, 'src', 'backup', 'archive.ts'),
        "export const WRAP = 'ML-KEM-1024';\n"
      );
      await execFileAsync('git', ['-C', repoDir, 'add', '.'], { env: gitEnv });
      await execFileAsync('git', ['-C', repoDir, 'commit', '-m', 'fix on staging'], {
        env: gitEnv,
      });

      await withScannerTestDb(async (scanner, owner) => {
        await owner`
          insert into repos (name, url, branches)
          values ('acme/pqc-branches', ${repoDir}, ${['main', 'staging']})`;
        const ctx = {
          db: scanner,
          signal: new AbortController().signal,
          heartbeat: () => Promise.resolve(),
        };

        // 1. Scan `main`: only RSA-OAEP is filed (critical); CSRF ES256 and hybrid Ed25519 are suppressed;
        //    oversized RC4 file is skipped cleanly before reading.
        const handler = pqcScan({
          scratchDir: scratch,
          now: () => new Date('2026-12-19T12:00:00.000Z'),
        });
        const mainRes = (await handler(
          makeFakeJob('00000000-0000-0000-0000-000000000010', PQC_SCAN, {
            repo: 'acme/pqc-branches',
            branch: 'main',
          }),
          ctx
        )) as Record<string, unknown>;
        expect(mainRes.findings_created).toBe(1);
        expect(mainRes.findings_closed).toBe(0);
        expect(mainRes.truncated).toBe(0);

        const openOnMain = await scanner<
          {
            rule_id: string;
            severity: string;
            status: string;
            seen_on: Record<string, unknown>;
            evidence: Record<string, unknown>;
          }[]
        >`
          select rule_id, severity, status, seen_on, evidence from findings where source = 'pqc'`;
        expect(openOnMain).toHaveLength(1);
        expect(openOnMain[0]?.rule_id).toBe('pqc:classical_rsa_oaep');
        expect(openOnMain[0]?.severity).toBe('critical');
        expect(openOnMain[0]?.evidence.hndl_tier).toBe('immediate_hndl');
        expect(openOnMain[0]?.evidence.hndl_data_classification).toBe('auth_secrets_and_backups');
        expect(Object.keys(openOnMain[0]?.seen_on ?? {})).toEqual(['main']);

        // 2. Scan `staging` where RSA-OAEP is absent: must NOT close `main`'s open finding;
        //    instead it moves cleanly to `awaiting_promotion` while `main` still observes it!
        const stagingRes = (await handler(
          makeFakeJob('00000000-0000-0000-0000-000000000011', PQC_SCAN, {
            repo: 'acme/pqc-branches',
            branch: 'staging',
          }),
          ctx
        )) as Record<string, unknown>;
        expect(stagingRes.findings_closed).toBe(0);

        const afterStaging = await scanner<{ status: string; seen_on: Record<string, unknown> }[]>`
          select status, seen_on from findings where source = 'pqc'`;
        expect(afterStaging[0]?.status).toBe('awaiting_promotion');
        expect(Object.keys(afterStaging[0]?.seen_on ?? {})).toEqual(['main']);

        // 3. Truncated scan on `main` (maxAssets: 1): must NOT close open/awaiting findings even if omitted!
        const truncatedHandler = pqcScan({
          scratchDir: scratch,
          maxAssets: 1,
          now: () => new Date('2026-12-19T13:00:00.000Z'),
        });
        const truncRes = (await truncatedHandler(
          makeFakeJob('00000000-0000-0000-0000-000000000012', PQC_SCAN, {
            repo: 'acme/pqc-branches',
            branch: 'main',
          }),
          ctx
        )) as Record<string, unknown>;
        expect(truncRes.truncated).toBe(1);
        expect(truncRes.assets).toBe(1);
        expect(truncRes.findings_closed).toBe(0);

        const afterTrunc = await scanner<{ status: string }[]>`
          select status from findings where source = 'pqc'`;
        expect(afterTrunc[0]?.status).toBe('awaiting_promotion');

        // 4. Fix RSA-OAEP on `main` and re-scan `main`: now the finding closes cleanly!
        await execFileAsync('git', ['-C', repoDir, 'checkout', 'main'], { env: gitEnv });
        await writeFile(
          path.join(repoDir, 'src', 'backup', 'archive.ts'),
          "export const WRAP = 'ML-KEM-1024';\n"
        );
        await execFileAsync('git', ['-C', repoDir, 'add', '.'], { env: gitEnv });
        await execFileAsync('git', ['-C', repoDir, 'commit', '-m', 'fix on main'], { env: gitEnv });

        const mainFixedHandler = pqcScan({
          scratchDir: scratch,
          now: () => new Date('2026-12-19T14:00:00.000Z'),
        });
        const mainFixedRes = (await mainFixedHandler(
          makeFakeJob('00000000-0000-0000-0000-000000000013', PQC_SCAN, {
            repo: 'acme/pqc-branches',
            branch: 'main',
          }),
          ctx
        )) as Record<string, unknown>;
        expect(mainFixedRes.findings_closed).toBe(1);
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

  it('parses X.509 signatureAlgorithm OIDs from DER across RSA, ECDSA, EdDSA, ML-DSA, SLH-DSA, LMS, and XMSS (P1-6)', () => {
    const cases: readonly [string, string][] = [
      ['1.2.840.113549.1.1.4', 'md5WithRSAEncryption'],
      ['1.2.840.113549.1.1.5', 'sha1WithRSAEncryption'],
      ['1.2.840.113549.1.1.10', 'rsassaPss'],
      ['1.2.840.113549.1.1.11', 'sha256WithRSAEncryption'],
      ['1.2.840.113549.1.1.12', 'sha384WithRSAEncryption'],
      ['1.2.840.113549.1.1.13', 'sha512WithRSAEncryption'],
      ['1.2.840.10045.4.1', 'ecdsa-with-SHA1'],
      ['1.2.840.10045.4.3.2', 'ecdsa-with-SHA256'],
      ['1.2.840.10045.4.3.3', 'ecdsa-with-SHA384'],
      ['1.2.840.10045.4.3.4', 'ecdsa-with-SHA512'],
      ['1.3.101.112', 'Ed25519'],
      ['1.3.101.113', 'Ed448'],
      ['2.16.840.1.101.3.4.3.17', 'ML-DSA-44'],
      ['2.16.840.1.101.3.4.3.18', 'ML-DSA-65'],
      ['2.16.840.1.101.3.4.3.19', 'ML-DSA-87'],
      ['2.16.840.1.101.3.4.3.20', 'SLH-DSA-SHA2-128s'],
      ['2.16.840.1.101.3.4.3.31', 'SLH-DSA-SHAKE-256f'],
      ['1.2.840.113549.1.9.16.3.17', 'HSS-LMS'],
      ['1.3.6.1.5.5.7.6.34', 'XMSS'],
      ['1.3.6.1.5.5.7.6.35', 'XMSS-MT'],
    ];
    for (const [oid, expectedName] of cases) {
      const der = buildSyntheticCertDer(oid);
      expect(parseX509SignatureAlgorithmOidDer(der)).toBe(oid);
      expect(parseX509SignatureAlgorithmDer(der)).toBe(expectedName);
    }

    // Unknown valid OID returns dotted string; malformed/indefinite DER returns null safely.
    const unknownDer = buildSyntheticCertDer('1.3.6.1.4.1.99999.7');
    expect(parseX509SignatureAlgorithmDer(unknownDer)).toBe('1.3.6.1.4.1.99999.7');
    expect(parseX509SignatureAlgorithmDer(Uint8Array.from([]))).toBeNull();
    expect(parseX509SignatureAlgorithmDer(Uint8Array.from([0x30, 0x80, 0x00, 0x00]))).toBeNull();
    expect(parseX509SignatureAlgorithmDer(Uint8Array.from([0x30, 0x05, 0x30, 0x01]))).toBeNull();
  });

  it('empirically probes real local TLS servers verifying weakSig (SHA-1), pqcCert (ML-DSA-65), SecP384r1MLKEM1024, step-down, honest OpenSSL error, and normalized hostname (P1-6, P1-8)', async () => {
    expect(PREFERRED_PQC_ECDH_CURVES).toContain('SecP384r1MLKEM1024');
    expect(lookupKeyExchangeCode('SecP384r1MLKEM1024')).toBe(0x11ed);

    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-tls-live-'));
    try {
      // 1. Live self-signed SHA-1 RSA cert -> certSigAlg !== null, weakSig triggers legacy_insecure!
      const sha1Pair = await createSelfSignedCert(dir, 'sha1', ['-newkey', 'rsa:2048', '-sha1']);
      const sha1X509 = new X509Certificate(sha1Pair.cert);
      expect(parseX509SignatureAlgorithmDer(sha1X509.raw)).toBe('sha1WithRSAEncryption');
      // Simulate older Node 24 without native signatureAlgorithm properties -> DER fallback still works.
      const legacyX509Stub = {
        raw: sha1X509.raw,
        signatureAlgorithm: undefined,
        signatureAlgorithmOid: '',
      } as unknown as X509Certificate;
      expect(extractCertSignatureAlgorithm(legacyX509Stub)).toBe('sha1WithRSAEncryption');

      await withLocalTlsServer(
        { key: sha1Pair.key, cert: sha1Pair.cert, ecdhCurve: PREFERRED_PQC_ECDH_CURVES },
        async (port) => {
          const reading = await probeTlsEndpoint('localhost', {
            allowlist: ['localhost'],
            port,
            ca: [sha1Pair.cert],
            allowPrivateAddresses: true,
            signal: new AbortController().signal,
          });
          expect(reading.error).toBeNull();
          expect(reading.certSigAlg).toBe('sha1WithRSAEncryption');
          const evaluation = evaluateTlsHandshake(reading);
          expect(evaluation.cnsa2Verdict).toBe('legacy_insecure');
          expect(evaluation.issues.map((i) => i.ruleId)).toContain('pqc_tls:weak_cert_key');

          // Step-down test: invalid first PQC curve list steps down to STEPDOWN_PQC_ECDH_CURVES.
          const stepped = await probeTlsEndpoint('localhost', {
            allowlist: ['localhost'],
            port,
            ca: [sha1Pair.cert],
            allowPrivateAddresses: true,
            pqcCurveCandidates: ['NONEXISTENT_PQC_CURVE:X25519', STEPDOWN_PQC_ECDH_CURVES],
            signal: new AbortController().signal,
          });
          expect(stepped.error).toBeNull();
          expect(stepped.keyExchangeGroup).toBe('X25519MLKEM768');

          // Honest local OpenSSL failure: never emits false-positive `pqc_tls:no_pqc_kex`.
          const noPqcLocal = await probeTlsEndpoint('localhost', {
            allowlist: ['localhost'],
            port,
            ca: [sha1Pair.cert],
            allowPrivateAddresses: true,
            pqcCurveCandidates: ['NONEXISTENT_PQC_CURVE_A', 'NONEXISTENT_PQC_CURVE_B'],
            signal: new AbortController().signal,
          });
          expect(noPqcLocal.error).toBe('local_openssl_lacks_pqc');
          const noPqcEval = evaluateTlsHandshake(noPqcLocal);
          expect(noPqcEval.cnsa2Verdict).toBe('error');
          expect(noPqcEval.issues).toEqual([]);
        }
      );

      // 2. Server offering ONLY SecP384r1MLKEM1024 + P-384 (CNSA 2.0): must negotiate SecP384r1MLKEM1024!
      const rsa256Pair = await createSelfSignedCert(dir, 'rsa256', [
        '-newkey',
        'rsa:2048',
        '-sha256',
      ]);
      await withLocalTlsServer(
        { key: rsa256Pair.key, cert: rsa256Pair.cert, ecdhCurve: 'SecP384r1MLKEM1024:P-384' },
        async (port) => {
          const reading = await probeTlsEndpoint('localhost', {
            allowlist: ['localhost'],
            port,
            ca: [rsa256Pair.cert],
            allowPrivateAddresses: true,
            signal: new AbortController().signal,
          });
          expect(reading.error).toBeNull();
          expect(reading.keyExchangeGroup).toBe('SecP384r1MLKEM1024');
          expect(reading.keyExchangeCode).toBe(0x11ed);
          expect(reading.certSigAlg).toBe('sha256WithRSAEncryption');
          const evaluation = evaluateTlsHandshake(reading);
          expect(evaluation.pqcHybridNegotiated).toBe(true);
          expect(evaluation.cnsa2Verdict).toBe('hybrid_ready');
        }
      );

      // 3. Live self-signed ML-DSA-65 cert (when local OpenSSL supports FIPS 204): pqcCert -> compliant!
      let mlDsaPair: { key: string; cert: string } | null = null;
      try {
        mlDsaPair = await createSelfSignedCert(dir, 'mldsa65', ['-newkey', 'ML-DSA-65']);
      } catch {
        mlDsaPair = null;
      }
      if (mlDsaPair !== null) {
        const pair = mlDsaPair;
        const mlDsaX509 = new X509Certificate(pair.cert);
        expect(parseX509SignatureAlgorithmDer(mlDsaX509.raw)).toBe('ML-DSA-65');
        await withLocalTlsServer(
          { key: pair.key, cert: pair.cert, ecdhCurve: PREFERRED_PQC_ECDH_CURVES },
          async (port) => {
            const reading = await probeTlsEndpoint('localhost', {
              allowlist: ['localhost'],
              port,
              ca: [pair.cert],
              allowPrivateAddresses: true,
              signal: new AbortController().signal,
            });
            expect(reading.error).toBeNull();
            expect(reading.certSigAlg).toBe('ML-DSA-65');
            const evaluation = evaluateTlsHandshake(reading);
            expect(evaluation.pqcHybridNegotiated).toBe(true);
            expect(evaluation.cnsa2Verdict).toBe('compliant');
            expect(evaluation.issues).toEqual([]);
          }
        );
      }

      // 4. Normalized hostname from validateExternalUrl (strips query suffix and normalizes case).
      const normalized = await probeTlsEndpoint('ALLOWED.Example.Test?injected=1', {
        allowlist: ['allowed.example.test'],
        resolve: () => Promise.resolve(['93.184.216.34']),
        pqcCurveCandidates: ['NONEXISTENT_PQC_CURVE_ONLY'],
        signal: new AbortController().signal,
      });
      expect(normalized.hostname).toBe('allowed.example.test');
      expect(normalized.error).toBe('local_openssl_lacks_pqc');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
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
        partial_coverage: false,
        failed_engines: [],
        engine_outcomes: { pqc: 'ok' },
      });

      // Second probe after enabling X25519MLKEM768 closes the classical_only finding automatically.
      hybridMode = true;
      const second = await handler(fakeJob, jobCtx);
      expect(second).toEqual({
        probed: 1,
        hybrid_negotiated: 1,
        findings_created: 0,
        findings_closed: 1,
        partial_coverage: false,
        failed_engines: [],
        engine_outcomes: { pqc: 'ok' },
      });

      const probes = await scanner<{ cnsa2_verdict: string; pqc_hybrid_negotiated: boolean }[]>`
        select cnsa2_verdict, pqc_hybrid_negotiated from pqc_tls_probes order by id`;
      expect(probes).toHaveLength(2);
      expect(probes.map((p) => p.cnsa2_verdict).sort()).toEqual(['classical_only', 'hybrid_ready']);
    });
  });

  it('escalates pqc_tls:* severity for immediate_hndl hosts, applies operator policy, and suppresses ephemeral_low_risk (P1-7)', async () => {
    await withScannerTestDb(async (scanner, owner) => {
      await owner`insert into domains (name, added_by_kind) values ('billing.example.com', 'system')`;
      await owner`insert into domains (name, added_by_kind) values ('app.example.com', 'system')`;
      await owner`insert into domains (name, added_by_kind) values ('static.example.com', 'system')`;
      const jobCtx = {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      };
      const classicalProbe = (hostname: string) =>
        Promise.resolve({
          hostname,
          port: 443,
          tlsVersion: 'TLSv1.3',
          cipherSuite: 'TLS_AES_256_GCM_SHA384',
          keyExchangeGroup: 'X25519',
          keyExchangeCode: 0x001d,
          certSigAlg: 'ecdsa-with-SHA384',
          certKeyAlg: 'EC-P-384',
          certKeyBits: 384,
          error: null,
        });

      // Unverified hostname (`billing.example.com`) without declared policy or verified schema
      // evidence defaults conservatively to customer_application_traffic (unverified_default),
      // never fabricating regulated_health_finance_pii from the subdomain alone.
      const billingHandler = pqcTlsProbe({
        enabled: true,
        allowlist: ['billing.example.com'],
        now: () => new Date('2026-12-19T12:00:00.000Z'),
        probe: classicalProbe,
      });
      await billingHandler(
        makeFakeJob('00000000-0000-0000-0000-000000000021', PQC_TLS_PROBE, {
          domain: 'billing.example.com',
        }),
        jobCtx
      );

      // Policy override escalates `app.example.com` under cnsa_2_0_strict to immediate_hndl (critical).
      const strictPolicyHandler = pqcTlsProbe({
        enabled: true,
        allowlist: ['app.example.com'],
        policy: {
          version: 1,
          posture: 'cnsa_2_0_strict',
          overrides: [
            {
              hostPattern: 'app.example.com',
              dataClassification: 'regulated_health_finance_pii',
              shelfLifeYears: 10,
              reason: 'CNSA 2.0 strict edge policy',
            },
          ],
        },
        now: () => new Date('2026-12-19T12:00:00.000Z'),
        probe: classicalProbe,
      });
      await strictPolicyHandler(
        makeFakeJob('00000000-0000-0000-0000-000000000022', PQC_TLS_PROBE, {
          domain: 'app.example.com',
        }),
        jobCtx
      );

      // Ephemeral static host suppresses noisy pqc_tls:no_pqc_kex finding.
      const staticHandler = pqcTlsProbe({
        enabled: true,
        allowlist: ['static.example.com'],
        now: () => new Date('2026-12-19T12:00:00.000Z'),
        probe: classicalProbe,
      });
      const staticRes = await staticHandler(
        makeFakeJob('00000000-0000-0000-0000-000000000023', PQC_TLS_PROBE, {
          domain: 'static.example.com',
        }),
        jobCtx
      );
      expect(staticRes).toEqual({
        probed: 1,
        hybrid_negotiated: 0,
        findings_created: 0,
        findings_closed: 0,
        partial_coverage: false,
        failed_engines: [],
        engine_outcomes: { pqc: 'ok' },
      });

      const findings = await scanner<
        { asset_key: string; severity: string; evidence: Record<string, unknown> }[]
      >`
        select a.key as asset_key, f.severity, f.evidence
        from findings f join assets a on a.id = f.asset_id
        where f.source = 'pqc' and f.rule_id = 'pqc_tls:no_pqc_kex'
        order by a.key`;
      expect(findings).toHaveLength(2);
      expect(findings[0]?.asset_key).toBe('domain:app.example.com');
      expect(findings[0]?.severity).toBe('critical');
      expect(findings[0]?.evidence.hndl_tier).toBe('immediate_hndl');
      expect(findings[0]?.evidence.hndl_classification).toBe('regulated_health_finance_pii');
      expect(findings[0]?.evidence.hndl_evidence_basis).toBe('declared_policy');
      expect(findings[0]?.evidence.hndl_shelf_life_years).toBe(10);
      expect(findings[0]?.evidence.hndl_policy_override).toBe('CNSA 2.0 strict edge policy');

      expect(findings[1]?.asset_key).toBe('domain:billing.example.com');
      expect(findings[1]?.severity).toBe('high');
      expect(findings[1]?.evidence.hndl_tier).toBe('urgent_migration');
      expect(findings[1]?.evidence.hndl_classification).toBe('customer_application_traffic');
      expect(findings[1]?.evidence.hndl_evidence_basis).toBe('unverified_default');
      expect(findings[1]?.evidence.hndl_shelf_life_years).toBe(5);
    });
  });
});
