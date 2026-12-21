// Native Panoptes Post-Quantum Cryptography (PQC) Crypto-Agility & CBOM Scanner (`pqc.scan`).
// Deterministically inspects JS/TS, Python, Go, Rust, Java, PEM/JWK, and TLS/Nginx/Caddy/Envoy/
// Terraform/K8s configuration files to build a Cryptography Bill of Materials (`pqc_crypto_assets`
// + CycloneDX 1.7 CBOM in `sbom_snapshots`), classify primitives against NIST FIPS 203/204/205 and
// NSA CNSA 2.0 timelines, and file or close `pqc:*` findings (`source: 'pqc'`).

import { createHash, randomUUID } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { mkdir, mkdtemp, open, rm } from 'node:fs/promises';
import path from 'node:path';
import {
  PQC_SCAN,
  branchSchema,
  fileFinding,
  isWatchableUrl,
  repoNameSchema,
  repositoryAsset,
  setStatus,
} from '@panoptes/capabilities';
import {
  type PqcAssetType,
  type PqcPrimitive,
  type PqcScoringCategory,
  type PqcStatus,
  type Severity,
  classifyPqcScoringCategory,
} from '@panoptes/core';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import {
  isMockOrTestHelperPath,
  isStaticAnalysisRuleContent,
  isStaticAnalysisRulePath,
} from '../code/classification.js';
import { writeTree } from '../code/tree.js';
import { recordScanEngineRun, safeEngineErrorReason } from '../engine-health.js';
import { fetchBranch } from '../inventory/git.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { persistSbomSnapshot } from '../thirdparty/syft.js';
import {
  HNDL_MAX_CONTEXT_FILES,
  HNDL_MAX_CONTEXT_FILE_BYTES,
  HNDL_MAX_POLICY_BYTES,
  HNDL_POLICY_FILENAME,
  assessHndlExposure,
  type HndlAssetAssessment,
  type HndlAssessmentReport,
  type HndlPolicy,
  type HndlSummary,
  normalizePosixPath,
  parseHndlPolicyText,
} from './hndl.js';

export const PANOPTES_PQC_VERSION = '1.0.0';
export const PQC_MAX_FILE_BYTES = 512 * 1024;
export const PQC_MAX_ASSETS = 5_000;

export interface DetectedCryptoAsset {
  sourcePath: string;
  lineNumber: number;
  assetType: PqcAssetType;
  algorithm: string;
  keySizeBits: number | null;
  primitive: PqcPrimitive;
  pqcStatus: PqcStatus;
  scoringCategory?: PqcScoringCategory;
  cnsa2Target: string;
  ruleId: string;
  severity: Severity;
  description: string;
  remediation: string;
}

interface CryptoRuleContext {
  path: string;
  line: string;
  lines: readonly string[];
  lineIndex: number;
  match: RegExpExecArray;
}

interface CryptoRule {
  pattern: RegExp;
  assetType: PqcAssetType;
  algorithm: string | ((match: RegExpExecArray) => string);
  keySizeBits: number | null | ((match: RegExpExecArray) => number | null);
  primitive: PqcPrimitive;
  pqcStatus: PqcStatus | ((keyBits: number | null) => PqcStatus);
  cnsa2Target: string;
  ruleId: string;
  description: string;
  remediation: string;
  matchFilter?: (ctx: CryptoRuleContext) => boolean;
}

const SCANNABLE_EXTENSIONS: ReadonlySet<string> = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.pem',
  '.crt',
  '.cer',
  '.key',
  '.pub',
  '.jwk',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.conf',
  '.cfg',
  '.tf',
  '.hcl',
  '.env',
  '.properties',
  '.sh',
]);

const SCANNABLE_BASENAMES: ReadonlySet<string> = new Set([
  'caddyfile',
  'nginx.conf',
  'envoy.yaml',
  'envoy.yml',
  'dockerfile',
]);

/**
 * Returns true when `filePath` is a test, fixture, mock, stub, fake, or test-helper file
 * that must be excluded from production PQC/HNDL inventory and CNSA 2.0 readiness scoring.
 */
export const isPqcMockOrTestHelperPath = isMockOrTestHelperPath;

export function isPqcScannablePath(filePath: string): boolean {
  if (isPqcMockOrTestHelperPath(filePath) || isStaticAnalysisRulePath(filePath)) return false;
  const lower = filePath.toLowerCase();
  const base = path.posix.basename(lower);
  if (base === HNDL_POLICY_FILENAME) return false;
  if (SCANNABLE_BASENAMES.has(base)) return true;
  const ext = path.posix.extname(base);
  return SCANNABLE_EXTENSIONS.has(ext);
}

const FUNCTION_BOUNDARY_RE =
  /^\s*(?:export\s+)?(?:default\s+)?(?:(?:async\s+)?(?:function\b|def\b|func\b)|(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*(?:\s*:\s*[^=\n]{1,80})?\s*=\s*(?:async\s+)?(?:\([^)\n]{0,200}\)(?:\s*:\s*[^=\n]{1,80})?\s*=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)|(?:public|private|protected|internal)\s+(?:static\s+)?(?:async\s+)?[A-Za-z0-9_<>,[\]\s]+\s+[A-Za-z_][A-Za-z0-9_]*\s*\()/;

const UUIDV5_MARKER_RE =
  /(?:uuid[-_]?v?5|v5[-_]?uuid|uuid_namespace|namespace_dns|namespace_url|namespace_oid|namespace_x500|\brfc\s*4122\b|\brfc\s*9562\b)/i;

const UUIDV5_VERSION_MASK_RE = /(?:&\s*0x0f\s*\)?\s*\|\s*0x50|\|\s*0x50\b)/i;
const UUIDV5_VARIANT_MASK_RE = /(?:&\s*0x3f\s*\)?\s*\|\s*0x80|\|\s*0x80\b)/i;
const UUID_WORD_RE = /\buuid\b/i;

const SECURITY_HASH_MISUSE_RE =
  /\b(?:createHmac|hmac|password|passwd|pbkdf2|bcrypt|argon2|verifySignature|signPayload|signature|jwt|authToken|sessionToken|csrfToken|apiKey|secretHash|tokenHash|passwordHash|certFingerprint)\b/i;

/**
 * Extracts a function-bounded line window around `lineIndex` so adjacent unrelated functions in
 * the same file cannot leak UUIDv5 or RSA context across function boundaries.
 */
function functionBoundedWindow(
  lines: readonly string[],
  lineIndex: number,
  maxUp: number,
  maxDown: number
): string {
  const minStart = Math.max(0, lineIndex - maxUp);
  let start = lineIndex;
  for (;;) {
    const current = lines[start] ?? '';
    if (FUNCTION_BOUNDARY_RE.test(current)) {
      // Include up to 2 comment lines immediately above the enclosing function header.
      const commentFloor = Math.max(minStart, start - 2);
      while (start > commentFloor && /^\s*(?:\/\/|#|\/\*|\*)/.test(lines[start - 1] ?? '')) {
        start -= 1;
      }
      break;
    }
    if (start <= minStart) break;
    start -= 1;
  }

  let end = lineIndex;
  const maxEnd = Math.min(lines.length - 1, lineIndex + maxDown);
  while (end < maxEnd) {
    const next = lines[end + 1] ?? '';
    if (FUNCTION_BOUNDARY_RE.test(next)) break;
    end += 1;
  }

  return lines.slice(start, end + 1).join('\n');
}

/**
 * Returns true when a SHA-1 invocation sits in a deterministic RFC 4122 / RFC 9562 UUIDv5
 * namespace+name identifier derivation helper rather than a security/auth hash.
 */
export function isRfc4122UuidV5Context(
  lines: readonly string[],
  lineIndex: number,
  filePath = ''
): boolean {
  const localStart = Math.max(0, lineIndex - 1);
  const localEnd = Math.min(lines.length - 1, lineIndex + 1);
  const localSlice = lines.slice(localStart, localEnd + 1).join('\n');
  if (SECURITY_HASH_MISUSE_RE.test(localSlice)) return false;

  const windowText = functionBoundedWindow(lines, lineIndex, 14, 16);
  if (UUIDV5_MARKER_RE.test(windowText)) return true;

  if (/(?:uuid[-_]?v5|v5[-_]?uuid)/i.test(filePath) && !SECURITY_HASH_MISUSE_RE.test(windowText)) {
    return true;
  }

  if (UUIDV5_VERSION_MASK_RE.test(windowText)) {
    if (
      UUIDV5_VARIANT_MASK_RE.test(windowText) ||
      UUID_WORD_RE.test(windowText) ||
      /uuid/i.test(filePath)
    ) {
      return true;
    }
  }

  // Go `import "crypto/sha1"` sits at the top of the file outside the helper function body.
  // Exclude the import line only when every `sha1.` usage in the file is an RFC 4122 UUIDv5 helper.
  const currentLine = lines[lineIndex] ?? '';
  if (/^\s*(?:import\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\s+)?['"]crypto\/sha1['"]/.test(currentLine)) {
    const usageLines: number[] = [];
    for (let i = 0; i < lines.length; i += 1) {
      if (i === lineIndex) continue;
      if (/\bsha1\.(?:New|Sum)\s*\(/.test(lines[i] ?? '')) {
        usageLines.push(i);
      }
    }
    if (
      usageLines.length > 0 &&
      usageLines.every((usageIdx) => isRfc4122UuidV5Context(lines, usageIdx, filePath))
    ) {
      return true;
    }
  }
  return false;
}

const RSA_KEYGEN_CONTEXT_CI_RE =
  /\b(?:rsa|rsapublickey|rsaprivatekey|rsakey|pem|pkcs\d*|keypair|key_pair|keypairgenerator|generatekeypair|generate_private_key|generatekey|genrsa|ssh-keygen|x509|modulus|private_?key|public_?key|jwk|openssl)\b|(?:^|[_-])rsa(?:$|[_-])/i;
const RSA_CAMEL_CONTEXT_RE =
  /(?:generate|create|import|export|parse|load)Rsa\b|\bRsa(?:Key|Public|Private|Modulus|Oaep|Pss)/;
const NON_RSA_NUMERIC_CONTEXT_RE =
  /\b(?:dmx|dmx512|artnet|art-net|sacn|universe|fixture|channel|channels|fft|pcm|audio|sample_?rate|bitsPerSample|pixel|bitmap|rgb|rgba|buffer|chunk|aes|hmac|sha-?512|sha512|pbkdf2|scrypt|argon2|ed25519|ecdsa)\b/i;
const NON_RSA_CRYPTO_WINDOW_RE =
  /\b(?:hmac|createHmac|sha-?512|sha512|aes|chacha20|pbkdf2|scrypt|argon2|hkdf|ed25519|ecdsa|x25519)\b/i;

function hasRsaKeygenContext(lines: readonly string[], lineIndex: number): boolean {
  const line = lines[lineIndex] ?? '';
  const windowText = functionBoundedWindow(lines, lineIndex, 4, 4);
  const hasExplicitRsa =
    /\brsa\b|(?:^|[_-])rsa(?:$|[_-])|\bgenrsa\b|\bmodulus\b|\bpkcs\d*\b/i.test(windowText) ||
    RSA_CAMEL_CONTEXT_RE.test(windowText);
  if (
    (NON_RSA_NUMERIC_CONTEXT_RE.test(line) || NON_RSA_CRYPTO_WINDOW_RE.test(windowText)) &&
    !hasExplicitRsa
  ) {
    return false;
  }
  return RSA_KEYGEN_CONTEXT_CI_RE.test(windowText) || RSA_CAMEL_CONTEXT_RE.test(windowText);
}

const TLS_1_3_MARKER_RE = /\b(?:TLSv1\.3|TLS_?1_3|VersionTLS13|TLS1\.3|TLSv1_3)\b/i;
const TLS_1_2_MAX_CAP_RE =
  /\b(?:max(?:imum)?[_-]?(?:tls[_-]?)?(?:protocol[_-]?)?version|MaxVersion|max_protocol|MaximumProtocol|tls_max_version|max_tls_version)\s*[:=]\s*['"]?(?:ssl\.TLSVersion\.|tls\.)?(?:TLSv?1[._]2|VersionTLS12|TLS_?1_2|1\.2)\b/i;
const TLS_1_2_FORCED_ONLY_RE = /\bPROTOCOL_TLSv1_2\b/;
const TLS_1_2_MIN_FLOOR_KEY_RE =
  /\b(?:min(?:imum)?[_-]?(?:tls[_-]?)?(?:protocol[_-]?)?version|MinVersion|min_protocol|MinProtocol|MinimumProtocol|tls_min_version|min_tls_version|ssl_min_protocol|minVersion)\s*[:=]\s*['"]?(?:ssl\.TLSVersion\.|tls\.)?(?:TLSv?1[._]2|VersionTLS12|TLS_?1_2|1\.2)\b/i;

/**
 * Returns true when a TLS 1.2 reference configures a minimum compatibility floor while still
 * allowing TLS 1.3 (for example `minVersion: 'TLSv1.2'`, `MinVersion: tls.VersionTLS12`,
 * `tls_min_version = "1.2"`, or `ssl_protocols TLSv1.2 TLSv1.3;`), rather than pinning traffic
 * strictly to TLS 1.2.
 */
export function isTls12CompatibilityFloor(lines: readonly string[], lineIndex: number): boolean {
  const line = lines[lineIndex] ?? '';
  if (TLS_1_2_FORCED_ONLY_RE.test(line)) return false;

  const start = Math.max(0, lineIndex - 3);
  const end = Math.min(lines.length - 1, lineIndex + 3);
  const windowText = lines.slice(start, end + 1).join('\n');
  if (TLS_1_2_MAX_CAP_RE.test(windowText)) return false;

  if (TLS_1_3_MARKER_RE.test(line)) return true;
  if (TLS_1_2_MIN_FLOOR_KEY_RE.test(line)) return true;
  return false;
}

const CRYPTO_RULES: readonly CryptoRule[] = [
  // ---- Hybrid / Post-Quantum Ready (FIPS 203/204/205 & CNSA 2.0) ----
  {
    pattern:
      /\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768|mlkem768x25519|sntrup761x25519)\b/i,
    assetType: 'protocol',
    algorithm: (m) => m[1] ?? 'X25519MLKEM768',
    keySizeBits: (m) => {
      const val = (m[1] ?? '').toLowerCase();
      if (val.includes('1024')) return 1024;
      if (val.includes('761')) return 761;
      return 768;
    },
    primitive: 'kem',
    pqcStatus: 'hybrid_ready',
    cnsa2Target: 'FIPS 203 ML-KEM-1024',
    ruleId: 'pqc:hybrid_kex_present',
    description: 'Hybrid post-quantum key exchange algorithm detected.',
    remediation:
      'Maintain hybrid post-quantum key exchange and track CNSA 2.0 ML-KEM-1024 transition.',
  },
  {
    pattern:
      /\b(ML-KEM-1024|ML-KEM-768|ML-KEM-512|ML_KEM_1024|ML_KEM_768|ML-KEM|mlkem1024|mlkem768)\b/i,
    assetType: 'algorithm',
    algorithm: (m) => (m[1] ?? 'ML-KEM').toUpperCase().replaceAll('_', '-'),
    keySizeBits: (m) => {
      const text = m[1] ?? '';
      if (text.includes('1024')) return 1024;
      if (text.includes('768')) return 768;
      if (text.includes('512')) return 512;
      return null;
    },
    primitive: 'kem',
    pqcStatus: 'quantum_safe',
    cnsa2Target: 'FIPS 203 ML-KEM-1024',
    ruleId: 'pqc:ml_kem_present',
    description: 'NIST FIPS 203 ML-KEM post-quantum key encapsulation mechanism detected.',
    remediation: 'Ensure parameter sets meet CNSA 2.0 ML-KEM-1024 requirements where mandated.',
  },
  {
    pattern: /\b(ML-DSA-87|ML-DSA-65|ML-DSA-44|ML_DSA_87|ML_DSA_65|ML-DSA|mldsa87|mldsa65)\b/i,
    assetType: 'algorithm',
    algorithm: (m) => (m[1] ?? 'ML-DSA').toUpperCase().replaceAll('_', '-'),
    keySizeBits: null,
    primitive: 'signature',
    pqcStatus: 'quantum_safe',
    cnsa2Target: 'FIPS 204 ML-DSA-87',
    ruleId: 'pqc:ml_dsa_present',
    description: 'NIST FIPS 204 ML-DSA post-quantum digital signature algorithm detected.',
    remediation:
      'Ensure signature parameters align with CNSA 2.0 ML-DSA-87 guidance where applicable.',
  },
  {
    pattern: /\b(SLH-DSA(?:-[A-Za-z0-9]+)?|SLH_DSA|SPHINCS\+?)\b/i,
    assetType: 'algorithm',
    algorithm: (m) => (m[1] ?? 'SLH-DSA').toUpperCase().replaceAll('_', '-'),
    keySizeBits: null,
    primitive: 'signature',
    pqcStatus: 'quantum_safe',
    cnsa2Target: 'FIPS 205 SLH-DSA',
    ruleId: 'pqc:slh_dsa_present',
    description: 'NIST FIPS 205 stateless hash-based post-quantum signature algorithm detected.',
    remediation: 'Keep FIPS 205 parameter sets aligned with upstream library releases.',
  },
  {
    pattern:
      /\b(AES-256-GCM|aes-256-gcm|AES_256_GCM|ChaCha20-Poly1305|chacha20-poly1305|AES256GCM)\b/,
    assetType: 'algorithm',
    algorithm: (m) => {
      const val = (m[1] ?? '').toLowerCase();
      return val.includes('chacha') ? 'ChaCha20-Poly1305' : 'AES-256-GCM';
    },
    keySizeBits: 256,
    primitive: 'symmetric',
    pqcStatus: 'quantum_safe',
    cnsa2Target: 'AES-256-GCM',
    ruleId: 'pqc:symmetric_quantum_safe',
    description:
      '256-bit authenticated symmetric cipher suitable for CNSA 2.0 post-quantum security.',
    remediation: 'No PQC migration required for 256-bit AEAD ciphers; maintain unique nonces.',
  },
  {
    pattern: /\b(SHA-384|SHA-512|SHA3-384|SHA3-512|sha384|sha512)\b/,
    assetType: 'algorithm',
    algorithm: (m) => {
      const v = (m[1] ?? '').toUpperCase();
      if (v === 'SHA384') return 'SHA-384';
      if (v === 'SHA512') return 'SHA-512';
      return v;
    },
    keySizeBits: (m) => ((m[1] ?? '').includes('512') ? 512 : 384),
    primitive: 'hash',
    pqcStatus: 'quantum_safe',
    cnsa2Target: 'SHA-384 / SHA-512',
    ruleId: 'pqc:hash_quantum_safe',
    description: 'CNSA 2.0-compliant collision-resistant cryptographic hash detected.',
    remediation: 'No PQC migration required for SHA-384/SHA-512.',
  },

  // ---- Deprecated Now (Immediate Risk / Legacy Protocols & Weak Primitives) ----
  {
    pattern:
      /\b(SSLv3|TLSv1(?:\.[01]|_[01])?(?![.\d_])|TLS_?1_[01](?![\d_])|VersionTLS1[01](?!\d)|TLS1\.[01](?![.\d])|PROTOCOL_(?:SSLv3|TLSv1(?:_1)?)(?![.\d_]))\b/,
    assetType: 'protocol',
    algorithm: (m) => {
      const t = m[1] ?? 'TLS-1.1';
      if (/sslv3/i.test(t)) return 'SSLv3';
      if (/1[._]?0|TLSv1$/i.test(t)) return 'TLS-1.0';
      return 'TLS-1.1';
    },
    keySizeBits: null,
    primitive: 'tls',
    pqcStatus: 'deprecated_now',
    cnsa2Target: 'TLS 1.3 + X25519MLKEM768',
    ruleId: 'pqc:legacy_tls_protocol',
    description:
      'Deprecated TLS/SSL protocol version (< TLS 1.2) referenced in code or server config.',
    remediation:
      'Enforce TLS 1.3 minimum (with TLS 1.2 only if strictly needed for compatibility) and enable hybrid X25519MLKEM768 key exchange.',
  },
  {
    pattern:
      /\b(?:createHash|hashlib\.|MessageDigest\.getInstance|crypto\/|Digest::)\s*\(?\s*['"]?(md5|sha1|sha-1)['"]?/i,
    assetType: 'algorithm',
    algorithm: (m) => ((m[1] ?? '').toLowerCase().startsWith('md5') ? 'MD5' : 'SHA-1'),
    keySizeBits: (m) => ((m[1] ?? '').toLowerCase().startsWith('md5') ? 128 : 160),
    primitive: 'hash',
    pqcStatus: 'deprecated_now',
    cnsa2Target: 'SHA-384 / SHA-512',
    ruleId: 'pqc:deprecated_hash',
    description: 'Cryptographically broken hash primitive (MD5 or SHA-1) used.',
    remediation: 'Replace MD5/SHA-1 with SHA-256, SHA-384, or SHA-512 (or Argon2id for passwords).',
    matchFilter: ({ match, lines, lineIndex, path: filePath }) => {
      const rawAlg = (match[1] ?? '').toLowerCase();
      if (rawAlg.startsWith('md5')) return true;
      return !isRfc4122UuidV5Context(lines, lineIndex, filePath);
    },
  },
  {
    pattern: /\b(DES-EDE3|3DES|TripleDES|DES\/ECB|RC4|arcfour|aes-128-ecb|des-cbc)\b/i,
    assetType: 'algorithm',
    algorithm: (m) => (m[1] ?? '3DES').toUpperCase(),
    keySizeBits: 112,
    primitive: 'symmetric',
    pqcStatus: 'deprecated_now',
    cnsa2Target: 'AES-256-GCM',
    ruleId: 'pqc:deprecated_cipher',
    description: 'Legacy or weak symmetric cipher (DES/3DES/RC4/ECB) detected.',
    remediation: 'Migrate to AES-256-GCM or ChaCha20-Poly1305.',
  },
  {
    pattern: /\b(?:alg|algorithm|algorithms)\s*[:=]\s*\[?\s*['"]none['"]/i,
    assetType: 'jwt',
    algorithm: 'JWT-none',
    keySizeBits: null,
    primitive: 'signature',
    pqcStatus: 'deprecated_now',
    cnsa2Target: 'FIPS 204 ML-DSA-87',
    ruleId: 'pqc:jwt_none_algorithm',
    description: 'Unsigned JWT algorithm "none" configured or accepted.',
    remediation:
      'Reject alg=none explicitly and enforce asymmetric or post-quantum signature verification.',
  },

  // ---- Quantum-Vulnerable Classical Asymmetric & JWT (NIST IR 8547 / CNSA 2.0 2030 Deprecation) ----
  {
    pattern: /\b(RSA-OAEP|RSA_OAEP|PKCS1_OAEP|RSAES-OAEP)\b/i,
    assetType: 'algorithm',
    algorithm: 'RSA-OAEP',
    keySizeBits: null,
    primitive: 'kem',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'FIPS 203 ML-KEM-1024 + AES-256-GCM',
    ruleId: 'pqc:classical_rsa_oaep',
    description:
      'Classical RSA-OAEP asymmetric encryption or key wrapping detected (vulnerable to harvest-now-decrypt-later attacks).',
    remediation:
      'Wrap data-encryption keys with hybrid X25519 + ML-KEM-768/1024 (FIPS 203) and AES-256-GCM.',
  },
  {
    pattern: /\b(ECIES|crypto_box|nacl\.box|box\.Seal|box\.Open)\b/i,
    assetType: 'algorithm',
    algorithm: (m) => (/ecies/i.test(m[1] ?? '') ? 'ECIES' : 'NaCl-Box'),
    keySizeBits: 256,
    primitive: 'kem',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'FIPS 203 ML-KEM-1024 + AES-256-GCM',
    ruleId: 'pqc:classical_ecies_box',
    description:
      'Classical elliptic-curve asymmetric encryption (ECIES / NaCl box) detected (vulnerable to harvest-now-decrypt-later attacks).',
    remediation:
      'Migrate asymmetric archive or message key encapsulation to hybrid X25519 + ML-KEM-768/1024.',
  },
  {
    pattern:
      /\b(AES-128-GCM|aes-128-gcm|AES_128_GCM|AES-128-CBC|aes-128-cbc|AES_128_CBC|AES-128-CTR|aes-128-ctr|AES128)\b/,
    assetType: 'algorithm',
    algorithm: (m) => {
      const raw = (m[1] ?? 'AES-128').toUpperCase().replaceAll('_', '-');
      return raw === 'AES128' ? 'AES-128' : raw;
    },
    keySizeBits: 128,
    primitive: 'symmetric',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'AES-256-GCM',
    ruleId: 'pqc:grover_aes_128',
    description:
      '128-bit AES symmetric cipher detected (effective 64-bit post-quantum strength under Grover algorithm; below CNSA 2.0 AES-256 target).',
    remediation: 'Upgrade 128-bit AES encryption to AES-256-GCM or ChaCha20-Poly1305.',
  },
  {
    pattern:
      /\b(?:(?:modulusLength|rsa\.GenerateKey|rsa\.generate_private_key|RSA\.generate|RSAPublicKey|RSAPrivateKey|RSAKey|openssl\s+genrsa|generateKeyPair(?:Sync)?\s*\(\s*['"]rsa(?:-pss)?['"])[^\n]{0,80}?\b(512|1024|2048|3072|4096)\b|ssh-keygen\b[^\n]{0,60}?-t\s+rsa\b[^\n]{0,40}?-b\s+(512|1024|2048|3072|4096)\b|ssh-keygen\b[^\n]{0,40}?-b\s+(512|1024|2048|3072|4096)\b[^\n]{0,40}?-t\s+rsa\b|RSA[-_]?(512|1024|2048|3072|4096)\b)/i,
    assetType: 'key',
    algorithm: (m) => `RSA-${m[1] ?? m[2] ?? m[3] ?? m[4] ?? '2048'}`,
    keySizeBits: (m) => {
      const n = Number(m[1] ?? m[2] ?? m[3] ?? m[4]);
      return Number.isFinite(n) && n >= 1 ? n : 2048;
    },
    primitive: 'signature',
    pqcStatus: (bits) => (bits !== null && bits < 2048 ? 'deprecated_now' : 'vulnerable_2030'),
    cnsa2Target: 'FIPS 204 ML-DSA-87 / FIPS 203 ML-KEM-1024',
    ruleId: 'pqc:classical_rsa_key',
    description:
      'Classical RSA key generation or modulus configuration detected (vulnerable to Shor algorithm).',
    remediation:
      'Ensure RSA keys are >= 3072 bits immediately and plan crypto-agile migration to FIPS 204 ML-DSA / FIPS 203 ML-KEM before 2030.',
  },
  {
    pattern:
      /(?:^|[^A-Za-z0-9])(?:key_size|keySize|bits)\b[^\n]{0,40}?\b(512|1024|2048|3072|4096)\b/i,
    assetType: 'key',
    algorithm: (m) => `RSA-${m[1] ?? '2048'}`,
    keySizeBits: (m) => {
      const n = Number(m[1]);
      return Number.isFinite(n) && n >= 1 ? n : 2048;
    },
    primitive: 'signature',
    pqcStatus: (bits) => (bits !== null && bits < 2048 ? 'deprecated_now' : 'vulnerable_2030'),
    cnsa2Target: 'FIPS 204 ML-DSA-87 / FIPS 203 ML-KEM-1024',
    ruleId: 'pqc:classical_rsa_key',
    description:
      'Classical RSA key generation or modulus configuration detected (vulnerable to Shor algorithm).',
    remediation:
      'Ensure RSA keys are >= 3072 bits immediately and plan crypto-agile migration to FIPS 204 ML-DSA / FIPS 203 ML-KEM before 2030.',
    matchFilter: ({ lines, lineIndex }) => hasRsaKeygenContext(lines, lineIndex),
  },
  {
    pattern: /\b(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA)\b/,
    assetType: 'jwt',
    algorithm: (m) => `JWT-${m[1] ?? 'RS256'}`,
    keySizeBits: null,
    primitive: 'signature',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'FIPS 204 ML-DSA-87',
    ruleId: 'pqc:classical_jwt_alg',
    description: 'Classical asymmetric JWT signing algorithm detected (RSA/ECDSA/EdDSA).',
    remediation:
      'Inventory JWT issuers/verifiers for crypto-agility and plan migration to ML-DSA JWT profiles when standardized.',
  },
  {
    pattern:
      /\b(secp256k1|prime256v1|secp256r1|secp384r1|P-256|P-384|P-521|ECDSA|ecdsa\.GenerateKey)\b/,
    assetType: 'algorithm',
    algorithm: (m) => {
      const v = m[1] ?? 'ECDSA';
      if (v === 'ecdsa.GenerateKey' || v === 'ECDSA') return 'ECDSA';
      return `ECDSA-${v}`;
    },
    keySizeBits: (m) => {
      const v = m[1] ?? '';
      if (v.includes('521')) return 521;
      if (v.includes('384')) return 384;
      if (v.includes('256')) return 256;
      return null;
    },
    primitive: 'signature',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'FIPS 204 ML-DSA-87',
    ruleId: 'pqc:classical_ecdsa',
    description: 'Classical elliptic-curve cryptography (ECDSA) detected.',
    remediation:
      'Abstract signature interfaces for crypto-agility and schedule transition to NIST FIPS 204 ML-DSA.',
  },
  {
    pattern: /\b(Ed25519|ed25519|Ed448|ed448)\b/,
    assetType: 'algorithm',
    algorithm: (m) => ((m[1] ?? '').toLowerCase().includes('448') ? 'Ed448' : 'Ed25519'),
    keySizeBits: (m) => ((m[1] ?? '').toLowerCase().includes('448') ? 448 : 256),
    primitive: 'signature',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'FIPS 204 ML-DSA-87',
    ruleId: 'pqc:classical_eddsa',
    description: 'Classical Edwards-curve digital signature algorithm (Ed25519/Ed448) detected.',
    remediation: 'Track in CBOM and prepare hybrid/ML-DSA signature migration under NIST IR 8547.',
  },
  {
    pattern:
      /\b(X25519|x25519|X448|createECDH|createDiffieHellman|ECDH)\b(?![-_]?MLKEM|[-_]?Kyber)/,
    assetType: 'algorithm',
    algorithm: (m) => {
      const v = m[1] ?? 'ECDH';
      if (/x25519/i.test(v)) return 'X25519';
      if (/x448/i.test(v)) return 'X448';
      return 'ECDH';
    },
    keySizeBits: (m) => (/x448/i.test(m[1] ?? '') ? 448 : 256),
    primitive: 'kem',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'FIPS 203 ML-KEM-1024',
    ruleId: 'pqc:classical_kex',
    description:
      'Classical key exchange (X25519/ECDH/DH) vulnerable to harvest-now-decrypt-later attacks.',
    remediation: 'Upgrade key agreement to hybrid X25519MLKEM768 or FIPS 203 ML-KEM.',
  },
  {
    pattern: /-----BEGIN (RSA PRIVATE KEY|EC PRIVATE KEY|PRIVATE KEY|PUBLIC KEY|CERTIFICATE)-----/,
    assetType: ((): PqcAssetType => 'certificate')(),
    algorithm: (m) => {
      const kind = m[1] ?? 'CERTIFICATE';
      if (kind.includes('RSA')) return 'PEM-RSA-Key';
      if (kind.includes('EC')) return 'PEM-EC-Key';
      if (kind === 'CERTIFICATE') return 'X509-PEM-Certificate';
      return 'PEM-Asymmetric-Key';
    },
    keySizeBits: null,
    primitive: 'signature',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'FIPS 204 ML-DSA-87',
    ruleId: 'pqc:pem_classical_material',
    description:
      'PEM-encoded classical certificate or asymmetric key material detected in repository.',
    remediation:
      'Inventory certificates/keys for PQC migration and remove any private key material from source control.',
  },
  {
    pattern: /"kty"\s*:\s*"(RSA|EC|OKP)"/,
    assetType: 'key',
    algorithm: (m) => `JWK-${m[1] ?? 'RSA'}`,
    keySizeBits: null,
    primitive: 'signature',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'FIPS 204 ML-DSA-87',
    ruleId: 'pqc:jwk_classical_key',
    description: 'Classical asymmetric JSON Web Key (JWK) type detected.',
    remediation: 'Track JWK keysets in CBOM and plan rotation to post-quantum JWK algorithms.',
  },
  {
    pattern:
      /\b(?:min(?:imum)?[_-]?(?:tls[_-]?)?(?:protocol[_-]?)?version|MinVersion|min_protocol|MinProtocol|MinimumProtocol|tls_min_version|min_tls_version|ssl_min_protocol|minVersion)\s*[:=]\s*['"]?(?:ssl\.TLSVersion\.|tls\.)?(?:TLSv?1[._]2|VersionTLS12|TLS_?1_2|1\.2)\b|\b(?:TLSv1\.2|TLS_?1_2|VersionTLS12|TLS1\.2|TLSv1_2)(?![.\d_])\b/i,
    assetType: 'protocol',
    algorithm: 'TLS-1.2',
    keySizeBits: null,
    primitive: 'tls',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'TLS 1.3 + X25519MLKEM768',
    ruleId: 'pqc:tls_1_2_min_floor',
    description:
      'TLS 1.2 configured as a minimum compatibility floor alongside TLS 1.3; TLS 1.3 hybrid PQC remains negotiable for modern clients while TLS 1.2 clients fall back to classical key exchange.',
    remediation:
      'Monitor TLS 1.2 client traffic and plan raising the minimum version to TLS 1.3 once legacy clients are retired.',
    matchFilter: ({ lines, lineIndex }) => isTls12CompatibilityFloor(lines, lineIndex),
  },
  {
    pattern: /\b(PROTOCOL_TLSv1_2|TLSv1\.2|TLS_?1_2|VersionTLS12|TLS1\.2|TLSv1_2)(?![.\d_])\b/,
    assetType: 'protocol',
    algorithm: 'TLS-1.2',
    keySizeBits: null,
    primitive: 'tls',
    pqcStatus: 'vulnerable_2030',
    cnsa2Target: 'TLS 1.3 + X25519MLKEM768',
    ruleId: 'pqc:tls_1_2_classical',
    description:
      'TLS 1.2 protocol configured without TLS 1.3; TLS 1.2 does not support standard TLS 1.3 hybrid PQC key exchange.',
    remediation: 'Enable TLS 1.3 with X25519MLKEM768 hybrid key exchange and phase out TLS 1.2.',
    matchFilter: ({ lines, lineIndex }) => !isTls12CompatibilityFloor(lines, lineIndex),
  },
];

function severityForPqcStatus(status: PqcStatus, algorithm: string): Severity {
  if (status === 'deprecated_now') {
    if (
      algorithm === 'SSLv3' ||
      algorithm === 'TLS-1.0' ||
      algorithm === 'TLS-1.1' ||
      algorithm === 'JWT-none' ||
      algorithm === 'RSA-512' ||
      algorithm === 'RSA-1024'
    ) {
      return 'high';
    }
    return 'medium';
  }
  if (status === 'vulnerable_2030') return 'info';
  return 'info';
}

export interface PqcCategoryReadiness {
  total: number;
  quantumSafe: number;
  hybridReady: number;
  vulnerable2030: number;
  deprecatedNow: number;
  readinessScore: number;
}

export interface PqcReadinessSummary {
  totalAssets: number;
  quantumSafe: number;
  hybridReady: number;
  vulnerable2030: number;
  deprecatedNow: number;
  readinessScore: number;
  trafficReadinessScore: number;
  byCategory: Record<PqcScoringCategory, PqcCategoryReadiness>;
  cnsa2Milestones: {
    nssAcquisitionGate: '2027-01-01';
    classicalDeprecation: '2030-12-31';
    fullEnforcement: '2031-12-31';
    federalTarget: '2035-01-01';
  };
}

function scoreWeightForAsset(asset: {
  pqcStatus: PqcStatus;
  scoringCategory?: PqcScoringCategory;
  ruleId?: string | null;
  primitive?: string | null;
  assetType?: string | null;
}): number {
  if (asset.pqcStatus === 'quantum_safe') return 1.0;
  if (asset.pqcStatus === 'hybrid_ready') return 0.85;
  if (asset.pqcStatus === 'deprecated_now') return 0.0;
  const category = asset.scoringCategory ?? classifyPqcScoringCategory(asset);
  return category === 'tls_compatibility_floor' ? 0.75 : 0.35;
}

/** Deterministic CNSA 2.0 / FIPS 203-205 readiness score (0..100) with per-category breakdown. */
export function computeCnsa2Readiness(
  assets: readonly Pick<
    DetectedCryptoAsset,
    'pqcStatus' | 'scoringCategory' | 'ruleId' | 'primitive' | 'assetType'
  >[]
): PqcReadinessSummary {
  let quantumSafe = 0;
  let hybridReady = 0;
  let vulnerable2030 = 0;
  let deprecatedNow = 0;
  let totalWeight = 0;

  const initBucket = (): {
    total: number;
    quantumSafe: number;
    hybridReady: number;
    vulnerable2030: number;
    deprecatedNow: number;
    weightSum: number;
  } => ({
    total: 0,
    quantumSafe: 0,
    hybridReady: 0,
    vulnerable2030: 0,
    deprecatedNow: 0,
    weightSum: 0,
  });

  const buckets: Record<PqcScoringCategory, ReturnType<typeof initBucket>> = {
    traffic_encryption: initBucket(),
    tls_compatibility_floor: initBucket(),
    non_traffic_primitives: initBucket(),
  };

  for (const asset of assets) {
    const category = asset.scoringCategory ?? classifyPqcScoringCategory(asset);
    const bucket = buckets[category];
    const weight = scoreWeightForAsset({ ...asset, scoringCategory: category });
    totalWeight += weight;
    bucket.total += 1;
    bucket.weightSum += weight;

    if (asset.pqcStatus === 'quantum_safe') {
      quantumSafe += 1;
      bucket.quantumSafe += 1;
    } else if (asset.pqcStatus === 'hybrid_ready') {
      hybridReady += 1;
      bucket.hybridReady += 1;
    } else if (asset.pqcStatus === 'vulnerable_2030') {
      vulnerable2030 += 1;
      bucket.vulnerable2030 += 1;
    } else {
      deprecatedNow += 1;
      bucket.deprecatedNow += 1;
    }
  }

  const finalizeBucket = (b: ReturnType<typeof initBucket>): PqcCategoryReadiness => ({
    total: b.total,
    quantumSafe: b.quantumSafe,
    hybridReady: b.hybridReady,
    vulnerable2030: b.vulnerable2030,
    deprecatedNow: b.deprecatedNow,
    readinessScore: b.total === 0 ? 100 : Math.round((b.weightSum / b.total) * 100),
  });

  const byCategory: Record<PqcScoringCategory, PqcCategoryReadiness> = {
    traffic_encryption: finalizeBucket(buckets.traffic_encryption),
    tls_compatibility_floor: finalizeBucket(buckets.tls_compatibility_floor),
    non_traffic_primitives: finalizeBucket(buckets.non_traffic_primitives),
  };

  const total = assets.length;
  const readinessScore = total === 0 ? 100 : Math.round((totalWeight / total) * 100);
  return {
    totalAssets: total,
    quantumSafe,
    hybridReady,
    vulnerable2030,
    deprecatedNow,
    readinessScore,
    trafficReadinessScore: byCategory.traffic_encryption.readinessScore,
    byCategory,
    cnsa2Milestones: {
      nssAcquisitionGate: '2027-01-01',
      classicalDeprecation: '2030-12-31',
      fullEnforcement: '2031-12-31',
      federalTarget: '2035-01-01',
    },
  };
}

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a;
}

function hndlAssetLookupKey(
  sourcePath: string,
  lineNumber: number,
  assetType: string,
  algorithm: string
): string {
  return `${normalizePosixPath(sourcePath)}\0${lineNumber}\0${assetType}\0${algorithm}`;
}

export interface CbomReport {
  assets: DetectedCryptoAsset[];
  summary: PqcReadinessSummary;
  truncated: boolean;
}

function scanSinglePqcFileInto(
  file: { path: string; content: string },
  dedup: Map<string, DetectedCryptoAsset>,
  maxAssets: number
): { added: number; truncated: boolean } {
  if (!isPqcScannablePath(file.path)) return { added: 0, truncated: false };
  if (Buffer.byteLength(file.content, 'utf8') > PQC_MAX_FILE_BYTES) {
    return { added: 0, truncated: false };
  }
  if (isStaticAnalysisRuleContent(file.path, file.content)) {
    return { added: 0, truncated: false };
  }
  let added = 0;
  let truncated = false;
  const lines = file.content.split('\n');
  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx] ?? '';
    if (line.trim() === '') continue;
    for (const rule of CRYPTO_RULES) {
      const match = rule.pattern.exec(line);
      if (match === null) continue;
      if (
        rule.matchFilter !== undefined &&
        !rule.matchFilter({ path: file.path, line, lines, lineIndex: idx, match })
      ) {
        continue;
      }
      const algorithm =
        typeof rule.algorithm === 'function' ? rule.algorithm(match) : rule.algorithm;
      const keySizeBits =
        typeof rule.keySizeBits === 'function' ? rule.keySizeBits(match) : rule.keySizeBits;
      const pqcStatus =
        typeof rule.pqcStatus === 'function' ? rule.pqcStatus(keySizeBits) : rule.pqcStatus;
      const assetType: PqcAssetType =
        rule.ruleId === 'pqc:pem_classical_material' && algorithm.includes('Key')
          ? 'key'
          : rule.assetType;
      const key = `${file.path}\0${assetType}\0${algorithm}`;
      const existing = dedup.get(key);
      if (existing !== undefined) {
        // If a file previously recorded a TLS 1.2 compatibility floor but also forces TLS-1.2-only,
        // upgrade the deduplicated entry to the stricter `pqc:tls_1_2_classical` classification.
        if (
          existing.ruleId === 'pqc:tls_1_2_min_floor' &&
          rule.ruleId === 'pqc:tls_1_2_classical'
        ) {
          dedup.set(key, {
            sourcePath: file.path,
            lineNumber: idx + 1,
            assetType,
            algorithm,
            keySizeBits,
            primitive: rule.primitive,
            pqcStatus,
            scoringCategory: classifyPqcScoringCategory({
              ruleId: rule.ruleId,
              primitive: rule.primitive,
              assetType,
            }),
            cnsa2Target: rule.cnsa2Target,
            ruleId: rule.ruleId,
            severity: severityForPqcStatus(pqcStatus, algorithm),
            description: rule.description,
            remediation: rule.remediation,
          });
        }
        continue;
      }
      if (dedup.size >= maxAssets) {
        truncated = true;
        break;
      }
      dedup.set(key, {
        sourcePath: file.path,
        lineNumber: idx + 1,
        assetType,
        algorithm,
        keySizeBits,
        primitive: rule.primitive,
        pqcStatus,
        scoringCategory: classifyPqcScoringCategory({
          ruleId: rule.ruleId,
          primitive: rule.primitive,
          assetType,
        }),
        cnsa2Target: rule.cnsa2Target,
        ruleId: rule.ruleId,
        severity: severityForPqcStatus(pqcStatus, algorithm),
        description: rule.description,
        remediation: rule.remediation,
      });
      added += 1;
    }
    if (truncated) break;
  }
  return { added, truncated };
}

function sortDetectedAssets(
  dedup: ReadonlyMap<string, DetectedCryptoAsset>
): DetectedCryptoAsset[] {
  return [...dedup.values()].sort(
    (a, b) =>
      a.sourcePath.localeCompare(b.sourcePath) ||
      a.lineNumber - b.lineNumber ||
      a.algorithm.localeCompare(b.algorithm)
  );
}

/** Scans in-memory repository source files into deduplicated cryptographic assets (CBOM). */
export function scanPqcFiles(
  files: readonly { path: string; content: string }[],
  options: { maxAssets?: number } = {}
): CbomReport {
  const maxAssets =
    options.maxAssets !== undefined && Number.isInteger(options.maxAssets) && options.maxAssets >= 1
      ? options.maxAssets
      : PQC_MAX_ASSETS;
  const dedup = new Map<string, DetectedCryptoAsset>();
  let truncated = false;

  for (const file of files) {
    const res = scanSinglePqcFileInto(file, dedup, maxAssets);
    if (res.truncated) {
      truncated = true;
      break;
    }
  }

  const assets = sortDetectedAssets(dedup);
  return { assets, summary: computeCnsa2Readiness(assets), truncated };
}

/** Scans repository files into a CBOM and computes Mosca HNDL urgency assessment in one step. */
export function scanPqcFilesWithHndl(
  files: readonly { path: string; content: string }[],
  options: { policy?: HndlPolicy; rootDir?: string; now?: Date } = {}
): CbomReport & { hndl: HndlAssessmentReport } {
  const cbom = scanPqcFiles(files);
  const hndl = assessHndlExposure({
    cbom,
    files,
    ...(options.policy === undefined ? {} : { policy: options.policy }),
    ...(options.rootDir === undefined ? {} : { rootDir: options.rootDir }),
    ...(options.now === undefined ? {} : { now: options.now }),
  });
  return { ...cbom, hndl };
}

/** Builds a CycloneDX 1.7 CBOM document from scanned cryptographic assets. */
export function buildCbomDocument(options: {
  repo: string;
  branch: string;
  commitSha: string | null;
  assets: readonly DetectedCryptoAsset[];
  summary: PqcReadinessSummary;
  hndl?: HndlSummary;
  assessments?: readonly HndlAssetAssessment[];
  now: Date;
}): { document: Record<string, unknown>; digestSha256: string } {
  const assessmentByKey = new Map<string, HndlAssetAssessment>();
  for (const item of options.assessments ?? []) {
    if (item.sourceKind !== 'cbom') continue;
    assessmentByKey.set(
      hndlAssetLookupKey(item.sourcePath, item.lineNumber, item.assetType, item.algorithm),
      item
    );
  }
  const metadataProperties = [
    { name: 'panoptes:cnsa2:readiness_score', value: String(options.summary.readinessScore) },
    { name: 'panoptes:pqc:quantum_safe', value: String(options.summary.quantumSafe) },
    { name: 'panoptes:pqc:hybrid_ready', value: String(options.summary.hybridReady) },
    { name: 'panoptes:pqc:vulnerable_2030', value: String(options.summary.vulnerable2030) },
    { name: 'panoptes:pqc:deprecated_now', value: String(options.summary.deprecatedNow) },
    ...(options.hndl === undefined
      ? []
      : [
          { name: 'panoptes:hndl:posture', value: options.hndl.posture },
          { name: 'panoptes:hndl:immediate', value: String(options.hndl.immediateHndl) },
          { name: 'panoptes:hndl:urgent', value: String(options.hndl.urgentMigration) },
          { name: 'panoptes:hndl:plan_transition', value: String(options.hndl.planTransition) },
          {
            name: 'panoptes:hndl:noise_suppressed',
            value: String(options.hndl.noiseSuppressedCount),
          },
          { name: 'panoptes:hndl:readiness_score', value: String(options.hndl.hndlReadinessScore) },
        ]),
  ];
  const document: Record<string, unknown> = {
    $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: options.now.toISOString(),
      tools: {
        components: [{ type: 'application', name: 'panoptes-pqc', version: PANOPTES_PQC_VERSION }],
      },
      component: {
        type: 'application',
        'bom-ref': `repo:${options.repo}`,
        name: options.repo,
        version: options.commitSha ?? options.branch,
      },
      properties: metadataProperties,
    },
    components: options.assets.map((asset, index) => {
      const hndlItem = assessmentByKey.get(
        hndlAssetLookupKey(asset.sourcePath, asset.lineNumber, asset.assetType, asset.algorithm)
      );
      return {
        type: 'cryptographic-asset',
        'bom-ref': `crypto:${index}:${asset.assetType}:${asset.algorithm}`,
        name: asset.algorithm,
        cryptoProperties: {
          assetType: asset.assetType,
          algorithmProperties: {
            primitive: asset.primitive,
            ...(asset.keySizeBits === null ? {} : { classicalSecurityLevel: asset.keySizeBits }),
          },
        },
        evidence: {
          occurrences: [{ location: `${asset.sourcePath}:${asset.lineNumber}` }],
        },
        properties: [
          { name: 'panoptes:pqc_status', value: asset.pqcStatus },
          {
            name: 'panoptes:scoring_category',
            value: asset.scoringCategory ?? classifyPqcScoringCategory(asset),
          },
          { name: 'panoptes:cnsa2_target', value: asset.cnsa2Target },
          { name: 'panoptes:rule_id', value: asset.ruleId },
          ...(hndlItem === undefined
            ? []
            : [
                { name: 'panoptes:hndl_tier', value: hndlItem.tier },
                { name: 'panoptes:hndl_urgency_score', value: String(hndlItem.urgencyScore) },
                {
                  name: 'panoptes:hndl_mosca_margin_years',
                  value: String(hndlItem.mosca.moscaMarginYears),
                },
                { name: 'panoptes:hndl_data_classification', value: hndlItem.dataClassification },
                { name: 'panoptes:hndl_evidence_basis', value: hndlItem.evidenceBasis },
              ]),
        ],
      };
    }),
  };
  const digestSha256 = createHash('sha256').update(JSON.stringify(document), 'utf8').digest('hex');
  return { document, digestSha256 };
}

const payloadSchema = z.object({
  repo: repoNameSchema,
  branch: branchSchema.optional(),
});

const repoRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  url: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
});

const openPqcFindingSchema = z.object({
  id: z.guid(),
  status: z.string(),
  seen_on: z.record(z.string(), z.unknown()),
  location: z.record(z.string(), z.unknown()).nullable(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
  reopened_at: z.date().nullable(),
});

const PQC_PRODUCTION_BRANCHES: ReadonlySet<string> = new Set(['main', 'master', 'production']);

function extractSyncCommit(syncState: Record<string, unknown>, branch: string): string | null {
  const raw = syncState[branch];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const commit = (raw as Record<string, unknown>).commit;
  return typeof commit === 'string' && /^[0-9a-f]{7,64}$/i.test(commit)
    ? commit.toLowerCase()
    : null;
}

function isBranchObservationNewer(
  seenOn: Record<string, unknown>,
  branch: string,
  at: Date
): boolean {
  const raw = seenOn[branch];
  if (typeof raw !== 'string') return false;
  const parsed = Date.parse(raw);
  return Number.isFinite(parsed) && at.getTime() < parsed;
}

export interface PqcScanConfig {
  scratchDir: string;
  token?: () => Promise<string | undefined>;
  checkoutMaxBytes?: number;
  maxAssets?: number;
  suppressEphemeral?: boolean;
  now?: () => Date;
}

async function readBoundedRegularFile(
  filePath: string,
  maxBytes: number
): Promise<{ content: string; size: number } | null> {
  const fh = await open(filePath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const info = await fh.stat();
    if (!info.isFile() || info.size > maxBytes) return null;
    const chunks: Buffer[] = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(Math.min(maxBytes + 1, 65_536));
    for (;;) {
      const { bytesRead } = await fh.read(buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) return null;
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }
    return { content: Buffer.concat(chunks, total).toString('utf8'), size: total };
  } finally {
    await fh.close();
  }
}

/** `pqc.scan` job handler: builds CBOM, persists `pqc_crypto_assets` + `sbom_snapshots`, files findings. */
export function pqcScan(config: PqcScanConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  const maxAssets =
    config.maxAssets !== undefined && Number.isInteger(config.maxAssets) && config.maxAssets >= 1
      ? config.maxAssets
      : PQC_MAX_ASSETS;
  const suppressEphemeral = config.suppressEphemeral ?? true;
  return async (job, ctx) => {
    const payload = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`
      select id, name, url, branches, enabled from repos where name = ${payload.repo}`;
    if (found[0] === undefined) return { skipped: 1 };
    const repo = repoRowSchema.parse(found[0]);
    const branch =
      payload.branch ?? (repo.branches.includes('staging') ? 'staging' : repo.branches[0]);
    if (!repo.enabled || branch === undefined || !repo.branches.includes(branch)) {
      return { skipped: 1 };
    }
    if (!isWatchableUrl(repo.url)) {
      throw new Error('the repository location is not one the scanner fetches');
    }

    const token = repo.url.startsWith('https://github.com/') ? await config.token?.() : undefined;
    const work = await mkdtemp(path.join(config.scratchDir, 'pqc-'));
    const startedAt = now();
    try {
      const tree = path.join(work, 'tree');
      await mkdir(tree, { mode: 0o700 });
      const fetched = await fetchBranch({
        scratchDir: work,
        prefix: 'git-',
        url: repo.url,
        branch,
        signal: ctx.signal,
        ...(token === undefined ? {} : { token }),
        ...(config.checkoutMaxBytes === undefined ? {} : { maxBytes: config.checkoutMaxBytes }),
      });
      const written = await writeTree(fetched, tree, ctx.signal).finally(() => fetched.cleanup());
      await ctx.heartbeat();

      const dedup = new Map<string, DetectedCryptoAsset>();
      const hndlContextFiles: { path: string; content: string }[] = [];
      let repoHndlPolicy: HndlPolicy | undefined;
      let pqcTruncated = false;

      for (const rel of written.paths) {
        const lowerRel = rel.toLowerCase();
        const isPolicy = rel === HNDL_POLICY_FILENAME;
        const isNonProd = isPqcMockOrTestHelperPath(rel) || isStaticAnalysisRulePath(rel);
        const isSql = lowerRel.endsWith('.sql') && !isNonProd;
        const isSchemaContext =
          !isNonProd && (isSql || lowerRel.includes('migration') || lowerRel.includes('schema'));
        const isScannable = isPqcScannablePath(rel);
        if (!isScannable && !isSql && !isPolicy) continue;
        if (!isPolicy && !isSchemaContext && pqcTruncated) continue;
        if (!isPolicy && !isScannable && hndlContextFiles.length >= HNDL_MAX_CONTEXT_FILES) {
          continue;
        }
        const fullPath = path.join(tree, rel);
        try {
          const maxReadBytes = isPolicy
            ? HNDL_MAX_POLICY_BYTES
            : isScannable
              ? PQC_MAX_FILE_BYTES
              : HNDL_MAX_CONTEXT_FILE_BYTES;
          const readResult = await readBoundedRegularFile(fullPath, maxReadBytes);
          if (readResult === null) continue;
          const { content, size } = readResult;
          if (isPolicy) {
            try {
              repoHndlPolicy = parseHndlPolicyText(content);
            } catch {
              // Ignore malformed untrusted policy file in background scan and use defaults.
            }
            continue;
          }

          let addedAssets = 0;
          if (isScannable && !pqcTruncated) {
            const scanRes = scanSinglePqcFileInto({ path: rel, content }, dedup, maxAssets);
            addedAssets = scanRes.added;
            if (scanRes.truncated) pqcTruncated = true;
          }

          if (
            (addedAssets > 0 || isSchemaContext) &&
            size <= HNDL_MAX_CONTEXT_FILE_BYTES &&
            Buffer.byteLength(content, 'utf8') <= HNDL_MAX_CONTEXT_FILE_BYTES &&
            hndlContextFiles.length < HNDL_MAX_CONTEXT_FILES
          ) {
            hndlContextFiles.push({ path: rel, content });
          }
        } catch {
          // Skip unreadable file.
        }
      }

      const assets = sortDetectedAssets(dedup);
      const summary = computeCnsa2Readiness(assets);
      const at = now();
      const hndlReport = assessHndlExposure({
        cbom: { assets, summary },
        files: hndlContextFiles,
        ...(repoHndlPolicy === undefined ? {} : { policy: repoHndlPolicy }),
        now: at,
      });
      const assessmentByKey = new Map<string, HndlAssetAssessment>();
      for (const item of hndlReport.assessments) {
        if (item.sourceKind !== 'cbom') continue;
        assessmentByKey.set(
          hndlAssetLookupKey(item.sourcePath, item.lineNumber, item.assetType, item.algorithm),
          item
        );
      }

      const cbom = buildCbomDocument({
        repo: repo.name,
        branch,
        commitSha: fetched.commit,
        assets,
        summary,
        hndl: hndlReport.summary,
        assessments: hndlReport.assessments,
        now: at,
      });

      let findingsCreated = 0;
      let findingsClosed = 0;
      const assetKey = `repo:${repo.name}`;

      await ctx.db.begin(async (tx) => {
        // Lock at the repository level so concurrent branch scans cannot race on shared findings.
        await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:pqc.scan:${repo.id}`}::text, 0))`;
        const liveRepo = await tx<{ branches: string[]; sync_state: Record<string, unknown> }[]>`
          select branches, sync_state from repos where id = ${repo.id}`;
        const watchedBranches = liveRepo[0]?.branches ?? repo.branches;
        const liveSyncState = liveRepo[0]?.sync_state ?? {};
        if (liveRepo[0] === undefined || !watchedBranches.includes(branch)) return;

        await repositoryAsset(tx, repo.name, at);

        // Replace pqc_crypto_assets for this (repo, branch) cleanly.
        await tx`
          delete from pqc_crypto_assets
          where repo_id = ${repo.id} and branch = ${branch}`;

        const reportedFindingIds = new Set<string>();
        for (const item of assets) {
          const assessment = assessmentByKey.get(
            hndlAssetLookupKey(item.sourcePath, item.lineNumber, item.assetType, item.algorithm)
          );
          let findingId: string | null = null;
          const isCandidate =
            item.pqcStatus === 'deprecated_now' || item.pqcStatus === 'vulnerable_2030';
          const isSuppressed =
            suppressEphemeral &&
            item.pqcStatus !== 'deprecated_now' &&
            assessment !== undefined &&
            (assessment.tier === 'ephemeral_low_risk' ||
              assessment.tier === 'quantum_safe' ||
              assessment.hybridPairedWith !== null);

          if (isCandidate && !isSuppressed) {
            const rawSeverity =
              assessment === undefined
                ? item.severity
                : maxSeverity(item.severity, assessment.severity);
            const isTls12MinFloor =
              item.ruleId === 'pqc:tls_1_2_min_floor' && item.pqcStatus === 'vulnerable_2030';
            const isTls12Planning =
              (item.ruleId === 'pqc:tls_1_2_classical' || isTls12MinFloor) &&
              item.pqcStatus === 'vulnerable_2030';
            const hasExplicitCriticalHndlPolicy =
              assessment?.policyOverrideApplied !== null &&
              assessment?.policyOverrideApplied !== undefined
                ? true
                : repoHndlPolicy?.posture === 'cnsa_2_0_strict';
            const effectiveSeverity: Severity =
              isTls12MinFloor && !hasExplicitCriticalHndlPolicy
                ? rawSeverity === 'info'
                  ? 'info'
                  : 'low'
                : isTls12Planning && !hasExplicitCriticalHndlPolicy && rawSeverity === 'critical'
                  ? 'high'
                  : rawSeverity;
            const description = isTls12MinFloor
              ? `${item.description} Tracked as a TLS 1.2 compatibility floor (${effectiveSeverity} planning severity, distinct from TLS-1.2-only traffic and deprecated TLS 1.0/1.1/SSLv3).`
              : isTls12Planning
                ? effectiveSeverity === 'critical'
                  ? `${item.description} Escalated to critical by explicit long-shelf-life HNDL policy (${assessment?.policyOverrideApplied ?? 'cnsa_2_0_strict'}).`
                  : `${item.description} TLS 1.2 remains classically valid today (vulnerable_2030, distinct from immediately deprecated SSLv3/TLS 1.0/TLS 1.1) and is tracked at ${effectiveSeverity} PQC transition planning severity unless escalated by an explicit long-shelf-life HNDL policy.`
                : item.description;
            const filed = await fileFinding(
              tx,
              at,
              {
                source: 'pqc',
                rule_id: item.ruleId,
                asset_key: assetKey,
                title: cutText(`${item.algorithm} (${item.pqcStatus}) in ${item.sourcePath}`, 500),
                severity: effectiveSeverity,
                anchor: cutText(`${item.sourcePath}#${item.assetType}#${item.algorithm}`, 2_000),
                location: {
                  path: cutText(item.sourcePath, 1_000),
                  start_line: item.lineNumber,
                  end_line: item.lineNumber,
                  branch,
                  commit: fetched.commit,
                },
                evidence: {
                  engine: 'panoptes_pqc',
                  algorithm: item.algorithm,
                  asset_type: item.assetType,
                  primitive: item.primitive,
                  key_size_bits: item.keySizeBits,
                  pqc_status: item.pqcStatus,
                  scoring_category: item.scoringCategory ?? classifyPqcScoringCategory(item),
                  cnsa2_target: item.cnsa2Target,
                  branch,
                  ...(assessment === undefined
                    ? {}
                    : {
                        hndl_tier: assessment.tier,
                        hndl_urgency_score: assessment.urgencyScore,
                        hndl_mosca_margin_years: assessment.mosca.moscaMarginYears,
                        hndl_classification: assessment.dataClassification,
                        hndl_data_classification: assessment.dataClassification,
                        hndl_evidence_basis: assessment.evidenceBasis,
                        hndl_shelf_life_years: assessment.mosca.shelfLifeYears,
                        ...(assessment.policyOverrideApplied === null
                          ? {}
                          : {
                              hndl_policy_override: cutText(assessment.policyOverrideApplied, 240),
                            }),
                      }),
                },
                description: cutText(description, 10_000),
                remediation: cutText(item.remediation, 10_000),
                ref: branch,
              },
              true
            );
            findingId = filed.filed.id;
            reportedFindingIds.add(findingId);
            if (filed.filed.created) findingsCreated += 1;
          }

          await tx`
            insert into pqc_crypto_assets
              (repo_id, branch, source_path, line_number, asset_type, algorithm, key_size_bits,
               primitive, pqc_status, cnsa2_target, rule_id, finding_id, observed_at)
            values
              (${repo.id}, ${branch}, ${cutText(item.sourcePath, 1_000)}, ${item.lineNumber},
               ${item.assetType}, ${cutText(item.algorithm, 120)}, ${item.keySizeBits},
               ${item.primitive}, ${item.pqcStatus}, ${cutText(item.cnsa2Target, 120)},
               ${item.ruleId}, ${findingId}, ${at})
            on conflict (repo_id, branch, source_path, asset_type, algorithm) do update set
              line_number = excluded.line_number,
              key_size_bits = excluded.key_size_bits,
              primitive = excluded.primitive,
              pqc_status = excluded.pqc_status,
              cnsa2_target = excluded.cnsa2_target,
              rule_id = excluded.rule_id,
              finding_id = excluded.finding_id,
              observed_at = excluded.observed_at`;
        }

        if (!written.truncated && !pqcTruncated) {
          // Load latest PQC engine health and CBOM commit per watched branch so closure is
          // strictly fail-closed across ALL watched branches.
          const latestPqcRuns = await tx<
            {
              branch: string | null;
              outcome: string;
              partial_coverage: boolean;
              finished_at: Date;
            }[]
          >`
            select distinct on (branch) branch, outcome, partial_coverage, finished_at
            from scan_engine_runs
            where repo_id = ${repo.id} and engine = 'pqc' and branch is not null
            order by branch, finished_at desc, id desc`;
          const latestCbomCommits = await tx<
            { branch: string | null; commit_sha: string | null }[]
          >`
            select distinct on (branch) branch, commit_sha
            from sbom_snapshots
            where repo_id = ${repo.id}
              and format = 'cbom_cyclonedx_1_7'
              and generator = 'panoptes_pqc'
              and branch is not null
            order by branch, created_at desc, id desc`;
          const cbomCommitByBranch = new Map<string, string>();
          for (const row of latestCbomCommits) {
            if (row.branch !== null && row.commit_sha !== null) {
              cbomCommitByBranch.set(row.branch, row.commit_sha.toLowerCase());
            }
          }
          const cleanPqcByBranch = new Map<string, { finishedAt: Date; commit: string | null }>();
          cleanPqcByBranch.set(branch, { finishedAt: at, commit: fetched.commit.toLowerCase() });
          for (const run of latestPqcRuns) {
            if (run.branch === null || run.branch === branch) continue;
            if (run.outcome !== 'ok' || run.partial_coverage) continue;
            const cbomCommit = cbomCommitByBranch.get(run.branch) ?? null;
            const syncCommit = extractSyncCommit(liveSyncState, run.branch);
            if (syncCommit !== null && cbomCommit !== null && syncCommit !== cbomCommit) continue;
            cleanPqcByBranch.set(run.branch, { finishedAt: run.finished_at, commit: cbomCommit });
          }

          const allWatchedVerifiedCleanAt = (firstSeenAt: Date): boolean =>
            watchedBranches.every((wb) => {
              const run = cleanPqcByBranch.get(wb);
              return run !== undefined && run.finishedAt.getTime() >= firstSeenAt.getTime();
            });
          const verifiedCommits = (): Record<string, string> => {
            const out: Record<string, string> = {};
            for (const wb of watchedBranches) {
              const c = cleanPqcByBranch.get(wb)?.commit;
              if (c !== null && c !== undefined) out[wb] = c;
            }
            return out;
          };

          const openRows = (
            await tx`
              select f.id, f.status, f.seen_on, f.location, f.first_seen_at, f.last_seen_at, f.reopened_at
              from findings f join assets a on a.id = f.asset_id
              where a.key = ${assetKey} and f.source = 'pqc'
                and f.rule_id like 'pqc:%'
                and f.status in ('open', 'awaiting_promotion', 'triaged')
              for no key update of f`
          ).map((row) => openPqcFindingSchema.parse(row));

          for (const row of openRows) {
            const staleScan =
              at.getTime() < row.last_seen_at.getTime() ||
              isBranchObservationNewer(row.seen_on, branch, at);
            if (staleScan) continue;

            const verificationAnchor = row.reopened_at ?? row.first_seen_at;
            const rawSeenKeys = Object.keys(row.seen_on);
            const locBranch = typeof row.location?.branch === 'string' ? row.location.branch : null;
            if (rawSeenKeys.length === 0) {
              // Rows whose seen_on is already empty (e.g. previously cleared from staging while main
              // was unscanned, or legacy rows with location.branch) close once every watched branch
              // has completed a clean full-coverage scan at or after verificationAnchor.
              if (
                locBranch !== null &&
                !reportedFindingIds.has(row.id) &&
                allWatchedVerifiedCleanAt(verificationAnchor)
              ) {
                if (
                  await closeFinding(
                    tx,
                    row.id,
                    at,
                    'Closed as fixed by the scanner: clean full-coverage PQC CBOM scans confirmed absence across every watched branch.',
                    {
                      includeTriaged: true,
                      closureEvidence: {
                        engine: 'pqc',
                        branches_verified: [...watchedBranches].sort(),
                        commits: verifiedCommits(),
                        job_id: job.id,
                        verified_at: at.toISOString(),
                        mode: 'auto_all_watched_branches',
                      },
                    }
                  )
                ) {
                  findingsClosed += 1;
                }
              }
              continue;
            }

            const seen = rawSeenKeys.filter((b) => watchedBranches.includes(b));
            const keep = reportedFindingIds.has(row.id) ? seen : seen.filter((b) => b !== branch);
            if (keep.length !== rawSeenKeys.length) {
              await tx`
                update findings set seen_on = coalesce(
                  (select jsonb_object_agg(key, value) from jsonb_each(seen_on)
                   where key = any(${keep}::text[])), '{}'::jsonb)
                where id = ${row.id}`;
            }
            if (keep.length === 0) {
              if (allWatchedVerifiedCleanAt(verificationAnchor)) {
                if (
                  await closeFinding(
                    tx,
                    row.id,
                    at,
                    'Closed as fixed by the scanner: clean full-coverage PQC CBOM scans confirmed absence across every watched branch.',
                    {
                      includeTriaged: true,
                      closureEvidence: {
                        engine: 'pqc',
                        branches_verified: [...watchedBranches].sort(),
                        commits: verifiedCommits(),
                        job_id: job.id,
                        verified_at: at.toISOString(),
                        mode: 'auto_all_watched_branches',
                      },
                    }
                  )
                ) {
                  findingsClosed += 1;
                }
              }
              continue;
            }
            if (row.status === 'open' || row.status === 'awaiting_promotion') {
              const hasProd = keep.some((b) => PQC_PRODUCTION_BRANCHES.has(b));
              const stagingCleanRun = cleanPqcByBranch.get('staging');
              const stagingClean =
                stagingCleanRun !== undefined &&
                stagingCleanRun.finishedAt.getTime() >= verificationAnchor.getTime();
              const nextStatus =
                hasProd &&
                !keep.includes('staging') &&
                watchedBranches.includes('staging') &&
                (stagingClean || row.status === 'awaiting_promotion')
                  ? 'awaiting_promotion'
                  : 'open';
              if (nextStatus !== row.status) {
                await setStatus(
                  tx,
                  [row.id],
                  nextStatus,
                  nextStatus === 'awaiting_promotion'
                    ? 'Moved to awaiting promotion by the scanner: no longer reported on staging, still on production.'
                    : 'Reopened by the scanner: reported again on staging.',
                  { kind: 'system' },
                  at
                );
              }
            }
          }
        }

        await persistSbomSnapshot(tx, {
          repoId: repo.id,
          branch,
          commitSha: fetched.commit,
          imageRef: null,
          format: 'cbom_cyclonedx_1_7',
          generator: 'panoptes_pqc',
          generatorVersion: PANOPTES_PQC_VERSION,
          digestSha256: cbom.digestSha256,
          componentCount: assets.length,
          licenseSummary: {},
          vulnSummary: {
            readiness_score: summary.readinessScore,
            quantum_safe: summary.quantumSafe,
            hybrid_ready: summary.hybridReady,
            vulnerable_2030: summary.vulnerable2030,
            deprecated_now: summary.deprecatedNow,
            hndl_immediate: hndlReport.summary.immediateHndl,
            hndl_urgent: hndlReport.summary.urgentMigration,
            hndl_plan_transition: hndlReport.summary.planTransition,
            hndl_noise_suppressed: hndlReport.summary.noiseSuppressedCount,
            hndl_readiness_score: hndlReport.summary.hndlReadinessScore,
          },
          document: cbom.document,
          createdAt: at,
        });

        const isPartial = written.truncated || pqcTruncated;
        await recordScanEngineRun(tx, {
          jobId: job.id,
          jobKind: PQC_SCAN,
          repoId: repo.id,
          repoName: repo.name,
          branch,
          engine: 'pqc',
          outcome: isPartial ? 'partial' : 'ok',
          findingsCount: reportedFindingIds.size,
          failureReason: isPartial
            ? written.truncated
              ? 'pqc_truncated_tree'
              : 'pqc_assets_capped'
            : null,
          partialCoverage: isPartial,
          startedAt,
          finishedAt: now(),
        });
      });

      const isPartial = written.truncated || pqcTruncated;
      return {
        commit: fetched.commit,
        assets: assets.length,
        quantum_safe: summary.quantumSafe,
        hybrid_ready: summary.hybridReady,
        vulnerable_2030: summary.vulnerable2030,
        deprecated_now: summary.deprecatedNow,
        readiness_score: summary.readinessScore,
        hndl_immediate: hndlReport.summary.immediateHndl,
        hndl_urgent: hndlReport.summary.urgentMigration,
        hndl_plan_transition: hndlReport.summary.planTransition,
        hndl_noise_suppressed: hndlReport.summary.noiseSuppressedCount,
        hndl_readiness_score: hndlReport.summary.hndlReadinessScore,
        truncated: isPartial ? 1 : 0,
        coverage_status: isPartial ? 'degraded' : 'complete',
        partial_coverage: isPartial,
        failed_engines: [],
        engine_outcomes: { pqc: isPartial ? 'partial' : 'ok' },
        findings_created: findingsCreated,
        findings_closed: findingsClosed,
      };
    } catch (error) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: PQC_SCAN,
        repoId: repo.id,
        repoName: repo.name,
        branch,
        engine: 'pqc',
        outcome: 'failed',
        findingsCount: 0,
        failureReason: safeEngineErrorReason(error, 'pqc_scan_failed'),
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      }).catch(() => undefined);
      throw error;
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  };
}
