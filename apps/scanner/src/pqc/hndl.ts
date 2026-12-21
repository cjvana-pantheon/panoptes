// Native Panoptes "Harvest-Now, Decrypt-Later" (HNDL) Cryptographic Lifespan &
// Data-Sensitivity Urgency Scanner (`hndl`).
//
// Ranks cryptographic assets from Panoptes CBOM (`cbom.ts`) and live TLS 1.3 probes
// (`tls-probe.ts`) using Mosca's Theorem (X + Y > Z), data-sensitivity shelf life,
// confidentiality vs. authentication threat dynamics, and NIST IR 8547 / NSA CNSA 2.0
// timelines. Deterministic, zero third-party runtime dependencies, bounded linear scans
// (zero ReDoS), and native SARIF 2.1.0 + Markdown roadmap output.

import { createHash } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  openSync,
  readSync,
  readdirSync,
  realpathSync,
} from 'node:fs';
import path from 'node:path';
import type {
  PqcAssetType,
  PqcPrimitive,
  PqcStatus,
  PqcTlsVerdict,
  Severity,
} from '@panoptes/core';
import {
  isMockOrTestHelperPath,
  isStaticAnalysisRuleContent,
  isStaticAnalysisRulePath,
} from '../code/classification.js';
import type { DetectedCryptoAsset, PqcReadinessSummary } from './cbom.js';
import type { TlsHandshakeReading, TlsPqcEvaluation } from './tls-probe.js';

export const PANOPTES_HNDL_VERSION = '1.0.0';
export const HNDL_POLICY_FILENAME = '.panoptes-hndl.json';
export const HNDL_SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
export const HNDL_SARIF_VERSION = '2.1.0';
export const HNDL_TOOL_INFO_URI = 'https://github.com/eventools-io/panoptes';

export const HNDL_MAX_POLICY_BYTES = 64 * 1024;
export const HNDL_MAX_CONTEXT_FILES = 1_000;
export const HNDL_MAX_CONTEXT_FILE_BYTES = 256 * 1024;
export const HNDL_MAX_ASSETS = 5_000;
export const HNDL_MAX_OVERRIDES = 200;
const MAX_LINE_SCAN_CHARS = 2_048;
const MAX_CONTEXT_CHARS = 4_096;
const MAX_DIR_DEPTH = 12;

export const HNDL_EVIDENCE_BASES = [
  'declared_policy',
  'verified_schema_evidence',
  'unverified_default',
] as const;
export type HndlEvidenceBasis = (typeof HNDL_EVIDENCE_BASES)[number];

export const HNDL_DATA_CLASSIFICATIONS = [
  'regulated_health_finance_pii',
  'long_lived_trust_roots_and_signing',
  'auth_secrets_and_backups',
  'customer_application_traffic',
  'operational_internal',
  'ephemeral_public',
] as const;
export type HndlDataClassification = (typeof HNDL_DATA_CLASSIFICATIONS)[number];

export const HNDL_URGENCY_TIERS = [
  'immediate_hndl',
  'urgent_migration',
  'plan_transition',
  'ephemeral_low_risk',
  'quantum_safe',
] as const;
export type HndlUrgencyTier = (typeof HNDL_URGENCY_TIERS)[number];

export const HNDL_POSTURE_PROFILES = ['standard', 'cnsa_2_0_strict'] as const;
export type HndlPostureProfile = (typeof HNDL_POSTURE_PROFILES)[number];

export const HNDL_LEAD_SURFACES = [
  'tls',
  'trust_root',
  'backup_archive',
  'application_code',
  'symmetric',
  'ephemeral',
] as const;
export type HndlLeadSurface = (typeof HNDL_LEAD_SURFACES)[number];

export type HndlMigrationWaveId =
  | 'wave_0_immediate_hndl'
  | 'wave_1_urgent_trust_roots'
  | 'wave_2_plan_transition'
  | 'noise_suppressed_ephemeral'
  | 'quantum_safe_verified';

export type HndlCryptoRole =
  | 'tls_key_exchange'
  | 'tls_min_floor'
  | 'asymmetric_encryption_or_wrap'
  | 'trust_root_signature'
  | 'application_signature'
  | 'symmetric_cipher'
  | 'cryptographic_hash'
  | 'legacy_protocol_or_broken';

export type HndlQuantumThreatVector =
  | 'shor_hndl_confidentiality'
  | 'shor_crqc_forgery'
  | 'grover_half_strength'
  | 'classical_broken_today'
  | 'mitigated';

export type HndlCnsa20Status =
  'compliant' | 'hybrid_ready' | 'vulnerable_2030' | 'grover_reduced' | 'deprecated_now';

export const DEFAULT_SHELF_LIFE_YEARS: Readonly<Record<HndlDataClassification, number>> = {
  regulated_health_finance_pii: 10,
  long_lived_trust_roots_and_signing: 8,
  auth_secrets_and_backups: 7,
  customer_application_traffic: 5,
  operational_internal: 2,
  ephemeral_public: 0.5,
};

export const DEFAULT_MIGRATION_LEAD_YEARS: Readonly<Record<HndlLeadSurface, number>> = {
  trust_root: 3.0,
  backup_archive: 2.0,
  tls: 2.0,
  application_code: 1.5,
  symmetric: 1.0,
  ephemeral: 0.5,
};

export const DEFAULT_THREAT_HORIZON_YEARS: Readonly<Record<HndlPostureProfile, number>> = {
  standard: 7,
  cnsa_2_0_strict: 5,
};

export const CNSA_2_0_MILESTONES = {
  softwareFirmwareSigningPreferred: '2025-12-31',
  nssAcquisitionGate: '2027-01-01',
  classicalDeprecation: '2030-12-31',
  fullEnforcement: '2031-12-31',
  federalTarget: '2035-01-01',
} as const;

export interface HndlPolicyOverride {
  pattern?: string;
  hostPattern?: string;
  dataClassification?: HndlDataClassification;
  shelfLifeYears?: number;
  migrationLeadYears?: number;
  threatHorizonYears?: number;
  reason?: string;
}

export interface HndlPolicy {
  version?: 1;
  posture?: HndlPostureProfile;
  threatHorizonYears?: number;
  classificationDefaults?: Partial<Record<HndlDataClassification, number>>;
  migrationLeadDefaults?: Partial<Record<HndlLeadSurface, number>>;
  overrides?: readonly HndlPolicyOverride[];
}

export interface ResolvedHndlPolicy {
  version: 1;
  posture: HndlPostureProfile;
  threatHorizonYears: number;
  classificationDefaults: Record<HndlDataClassification, number>;
  migrationLeadDefaults: Record<HndlLeadSurface, number>;
  overrides: readonly HndlPolicyOverride[];
  source: 'default' | 'explicit' | 'policy_file';
}

export class HndlPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HndlPolicyError';
  }
}

export interface HndlTlsProbeInput {
  hostname: string;
  port?: number;
  tlsVersion?: string | null;
  tls_version?: string | null;
  cipherSuite?: string | null;
  cipher_suite?: string | null;
  keyExchangeGroup?: string | null;
  key_exchange_group?: string | null;
  keyExchangeCode?: number | null;
  key_exchange_code?: number | null;
  pqcHybridNegotiated?: boolean;
  pqc_hybrid_negotiated?: boolean;
  certSigAlg?: string | null;
  cert_sig_alg?: string | null;
  certKeyAlg?: string | null;
  cert_key_alg?: string | null;
  certKeyBits?: number | null;
  cert_key_bits?: number | null;
  cnsa2Verdict?: PqcTlsVerdict;
  cnsa2_verdict?: PqcTlsVerdict;
  error?: string | null;
  evaluation?: TlsPqcEvaluation;
  endpointContext?: string;
}

export interface TlsProbeBundleInput {
  reading: TlsHandshakeReading;
  evaluation?: TlsPqcEvaluation;
  endpointContext?: string;
}

export interface CbomReportInput {
  assets?: readonly DetectedCryptoAsset[];
  summary?: PqcReadinessSummary;
  bomFormat?: string;
  components?: readonly Record<string, unknown>[];
  document?: Record<string, unknown>;
}

export interface AssessHndlOptions {
  cbom?: CbomReportInput;
  tlsProbes?: readonly (HndlTlsProbeInput | TlsProbeBundleInput)[];
  files?: readonly { path: string; content: string }[];
  rootDir?: string;
  policy?: HndlPolicy;
  now?: Date;
}

export interface HndlMoscaEvaluation {
  shelfLifeYears: number;
  migrationLeadYears: number;
  threatHorizonYears: number;
  moscaMarginYears: number;
  exceedsHorizon: boolean;
  meetsOrExceedsHorizon: boolean;
}

export interface HndlAssetAssessment {
  id: string;
  sourceKind: 'cbom' | 'tls_probe';
  location: string;
  sourcePath: string;
  lineNumber: number;
  hostname: string | null;
  port: number | null;
  algorithm: string;
  assetType: PqcAssetType | 'tls_endpoint';
  primitive: PqcPrimitive;
  keySizeBits: number | null;
  role: HndlCryptoRole;
  quantumThreatVector: HndlQuantumThreatVector;
  hndlConfidentialityExposed: boolean;
  hybridPairedWith: string | null;
  dataClassification: HndlDataClassification;
  evidenceBasis: HndlEvidenceBasis;
  classificationEvidence: string[];
  policyOverrideApplied: string | null;
  mosca: HndlMoscaEvaluation;
  tier: HndlUrgencyTier;
  wave: HndlMigrationWaveId;
  severity: Severity;
  urgencyScore: number;
  cnsa20Status: HndlCnsa20Status;
  cnsa20Target: string;
  cnsa20Deadline: string;
  ruleId: string;
  cwe: 'CWE-327' | 'CWE-326';
  title: string;
  rationale: string;
  recommendation: string;
}

export interface HndlMigrationWave {
  id: HndlMigrationWaveId;
  label: string;
  objective: string;
  count: number;
  maxUrgencyScore: number;
  assessments: HndlAssetAssessment[];
}

export interface HndlSkippedProbe {
  hostname: string;
  port: number;
  error: string;
}

export interface HndlSummary {
  totalAssets: number;
  immediateHndl: number;
  urgentMigration: number;
  planTransition: number;
  ephemeralLowRisk: number;
  quantumSafe: number;
  actionableCount: number;
  noiseSuppressedCount: number;
  noiseReductionPercent: number;
  moscaViolations: number;
  maxUrgencyScore: number;
  hndlReadinessScore: number;
  posture: HndlPostureProfile;
  threatHorizonYears: number;
  skippedTlsProbes: number;
  cnsa20Milestones: typeof CNSA_2_0_MILESTONES;
}

export interface HndlAssessmentReport {
  version: string;
  generatedAt: string;
  policy: ResolvedHndlPolicy;
  repoContextSignals: string[];
  summary: HndlSummary;
  waves: HndlMigrationWave[];
  assessments: HndlAssetAssessment[];
  skippedProbes: HndlSkippedProbe[];
}

export interface HndlSarifOptions {
  toolName?: string;
  includePlanTransition?: boolean;
}

export interface HndlSarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string };
  defaultConfiguration: { level: 'error' | 'warning' | 'note' };
  properties: {
    'security-severity': string;
    tags: string[];
    cwe: 'CWE-327' | 'CWE-326';
    standards: string[];
  };
}

export interface HndlSarifResult {
  ruleId: string;
  ruleIndex: number;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number };
    };
  }>;
  partialFingerprints: {
    primaryLocationLineHash: string;
  };
  properties: {
    engine: 'panoptes_hndl';
    severity: Severity;
    'security-severity': string;
    tier: HndlUrgencyTier;
    wave: HndlMigrationWaveId;
    urgencyScore: number;
    dataClassification: HndlDataClassification;
    evidenceBasis: HndlEvidenceBasis;
    moscaShelfLifeYears: number;
    moscaMigrationLeadYears: number;
    moscaThreatHorizonYears: number;
    moscaMarginYears: number;
    algorithm: string;
    role: HndlCryptoRole;
    quantumThreatVector: HndlQuantumThreatVector;
    hndlConfidentialityExposed: boolean;
    cnsa20Status: HndlCnsa20Status;
    cnsa20Target: string;
    cnsa20Deadline: string;
    cwe: 'CWE-327' | 'CWE-326';
    standards: string[];
    remediation: string;
  };
}

export interface HndlSarifDocument {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: HndlSarifRule[];
      };
    };
    invocations: Array<{
      executionSuccessful: true;
      properties: {
        engine: 'panoptes_hndl';
        posture: HndlPostureProfile;
        threatHorizonYears: number;
        totalAssets: number;
        actionableCount: number;
        immediateHndl: number;
        urgentMigration: number;
        planTransition: number;
        noiseSuppressedCount: number;
        quantumSafe: number;
        skippedTlsProbes: number;
      };
    }>;
    results: HndlSarifResult[];
  }>;
}

const DATA_CLASS_SET: ReadonlySet<string> = new Set(HNDL_DATA_CLASSIFICATIONS);
const POSTURE_SET: ReadonlySet<string> = new Set(HNDL_POSTURE_PROFILES);
const LEAD_SURFACE_SET: ReadonlySet<string> = new Set(HNDL_LEAD_SURFACES);

const ALLOWED_POLICY_KEYS: ReadonlySet<string> = new Set([
  'version',
  'posture',
  'threatHorizonYears',
  'classificationDefaults',
  'migrationLeadDefaults',
  'overrides',
]);

const ALLOWED_OVERRIDE_KEYS: ReadonlySet<string> = new Set([
  'pattern',
  'hostPattern',
  'dataClassification',
  'shelfLifeYears',
  'migrationLeadYears',
  'threatHorizonYears',
  'reason',
]);

const SKIPPED_WALK_DIRS: ReadonlySet<string> = new Set([
  '.git',
  '.semgrep',
  '.opengrep',
  'opengrep-rules',
  'semgrep-rules',
  'rule-cases',
  'node_modules',
  'dist',
  'build',
  'coverage',
  '.next',
  '.turbo',
  'target',
  'vendor',
  '.venv',
  '__pycache__',
  'test',
  'tests',
  '__tests__',
  '__mocks__',
  'mock',
  'mocks',
  'stub',
  'stubs',
  '__stubs__',
  'fake',
  'fakes',
  '__fakes__',
  'test-helpers',
  'test_helpers',
  'test-utils',
  'test_utils',
  'e2e',
  'fixtures',
  '__fixtures__',
  'testdata',
  '.storybook',
  '__stories__',
]);

const CONTEXT_FILE_EXTENSIONS: ReadonlySet<string> = new Set([
  '.sql',
  '.prisma',
  '.sh',
  '.bash',
  '.yaml',
  '.yml',
  '.toml',
  '.json',
  '.tf',
  '.hcl',
  '.conf',
  '.cfg',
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
  '.key',
  '.jwk',
]);

const CONTEXT_BASENAMES: ReadonlySet<string> = new Set([
  'caddyfile',
  'nginx.conf',
  'envoy.yaml',
  'envoy.yml',
  'dockerfile',
]);

const HYBRID_TLS_GROUPS: ReadonlySet<string> = new Set([
  'x25519mlkem768',
  'secp256r1mlkem768',
  'secp384r1mlkem1024',
  'x25519kyber768draft00',
  'x25519kyber768',
  'mlkem768',
  'mlkem1024',
]);

const HYBRID_TLS_CODES: ReadonlySet<number> = new Set([
  0x11eb, 0x11ec, 0x11ed, 0x6399, 0x0201, 0x0202,
]);

const TLS_GROUP_CODE_MAP: ReadonlyMap<string, number> = new Map([
  ['x25519mlkem768', 0x11ec],
  ['secp256r1mlkem768', 0x11eb],
  ['secp384r1mlkem1024', 0x11ed],
  ['x25519kyber768draft00', 0x6399],
  ['x25519kyber768', 0x6399],
  ['mlkem512', 0x0200],
  ['mlkem768', 0x0201],
  ['mlkem1024', 0x0202],
  ['x25519', 0x001d],
  ['x448', 0x001e],
  ['secp256r1', 0x0017],
  ['prime256v1', 0x0017],
  ['p-256', 0x0017],
  ['secp384r1', 0x0018],
  ['p-384', 0x0018],
  ['secp521r1', 0x0019],
  ['p-521', 0x0019],
]);

const TIER_RANK: Readonly<Record<HndlUrgencyTier, number>> = {
  immediate_hndl: 0,
  urgent_migration: 1,
  plan_transition: 2,
  ephemeral_low_risk: 3,
  quantum_safe: 4,
};

const SARIF_LEVEL_BY_SEVERITY: Readonly<Record<Severity, 'error' | 'warning' | 'note'>> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

const SARIF_SCORE_BY_SEVERITY: Readonly<Record<Severity, string>> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '3.0',
  info: '0.0',
};

const RULE_METADATA: Readonly<
  Record<
    string,
    {
      name: string;
      shortDescription: string;
      fullDescription: string;
      help: string;
      cwe: 'CWE-327' | 'CWE-326';
      defaultLevel: 'error' | 'warning' | 'note';
      defaultScore: string;
    }
  >
> = {
  'pqc_hndl:immediate_tls_kex': {
    name: 'ImmediateHndlTlsKeyExchange',
    shortDescription:
      'Classical-only TLS key exchange exposes long-retention sensitive traffic to Harvest-Now-Decrypt-Later',
    fullDescription:
      'A TLS endpoint or transport configuration carrying long-retention sensitive data negotiates classical-only key exchange without hybrid ML-KEM (FIPS 203), violating Mosca theorem margins today.',
    help: 'Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / IANA 0x11ec) on edge load balancers, CDNs, and origins, and disable legacy TLS versions.',
    cwe: 'CWE-327',
    defaultLevel: 'error',
    defaultScore: '9.5',
  },
  'pqc_hndl:immediate_archive_encryption': {
    name: 'ImmediateHndlArchiveEncryption',
    shortDescription:
      'Classical asymmetric encryption protects long-retention archives or backups against HNDL',
    fullDescription:
      'Long-lived archives, database backups, or encrypted customer records rely on classical-only asymmetric key wrapping (RSA-OAEP, ECIES, X25519) without hybrid ML-KEM encapsulation.',
    help: 'Wrap archive and backup data-encryption keys (DEKs) with hybrid X25519 + ML-KEM-768 (or ML-KEM-1024 for CNSA 2.0) paired with AES-256-GCM.',
    cwe: 'CWE-327',
    defaultLevel: 'error',
    defaultScore: '9.5',
  },
  'pqc_hndl:immediate_broken_crypto': {
    name: 'ImmediateBrokenCryptography',
    shortDescription: 'Classically broken cryptographic primitive or legacy TLS protocol detected',
    fullDescription:
      'An already-broken cryptographic primitive (SSLv3, TLS 1.0/1.1, RC4, 3DES, ECB, MD5, SHA-1, RSA < 2048 bits, or JWT alg=none) poses immediate classical and quantum risk.',
    help: 'Replace deprecated primitives immediately with TLS 1.3 + X25519MLKEM768, AES-256-GCM, SHA-384/SHA-512, and FIPS 203/204 post-quantum algorithms.',
    cwe: 'CWE-327',
    defaultLevel: 'error',
    defaultScore: '9.5',
  },
  'pqc_hndl:immediate_weak_key_strength': {
    name: 'ImmediateWeakKeyStrength',
    shortDescription: 'Classical asymmetric key below minimum safe bit length (< 2048-bit RSA)',
    fullDescription:
      'An asymmetric key modulus or certificate key is shorter than modern classical baselines and falls well short of NIST IR 8547 / CNSA 2.0 transition safety.',
    help: 'Rotate sub-2048-bit RSA keys immediately to >= 3072-bit interim keys or hybrid NIST FIPS 203/204 algorithms.',
    cwe: 'CWE-326',
    defaultLevel: 'error',
    defaultScore: '9.0',
  },
  'pqc_hndl:urgent_trust_root_signing': {
    name: 'UrgentTrustRootSignatureMigration',
    shortDescription:
      'Long-lived trust root or offline release signing key uses classical-only signatures',
    fullDescription:
      'Deployed offline verifiers, desktop auto-updaters, firmware loaders, or CA trust roots rely on classical-only signatures whose verifier rollout lead time exceeds the remaining pre-quantum window.',
    help: 'Dual-sign release artifacts and trust roots with Ed25519 + ML-DSA-65 (FIPS 204) or CNSA 2.0 ML-DSA-87 / SLH-DSA (FIPS 205) so field verifiers accept PQC before classical deprecation.',
    cwe: 'CWE-327',
    defaultLevel: 'error',
    defaultScore: '8.0',
  },
  'pqc_hndl:urgent_tls_kex': {
    name: 'UrgentTlsKeyExchangeMigration',
    shortDescription:
      'Classical-only TLS key exchange meets or exceeds Mosca migration horizon (X + Y >= Z)',
    fullDescription:
      'A TLS endpoint or transport layer lacks hybrid post-quantum key exchange and its combined data shelf life and migration lead time reaches the quantum threat horizon.',
    help: 'Roll out TLS 1.3 with X25519MLKEM768 (FIPS 203) key share across ingress and origin tiers.',
    cwe: 'CWE-327',
    defaultLevel: 'error',
    defaultScore: '8.0',
  },
  'pqc_hndl:urgent_archive_encryption': {
    name: 'UrgentArchiveEncryptionMigration',
    shortDescription:
      'Classical asymmetric encryption meets or exceeds Mosca horizon on stored secrets or data',
    fullDescription:
      'Asymmetric encryption or key wrapping without hybrid ML-KEM reaches the Mosca horizon given data retention and migration lead time.',
    help: 'Adopt hybrid X25519 + ML-KEM-768/1024 envelope key wrapping with AES-256-GCM.',
    cwe: 'CWE-327',
    defaultLevel: 'error',
    defaultScore: '8.0',
  },
  'pqc_hndl:plan_tls_min_floor': {
    name: 'PlanTlsCompatibilityFloorTransition',
    shortDescription: 'TLS 1.2 minimum compatibility floor configured alongside TLS 1.3',
    fullDescription:
      'A server or client TLS configuration sets TLS 1.2 as a minimum compatibility floor while still allowing TLS 1.3. Modern clients negotiate TLS 1.3 (and hybrid PQC where enabled), while legacy TLS 1.2 fallback lacks standard ML-KEM key exchange.',
    help: 'Track TLS 1.2 client traffic and schedule raising the minimum protocol floor to TLS 1.3 with X25519MLKEM768 once legacy clients are retired.',
    cwe: 'CWE-327',
    defaultLevel: 'note',
    defaultScore: '3.0',
  },
  'pqc_hndl:plan_classical_asymmetric': {
    name: 'PlanClassicalAsymmetricTransition',
    shortDescription:
      'Classical asymmetric cryptography scheduled for CNSA 2.0 / NIST IR 8547 transition',
    fullDescription:
      'Classical RSA, ECDSA, Ed25519, or ECDH usage has negative Mosca margin today but must be inventoried for crypto-agile transition before 2030 classical deprecation.',
    help: 'Abstract algorithm identifiers for crypto-agility and schedule migration to NIST FIPS 203 ML-KEM or FIPS 204 ML-DSA.',
    cwe: 'CWE-327',
    defaultLevel: 'warning',
    defaultScore: '5.5',
  },
  'pqc_hndl:plan_grover_symmetric': {
    name: 'PlanGroverSymmetricTransition',
    shortDescription:
      'Symmetric cipher or hash has reduced post-quantum margin under Grover algorithm',
    fullDescription:
      '128-bit symmetric ciphers (AES-128) or SHA-256 hashes lose half their effective security bits under Grover search and fall below NSA CNSA 2.0 256-bit / SHA-384 targets.',
    help: 'Plan transition to AES-256-GCM / ChaCha20-Poly1305 and SHA-384 or SHA-512 for CNSA 2.0 compliance.',
    cwe: 'CWE-326',
    defaultLevel: 'warning',
    defaultScore: '5.0',
  },
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function normalizeZero(value: number): number {
  return Object.is(value, -0) ? 0 : value;
}

function round2(value: number): number {
  return normalizeZero(Math.round(value * 100) / 100);
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

function sanitizeSingleLineAscii(value: string, maxLen = 240): string {
  let out = '';
  for (let i = 0; i < value.length && out.length < maxLen; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 32 && code <= 126) {
      out += value[i];
    } else if (code === 9 || code === 10 || code === 13) {
      out += ' ';
    }
  }
  return out.replace(/\s+/g, ' ').trim();
}

const SARIF_URI_FORBIDDEN_RE = /[\p{Cc}\p{Cf}<>%?#:\\]/gu;
const UNICODE_CTRL_FORMAT_RE = /[\p{Cc}\p{Cf}]/gu;
const MAX_SARIF_URI_CHARS = 700;

export function normalizePosixPath(raw: string): string {
  const cleaned = raw
    .toWellFormed()
    .replaceAll('\\', '/')
    .replace(UNICODE_CTRL_FORMAT_RE, '')
    .trim()
    .replace(/^\/+/, '');
  const normalized = path.posix.normalize(cleaned).replace(/^\.\//, '');
  if (!normalized || normalized === '.' || normalized === '..' || normalized.startsWith('../')) {
    return 'repository';
  }
  const safeSegments = normalized
    .split('/')
    .map((seg) => seg.replace(SARIF_URI_FORBIDDEN_RE, '').trim())
    .filter((seg) => seg !== '' && seg !== '.' && seg !== '..');
  if (safeSegments.length === 0) return 'repository';
  const joined = safeSegments.join('/');
  if (joined.length <= MAX_SARIF_URI_CHARS) return joined;
  const sliced = joined.slice(0, MAX_SARIF_URI_CHARS).replace(/\/+$/, '');
  const finalSegments = sliced
    .split('/')
    .map((seg) => seg.trim())
    .filter((seg) => seg !== '' && seg !== '.' && seg !== '..');
  return finalSegments.length > 0 ? finalSegments.join('/') : 'repository';
}

export function tlsEndpointSarifUri(hostname: string, port: number): string {
  const safeHost = hostname
    .toWellFormed()
    .replace(SARIF_URI_FORBIDDEN_RE, '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '_')
    .slice(0, 250);
  const hostSegment =
    safeHost === '' || safeHost === '.' || safeHost === '..' ? 'endpoint' : safeHost;
  const safePort = Number.isInteger(port) && port >= 1 && port <= 65535 ? port : 443;
  return `tls-endpoints/${hostSegment}/port-${safePort}`.slice(0, MAX_SARIF_URI_CHARS);
}

function matchSingleSegmentGlob(pattern: string, input: string): boolean {
  const m = pattern.length;
  const n = input.length;
  let prev = new Uint8Array(n + 1);
  let curr = new Uint8Array(n + 1);
  prev[0] = 1;

  for (let i = 1; i <= m; i += 1) {
    curr.fill(0);
    const ch = pattern[i - 1];
    if (ch === '*') {
      curr[0] = prev[0] ?? 0;
      for (let j = 1; j <= n; j += 1) {
        curr[j] = prev[j] === 1 || curr[j - 1] === 1 ? 1 : 0;
      }
    } else if (ch === '?') {
      for (let j = 1; j <= n; j += 1) {
        curr[j] = prev[j - 1] === 1 ? 1 : 0;
      }
    } else {
      for (let j = 1; j <= n; j += 1) {
        curr[j] = prev[j - 1] === 1 && input[j - 1] === ch ? 1 : 0;
      }
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }
  return prev[n] === 1;
}

/**
 * Linear-time segment-aware glob matcher supporting `*`, `**`, and `?` with zero RegExp
 * construction from untrusted patterns (immune to ReDoS).
 */
export function matchGlobPattern(pattern: string, input: string): boolean {
  const pat = pattern.trim().toLowerCase().replaceAll('\\', '/').replace(/^\/+/, '').slice(0, 256);
  const str = input.trim().toLowerCase().replaceAll('\\', '/').replace(/^\/+/, '').slice(0, 1024);
  if (pat === '') return false;

  const patSegs = pat.split('/').filter((s) => s.length > 0);
  const strSegs = str.split('/').filter((s) => s.length > 0);
  const m = patSegs.length;
  const n = strSegs.length;
  if (m === 0) return false;

  let prev = new Uint8Array(n + 1);
  let curr = new Uint8Array(n + 1);
  prev[0] = 1;

  for (let i = 1; i <= m; i += 1) {
    curr.fill(0);
    const segPat = patSegs[i - 1] ?? '';
    if (segPat === '**') {
      curr[0] = prev[0] ?? 0;
      for (let j = 1; j <= n; j += 1) {
        curr[j] = prev[j] === 1 || curr[j - 1] === 1 ? 1 : 0;
      }
    } else {
      for (let j = 1; j <= n; j += 1) {
        if (prev[j - 1] === 1 && matchSingleSegmentGlob(segPat, strSegs[j - 1] ?? '')) {
          curr[j] = 1;
        }
      }
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }

  return prev[n] === 1;
}

function validateNumberRange(value: unknown, field: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < min || value > max) {
    throw new HndlPolicyError(
      `Invalid HNDL policy field "${field}": expected a finite number between ${min} and ${max}.`
    );
  }
  return value;
}

function validateDataClassification(value: unknown, field: string): HndlDataClassification {
  if (typeof value !== 'string' || !DATA_CLASS_SET.has(value)) {
    throw new HndlPolicyError(
      `Invalid HNDL policy field "${field}": expected one of ${HNDL_DATA_CLASSIFICATIONS.join(', ')}.`
    );
  }
  return value as HndlDataClassification;
}

function validatePatternString(value: unknown, field: string): string {
  if (typeof value !== 'string') {
    throw new HndlPolicyError(`Invalid HNDL policy field "${field}": expected a string.`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 256) {
    throw new HndlPolicyError(
      `Invalid HNDL policy field "${field}": must be between 1 and 256 characters.`
    );
  }
  if (trimmed.includes('..') || /[\r\n\0]/.test(trimmed)) {
    throw new HndlPolicyError(
      `Invalid HNDL policy field "${field}": path traversal or control characters are prohibited.`
    );
  }
  return trimmed;
}

/** Validates an untrusted `.panoptes-hndl.json` or programmatic `HndlPolicy` object strictly. */
export function parseHndlPolicy(raw: unknown): HndlPolicy {
  if (!isPlainObject(raw)) {
    throw new HndlPolicyError('Invalid HNDL policy: expected a JSON object.');
  }

  for (const key of Object.keys(raw)) {
    if (!ALLOWED_POLICY_KEYS.has(key)) {
      throw new HndlPolicyError(`Invalid HNDL policy: unknown field "${key}".`);
    }
  }

  const parsed: HndlPolicy = {};

  if (raw.version !== undefined) {
    if (raw.version !== 1) {
      throw new HndlPolicyError(
        'Invalid HNDL policy field "version": only version 1 is supported.'
      );
    }
    parsed.version = 1;
  }

  if (raw.posture !== undefined) {
    if (typeof raw.posture !== 'string' || !POSTURE_SET.has(raw.posture)) {
      throw new HndlPolicyError(
        `Invalid HNDL policy field "posture": expected one of ${HNDL_POSTURE_PROFILES.join(', ')}.`
      );
    }
    parsed.posture = raw.posture as HndlPostureProfile;
  }

  if (raw.threatHorizonYears !== undefined) {
    parsed.threatHorizonYears = validateNumberRange(
      raw.threatHorizonYears,
      'threatHorizonYears',
      0.5,
      30
    );
  }

  if (raw.classificationDefaults !== undefined) {
    if (!isPlainObject(raw.classificationDefaults)) {
      throw new HndlPolicyError(
        'Invalid HNDL policy field "classificationDefaults": expected an object.'
      );
    }
    const defaults: Partial<Record<HndlDataClassification, number>> = {};
    for (const [k, v] of Object.entries(raw.classificationDefaults)) {
      const cls = validateDataClassification(k, `classificationDefaults.${k}`);
      defaults[cls] = validateNumberRange(v, `classificationDefaults.${k}`, 0, 100);
    }
    parsed.classificationDefaults = defaults;
  }

  if (raw.migrationLeadDefaults !== undefined) {
    if (!isPlainObject(raw.migrationLeadDefaults)) {
      throw new HndlPolicyError(
        'Invalid HNDL policy field "migrationLeadDefaults": expected an object.'
      );
    }
    const leads: Partial<Record<HndlLeadSurface, number>> = {};
    for (const [k, v] of Object.entries(raw.migrationLeadDefaults)) {
      if (!LEAD_SURFACE_SET.has(k)) {
        throw new HndlPolicyError(
          `Invalid HNDL policy field "migrationLeadDefaults.${k}": expected one of ${HNDL_LEAD_SURFACES.join(', ')}.`
        );
      }
      leads[k as HndlLeadSurface] = validateNumberRange(v, `migrationLeadDefaults.${k}`, 0, 25);
    }
    parsed.migrationLeadDefaults = leads;
  }

  if (raw.overrides !== undefined) {
    if (!Array.isArray(raw.overrides)) {
      throw new HndlPolicyError('Invalid HNDL policy field "overrides": expected an array.');
    }
    if (raw.overrides.length > HNDL_MAX_OVERRIDES) {
      throw new HndlPolicyError(
        `Invalid HNDL policy field "overrides": maximum ${HNDL_MAX_OVERRIDES} override entries permitted.`
      );
    }
    const overrides: HndlPolicyOverride[] = [];
    for (let i = 0; i < raw.overrides.length; i += 1) {
      const entry: unknown = raw.overrides[i];
      if (!isPlainObject(entry)) {
        throw new HndlPolicyError(`Invalid HNDL policy override[${i}]: expected an object.`);
      }
      for (const key of Object.keys(entry)) {
        if (!ALLOWED_OVERRIDE_KEYS.has(key)) {
          throw new HndlPolicyError(`Invalid HNDL policy override[${i}]: unknown field "${key}".`);
        }
      }
      if (entry.pattern === undefined && entry.hostPattern === undefined) {
        throw new HndlPolicyError(
          `Invalid HNDL policy override[${i}]: specify "pattern" or "hostPattern".`
        );
      }
      const item: HndlPolicyOverride = {};
      if (entry.pattern !== undefined) {
        item.pattern = validatePatternString(entry.pattern, `overrides[${i}].pattern`);
      }
      if (entry.hostPattern !== undefined) {
        item.hostPattern = validatePatternString(entry.hostPattern, `overrides[${i}].hostPattern`);
      }
      if (entry.dataClassification !== undefined) {
        item.dataClassification = validateDataClassification(
          entry.dataClassification,
          `overrides[${i}].dataClassification`
        );
      }
      if (entry.shelfLifeYears !== undefined) {
        item.shelfLifeYears = validateNumberRange(
          entry.shelfLifeYears,
          `overrides[${i}].shelfLifeYears`,
          0,
          100
        );
      }
      if (entry.migrationLeadYears !== undefined) {
        item.migrationLeadYears = validateNumberRange(
          entry.migrationLeadYears,
          `overrides[${i}].migrationLeadYears`,
          0,
          25
        );
      }
      if (entry.threatHorizonYears !== undefined) {
        item.threatHorizonYears = validateNumberRange(
          entry.threatHorizonYears,
          `overrides[${i}].threatHorizonYears`,
          0.5,
          30
        );
      }
      if (entry.reason !== undefined) {
        if (typeof entry.reason !== 'string' || entry.reason.trim().length > 300) {
          throw new HndlPolicyError(
            `Invalid HNDL policy override[${i}].reason: expected a string up to 300 characters.`
          );
        }
        const sanitizedReason = sanitizeSingleLineAscii(entry.reason, 300);
        if (sanitizedReason !== '') {
          item.reason = sanitizedReason;
        }
      }
      overrides.push(item);
    }
    parsed.overrides = overrides;
  }

  return parsed;
}

/** Parses and validates `.panoptes-hndl.json` text with strict size bounds. */
export function parseHndlPolicyText(text: string): HndlPolicy {
  if (Buffer.byteLength(text, 'utf8') > HNDL_MAX_POLICY_BYTES) {
    throw new HndlPolicyError(
      `Invalid HNDL policy: ${HNDL_POLICY_FILENAME} exceeds ${HNDL_MAX_POLICY_BYTES} bytes.`
    );
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new HndlPolicyError(`Invalid HNDL policy: ${HNDL_POLICY_FILENAME} is not valid JSON.`);
  }
  return parseHndlPolicy(raw);
}

type BoundedReadResult =
  | { status: 'ok'; text: string }
  | { status: 'missing' }
  | { status: 'symlink' }
  | { status: 'not_regular' }
  | { status: 'too_large' }
  | { status: 'error'; error: unknown };

/**
 * Atomically opens a regular file without following symlinks (`O_NOFOLLOW`), verifies inode
 * metadata via `fstatSync(fd)`, and reads at most `maxBytes` directly from the open descriptor
 * to prevent TOCTOU file-system races.
 */
function readRegularFileNoFollowSync(filePath: string, maxBytes: number): BoundedReadResult {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return { status: 'missing' };
    if (code === 'ELOOP' || code === 'EMLINK') return { status: 'symlink' };
    if (code === 'EISDIR') return { status: 'not_regular' };
    return { status: 'error', error: err };
  }

  try {
    const stats = fstatSync(fd);
    if (!stats.isFile()) {
      return { status: 'not_regular' };
    }
    if (stats.size > maxBytes) {
      return { status: 'too_large' };
    }
    const buf = Buffer.allocUnsafe(maxBytes + 1);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, null);
      if (n === 0) break;
      offset += n;
    }
    if (offset > maxBytes) {
      return { status: 'too_large' };
    }
    return { status: 'ok', text: buf.subarray(0, offset).toString('utf8') };
  } catch (err) {
    return { status: 'error', error: err };
  } finally {
    closeSync(fd);
  }
}

/** Reads and validates `.panoptes-hndl.json` from `rootDir` if present (refuses symlinks). */
export function loadHndlPolicySync(rootDir: string): HndlPolicy | null {
  const policyPath = path.join(path.resolve(rootDir), HNDL_POLICY_FILENAME);
  const res = readRegularFileNoFollowSync(policyPath, HNDL_MAX_POLICY_BYTES);
  if (res.status === 'missing') return null;
  if (res.status === 'symlink' || res.status === 'not_regular') {
    throw new HndlPolicyError(
      `Invalid HNDL policy: ${HNDL_POLICY_FILENAME} must be a regular file, not a symlink or directory.`
    );
  }
  if (res.status === 'too_large') {
    throw new HndlPolicyError(
      `Invalid HNDL policy: ${HNDL_POLICY_FILENAME} exceeds ${HNDL_MAX_POLICY_BYTES} bytes.`
    );
  }
  if (res.status === 'error') {
    throw new HndlPolicyError(`Failed to read ${HNDL_POLICY_FILENAME}: ${String(res.error)}`);
  }
  return parseHndlPolicyText(res.text);
}

/** Resolves an optional `HndlPolicy` into concrete Mosca defaults and overrides. */
export function resolveHndlPolicy(
  policy?: HndlPolicy | null,
  source: ResolvedHndlPolicy['source'] = 'default'
): ResolvedHndlPolicy {
  const validated = policy ? parseHndlPolicy(policy) : {};
  const posture: HndlPostureProfile = validated.posture ?? 'standard';
  const threatHorizonYears = validated.threatHorizonYears ?? DEFAULT_THREAT_HORIZON_YEARS[posture];
  return {
    version: 1,
    posture,
    threatHorizonYears,
    classificationDefaults: {
      ...DEFAULT_SHELF_LIFE_YEARS,
      ...(validated.classificationDefaults ?? {}),
    },
    migrationLeadDefaults: {
      ...DEFAULT_MIGRATION_LEAD_YEARS,
      ...(validated.migrationLeadDefaults ?? {}),
    },
    overrides: validated.overrides ?? [],
    source,
  };
}

const MOSCA_ZERO_EPSILON = 1e-12;

/** Pure Mosca's Theorem calculation: margin = (X + Y) - Z. */
export function computeMoscaMargin(
  shelfLifeYears: number,
  migrationLeadYears: number,
  threatHorizonYears: number
): HndlMoscaEvaluation {
  if (!Number.isFinite(shelfLifeYears) || shelfLifeYears < 0) {
    throw new RangeError(
      `Invalid shelfLifeYears (${String(shelfLifeYears)}): expected a finite number >= 0.`
    );
  }
  if (!Number.isFinite(migrationLeadYears) || migrationLeadYears < 0) {
    throw new RangeError(
      `Invalid migrationLeadYears (${String(migrationLeadYears)}): expected a finite number >= 0.`
    );
  }
  if (!Number.isFinite(threatHorizonYears) || threatHorizonYears <= 0) {
    throw new RangeError(
      `Invalid threatHorizonYears (${String(threatHorizonYears)}): expected a finite number > 0.`
    );
  }
  const rawMargin = shelfLifeYears + migrationLeadYears - threatHorizonYears;
  const exactMargin = Math.abs(rawMargin) <= MOSCA_ZERO_EPSILON ? 0 : rawMargin;
  const margin = round2(exactMargin);
  return {
    shelfLifeYears: round2(shelfLifeYears),
    migrationLeadYears: round2(migrationLeadYears),
    threatHorizonYears: round2(threatHorizonYears),
    moscaMarginYears: margin,
    exceedsHorizon: exactMargin > 0,
    meetsOrExceedsHorizon: exactMargin >= 0,
  };
}

// ---- Bounded Linear Context & Data-Sensitivity Classification ----

interface SignalMatcher {
  tag: string;
  pattern: RegExp;
}

const EPHEMERAL_PUBLIC_SIGNALS: readonly SignalMatcher[] = [
  { tag: 'ephemeral_marker', pattern: /\b(?:ephemeral|transient|throwaway|short[-_]?lived)\b/i },
  { tag: 'csrf_or_nonce', pattern: /\b(?:csrf|xsrf|anti[-_]?replay|idempotency)\b/i },
  {
    tag: 'public_static_site',
    pattern:
      /(?:^|[./_-])(?:static|marketing|landing|blog|docs|brochure|public[-_]?assets?|cdn[-_]?assets?|sitemap|robots|favicon|playground|demo)(?:$|[./_-])/i,
  },
  {
    tag: 'cache_checksum',
    pattern: /\b(?:etag|cache[-_]?key|cache[-_]?checksum|content[-_]?hash)\b/i,
  },
  {
    tag: 'short_token_ttl',
    pattern:
      /(?:expires?in|ttl|max[-_]?age|lifetime)\s*[:=]\s*['"]?(?:[1-9]|1[0-5])\s*(?:m|min|mins|minutes?)\b|(?:expires?in|ttl|max[-_]?age|lifetime)[-_]?(?:seconds|sec|s)?\s*[:=]\s*(?:[1-9]\d{1,2})\b|\b(?:5[-_]?min|10[-_]?min|15[-_]?min)\b/i,
  },
];

const VERIFIED_PHI_TABLE_RE =
  /^(?:[a-z0-9_]+\.)?(?:patients?|patient_records?|medical_records?|health_records?|ehr_records?|clinical_notes?|diagnoses|prescriptions|lab_results)$/i;
const VERIFIED_PHI_COLUMN_RE =
  /^(?:patient_id|medical_record_number|mrn|diagnosis|diagnosis_code|icd_?10(?:_code)?|prescription|clinical_note|phi_payload|health_plan_id)$/i;
const VERIFIED_PCI_COLUMN_RE =
  /^(?:card_number|primary_account_number|pan_encrypted|encrypted_pan|cardholder_name|cvv|cvc|bank_account_number|account_number_encrypted|routing_number|iban|swift_bic)$/i;
const VERIFIED_GOV_ID_COLUMN_RE =
  /^(?:ssn|ssn_encrypted|social_security(?:_number)?|tax_id|taxpayer_id|passport_number|national_id|drivers?_license(?:_number)?|biometric_template)$/i;

const SQL_CREATE_TABLE_RE =
  /\bcreate\s+(?:unlogged\s+|temp(?:orary)?\s+)?table\s+(?:if\s+not\s+exists\s+)?([a-zA-Z0-9_."`[\]]+)\s*\(([\s\S]{1,12000}?)\)\s*;/gi;
const SQL_ALTER_ADD_COL_RE =
  /\balter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?([a-zA-Z0-9_."`[\]]+)\s+add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?([a-zA-Z0-9_"`[\]]+)/gi;
const PRISMA_MODEL_RE = /\bmodel\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([\s\S]{1,8000}?)\}/g;
const DRIZZLE_TABLE_RE =
  /\b(?:pgTable|mysqlTable|sqliteTable)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]\s*,\s*\{([\s\S]{1,8000}?)\}/g;

function stripSchemaComments(raw: string): string {
  // Strip /* ... */, -- ..., and // ... comments linearly so commented-out keywords never
  // fabricate verified regulated-data storage evidence.
  let out = '';
  let i = 0;
  const len = raw.length;
  while (i < len) {
    const ch = raw[i];
    const next = raw[i + 1];
    if (ch === '/' && next === '*') {
      const end = raw.indexOf('*/', i + 2);
      if (end < 0) break;
      out += ' ';
      i = end + 2;
      continue;
    }
    if ((ch === '-' && next === '-') || (ch === '/' && next === '/')) {
      const nl = raw.indexOf('\n', i + 2);
      if (nl < 0) break;
      out += '\n';
      i = nl + 1;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function unquoteSqlIdent(raw: string): string {
  return raw.replaceAll('"', '').replaceAll('`', '').replaceAll('[', '').replaceAll(']', '').trim();
}

function classifyRegulatedColumnName(rawName: string): string | null {
  const ident = unquoteSqlIdent(rawName).toLowerCase();
  if (!ident) return null;
  if (VERIFIED_PHI_COLUMN_RE.test(ident)) return 'schema_phi';
  if (VERIFIED_PCI_COLUMN_RE.test(ident)) return 'schema_pci_pan';
  if (VERIFIED_GOV_ID_COLUMN_RE.test(ident)) return 'schema_gov_id_pii';
  return null;
}

/**
 * Extracts verified regulated-data storage signals ONLY from concrete SQL DDL (`CREATE TABLE` /
 * `ALTER TABLE`) or ORM schema (`model` / `pgTable`) table and column definitions after stripping
 * comments. Generic filenames, variables, comments, and SaaS billing/Stripe metadata never match.
 */
export function extractVerifiedSchemaRegulatedSignals(
  normPath: string,
  rawContent: string
): string[] {
  const lowerPath = normPath.toLowerCase();
  const isSql = lowerPath.endsWith('.sql');
  const isPrisma = lowerPath.endsWith('.prisma');
  const isOrmSchema =
    !isSql &&
    !isPrisma &&
    (lowerPath.includes('schema') || lowerPath.includes('migration')) &&
    /\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lowerPath);
  if (!isSql && !isPrisma && !isOrmSchema) return [];

  const sample = stripSchemaComments(rawContent.slice(0, 65_536));
  const tags = new Set<string>();

  if (isSql) {
    SQL_CREATE_TABLE_RE.lastIndex = 0;
    for (
      let m = SQL_CREATE_TABLE_RE.exec(sample);
      m !== null;
      m = SQL_CREATE_TABLE_RE.exec(sample)
    ) {
      const tableName = unquoteSqlIdent(m[1] ?? '').toLowerCase();
      if (VERIFIED_PHI_TABLE_RE.test(tableName)) {
        tags.add(`verified_schema:${normPath}:schema_phi:${tableName}`);
      }
      const body = m[2] ?? '';
      for (const rawClause of body.split(',')) {
        const trimmed = rawClause.trim();
        if (
          !trimmed ||
          /^(?:primary\s+key|foreign\s+key|unique|check|constraint|exclude)\b/i.test(trimmed)
        ) {
          continue;
        }
        const colToken = /^([a-zA-Z_"`[][a-zA-Z0-9_"`[\]]*)/.exec(trimmed)?.[1];
        if (!colToken) continue;
        const kind = classifyRegulatedColumnName(colToken);
        if (kind !== null) {
          tags.add(
            `verified_schema:${normPath}:${kind}:${unquoteSqlIdent(colToken).toLowerCase()}`
          );
        }
      }
    }

    SQL_ALTER_ADD_COL_RE.lastIndex = 0;
    for (
      let m = SQL_ALTER_ADD_COL_RE.exec(sample);
      m !== null;
      m = SQL_ALTER_ADD_COL_RE.exec(sample)
    ) {
      const tableName = unquoteSqlIdent(m[1] ?? '').toLowerCase();
      if (VERIFIED_PHI_TABLE_RE.test(tableName)) {
        tags.add(`verified_schema:${normPath}:schema_phi:${tableName}`);
      }
      const colName = m[2] ?? '';
      const kind = classifyRegulatedColumnName(colName);
      if (kind !== null) {
        tags.add(`verified_schema:${normPath}:${kind}:${unquoteSqlIdent(colName).toLowerCase()}`);
      }
    }
  } else if (isPrisma) {
    PRISMA_MODEL_RE.lastIndex = 0;
    for (let m = PRISMA_MODEL_RE.exec(sample); m !== null; m = PRISMA_MODEL_RE.exec(sample)) {
      const modelName = (m[1] ?? '').toLowerCase();
      if (VERIFIED_PHI_TABLE_RE.test(modelName)) {
        tags.add(`verified_schema:${normPath}:schema_phi:${modelName}`);
      }
      const body = m[2] ?? '';
      for (const line of body.split('\n')) {
        const field = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s+[A-Za-z]/.exec(line)?.[1];
        if (!field) continue;
        const snake = field.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
        const kind = classifyRegulatedColumnName(snake);
        if (kind !== null) {
          tags.add(`verified_schema:${normPath}:${kind}:${snake}`);
        }
      }
    }
  } else if (isOrmSchema) {
    DRIZZLE_TABLE_RE.lastIndex = 0;
    for (let m = DRIZZLE_TABLE_RE.exec(sample); m !== null; m = DRIZZLE_TABLE_RE.exec(sample)) {
      const tableName = (m[1] ?? '').toLowerCase();
      if (VERIFIED_PHI_TABLE_RE.test(tableName)) {
        tags.add(`verified_schema:${normPath}:schema_phi:${tableName}`);
      }
      const body = m[2] ?? '';
      for (const line of body.split('\n')) {
        const prop = /^\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?\s*:/.exec(line)?.[1];
        if (!prop) continue;
        const snake = prop.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
        const kind = classifyRegulatedColumnName(snake);
        if (kind !== null) {
          tags.add(`verified_schema:${normPath}:${kind}:${snake}`);
        }
      }
    }
  }

  return [...tags].sort();
}

const TRUST_ROOT_SIGNING_SIGNALS: readonly SignalMatcher[] = [
  {
    tag: 'offline_root_ca',
    pattern:
      /\b(?:root[-_]?ca|offline[-_]?root|intermediate[-_]?ca|trust[-_]?anchor|ca[-_]?root|pki[-_]?root)\b/i,
  },
  {
    tag: 'release_and_updater_signing',
    pattern:
      /\b(?:auto[-_]?updater|updater|release[-_]?sign(?:er|ing)?|code[-_]?sign(?:er|ing)?|artifact[-_]?sign(?:er|ing)?|package[-_]?sign(?:er|ing)?|manifest[-_]?sign(?:er|ing)?|binary[-_]?sign(?:er|ing)?|desktop[-_]?update|sparkle|tauri[-_]?updater|electron[-_]?updater|cosign|sigstore|slsa|in[-_]?toto|attestation)\b/i,
  },
  {
    tag: 'firmware_and_license',
    pattern:
      /\b(?:firmware|bootloader|secure[-_]?boot|ota[-_]?update|offline[-_]?license|license[-_]?key|hardware[-_]?key|hsm[-_]?root)\b/i,
  },
  {
    tag: 'long_lived_ssh_pgp',
    pattern: /\b(?:ssh[-_]?host|authorized[-_]?keys|pgp|gpg|openpgp|signing[-_]?root)\b/i,
  },
];

const AUTH_SECRETS_BACKUP_SIGNALS: readonly SignalMatcher[] = [
  {
    tag: 'db_backup_archive',
    pattern:
      /\b(?:pg[-_]?dump|mysqldump|mongodump|wal[-_]?g|barman|restic|borgbackup|backup|backups|snapshot|snapshots|archive|archives|cold[-_]?storage|glacier|dump[-_]?encrypt)\b/i,
  },
  {
    tag: 'vault_kms_envelope',
    pattern:
      /\b(?:kms|vault|envelope|dek|kek|master[-_]?key|key[-_]?wrap|wrap[-_]?key|secret[-_]?box|secret[-_]?store|credential[-_]?store|key[-_]?escrow)\b/i,
  },
  {
    tag: 'long_lived_auth_session',
    pattern:
      /\b(?:refresh[-_]?token|session[-_]?store|offline[-_]?token|remember[-_]?me|oauth|oidc|saml|idp|sso|federation|jwks|identity[-_]?provider)\b/i,
  },
  {
    tag: 'vpn_tunnel_kex',
    pattern:
      /\b(?:vpn|wireguard|ipsec|ikev2|openvpn|tunnel|mtls|bastion|mesh[-_]?tls|ingress[-_]?mtls)\b/i,
  },
];

const CUSTOMER_APP_TRAFFIC_SIGNALS: readonly SignalMatcher[] = [
  {
    tag: 'api_edge_gateway',
    pattern:
      /(?:^|[./_-])(?:api|app|portal|gateway|edge|ingress|proxy|nginx|envoy|caddy|haproxy|cloudfront|alb|graphql|grpc|webhook|webhooks)(?:$|[./_-])/i,
  },
  {
    tag: 'customer_app_domain',
    pattern:
      /\b(?:customer|tenant|account|profile|workspace|dashboard|order|orders|message|messages|chat|document|documents|project|projects|auth)\b/i,
  },
];

const OPERATIONAL_INTERNAL_SIGNALS: readonly SignalMatcher[] = [
  {
    tag: 'observability_metrics',
    pattern:
      /\b(?:metrics|telemetry|prometheus|grafana|otel|opentelemetry|tracing|logging|healthz|readyz|liveness|heartbeat)\b/i,
  },
  {
    tag: 'internal_ops_service',
    pattern:
      /(?:^|[./_-])(?:internal|ops|devops|ci|build|cron|scheduler|worker|queue|staging|sandbox|service[-_]?token)(?:$|[./_-])/i,
  },
];

const ASYMMETRIC_ENCRYPTION_CONTEXT_PATTERN =
  /\b(?:rsa[-_]?oaep|pkcs1[-_]?oaep|oaep|ecies|crypto[-_]?box|nacl\.box|box\.seal|publicencrypt|privateDecrypt|encrypt(?:Backup|Archive|Payload|Dek|Key|File|Record|Data)?|wrap[-_]?key|key[-_]?wrap|envelope|pg[-_]?dump|backup|archive)\b/i;

const HYBRID_PAIRING_INTENT_PATTERN =
  /\b(?:hybrid|dual[-_]?sign(?:ed|er|ing)?|composite|combiner|pqc[-_]?hybrid|multi[-_]?sig|ssl_ecdh_curve|ecdhcurve|curvepreferences)\b|\+\s*ml-(?:dsa|kem)/i;

interface RepoDataContext {
  regulatedSignals: string[];
  hasBackupConfig: boolean;
  hasTrustRootPipeline: boolean;
  fileContents: Map<string, string>;
}

function collectMatches(text: string, matchers: readonly SignalMatcher[]): string[] {
  const hits: string[] = [];
  for (const matcher of matchers) {
    if (matcher.pattern.test(text)) {
      hits.push(matcher.tag);
    }
  }
  return hits;
}

function isContextReadablePath(relPath: string): boolean {
  if (isMockOrTestHelperPath(relPath) || isStaticAnalysisRulePath(relPath)) return false;
  const lower = relPath.toLowerCase();
  const base = path.posix.basename(lower);
  if (base === HNDL_POLICY_FILENAME) return false;
  if (CONTEXT_BASENAMES.has(base)) return true;
  const ext = path.posix.extname(base);
  return CONTEXT_FILE_EXTENSIONS.has(ext);
}

function collectDiskContextFiles(rootDir: string): { path: string; content: string }[] {
  const files: { path: string; content: string }[] = [];
  let rootReal: string;
  try {
    rootReal = realpathSync(rootDir);
  } catch {
    return files;
  }

  const walk = (absDir: string, relDir: string, depth: number): void => {
    if (depth > MAX_DIR_DEPTH || files.length >= HNDL_MAX_CONTEXT_FILES) return;
    let entries;
    try {
      entries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name)
      );
    } catch {
      return;
    }
    for (const entry of entries) {
      if (files.length >= HNDL_MAX_CONTEXT_FILES) break;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (SKIPPED_WALK_DIRS.has(entry.name)) continue;
        const nextRel = relDir ? `${relDir}/${entry.name}` : entry.name;
        walk(path.join(absDir, entry.name), nextRel, depth + 1);
      } else if (entry.isFile()) {
        const nextRel = relDir ? `${relDir}/${entry.name}` : entry.name;
        if (!isContextReadablePath(nextRel)) continue;
        const fullPath = path.join(absDir, entry.name);
        const res = readRegularFileNoFollowSync(fullPath, HNDL_MAX_CONTEXT_FILE_BYTES);
        if (res.status === 'ok') {
          files.push({ path: normalizePosixPath(nextRel), content: res.text });
        }
      }
    }
  };

  walk(rootReal, '', 0);
  return files;
}

function buildRepoDataContext(
  files: readonly { path: string; content: string }[]
): RepoDataContext {
  const regulated = new Set<string>();
  let hasBackupConfig = false;
  let hasTrustRootPipeline = false;
  const fileContents = new Map<string, string>();

  for (const file of files) {
    const normPath = normalizePosixPath(file.path);
    if (path.posix.basename(normPath).toLowerCase() === HNDL_POLICY_FILENAME) continue;
    if (
      isMockOrTestHelperPath(normPath) ||
      isStaticAnalysisRulePath(normPath) ||
      isStaticAnalysisRuleContent(normPath, file.content)
    ) {
      continue;
    }
    if (Buffer.byteLength(file.content, 'utf8') <= HNDL_MAX_CONTEXT_FILE_BYTES) {
      fileContents.set(normPath, file.content);
    }
    const lowerPath = normPath.toLowerCase();
    for (const signal of extractVerifiedSchemaRegulatedSignals(normPath, file.content)) {
      regulated.add(signal);
    }

    if (
      lowerPath.includes('backup') ||
      lowerPath.includes('archive') ||
      lowerPath.includes('dump')
    ) {
      hasBackupConfig = true;
    } else if (
      /\b(?:pg_dump|mysqldump|wal-g|barman|restic)\b/i.test(file.content.slice(0, 8_192))
    ) {
      hasBackupConfig = true;
    }

    if (
      lowerPath.includes('updater') ||
      lowerPath.includes('release-sign') ||
      lowerPath.includes('codesign') ||
      lowerPath.includes('root-ca')
    ) {
      hasTrustRootPipeline = true;
    }
  }

  return {
    regulatedSignals: [...regulated].sort(),
    hasBackupConfig,
    hasTrustRootPipeline,
    fileContents,
  };
}

function extractContextWindow(content: string | undefined, lineNumber: number, radius = 8): string {
  if (!content) return '';
  const lines = content.split('\n');
  const start = Math.max(0, lineNumber - 1 - radius);
  const end = Math.min(lines.length, lineNumber + radius);
  let out = '';
  for (let i = start; i < end; i += 1) {
    const slice = (lines[i] ?? '').slice(0, MAX_LINE_SCAN_CHARS);
    out += `${slice}\n`;
    if (out.length >= MAX_CONTEXT_CHARS) break;
  }
  return out.slice(0, MAX_CONTEXT_CHARS);
}

export interface DataClassificationResult {
  classification: HndlDataClassification;
  evidenceBasis: HndlEvidenceBasis;
  evidence: string[];
}

/**
 * Deterministically classifies data sensitivity and shelf-life class.
 * Never fabricates `regulated_health_finance_pii` (HIPAA/PCI/GDPR 10y+ shelf life) from weak
 * unverified filename, hostname, variable, or comment keywords alone; regulated classification
 * requires either explicit `.panoptes-hndl.json` policy (`declared_policy`) or verified DDL/ORM
 * storage schema evidence (`verified_schema_evidence`).
 */
export function classifyDataSensitivity(input: {
  sourceKind: 'cbom' | 'tls_probe';
  sourcePath: string;
  hostname?: string | null;
  contextText?: string;
  role?: HndlCryptoRole;
  repoRegulatedSignals?: readonly string[];
}): DataClassificationResult {
  const pathTarget = `${input.sourcePath} ${input.hostname ?? ''}`.slice(0, 1_024);
  const fullContext = `${pathTarget}\n${(input.contextText ?? '').slice(0, MAX_CONTEXT_CHARS)}`;
  const hasVerifiedSchema =
    input.repoRegulatedSignals !== undefined && input.repoRegulatedSignals.length > 0;

  const trustRootHits = collectMatches(fullContext, TRUST_ROOT_SIGNING_SIGNALS);
  const backupAuthHits = collectMatches(fullContext, AUTH_SECRETS_BACKUP_SIGNALS);
  const ephemeralHits = collectMatches(fullContext, EPHEMERAL_PUBLIC_SIGNALS);
  const operationalHits = collectMatches(fullContext, OPERATIONAL_INTERNAL_SIGNALS);
  const customerAppHits = collectMatches(fullContext, CUSTOMER_APP_TRAFFIC_SIGNALS);

  // Explicit ephemeral / public static / short-lived non-sensitive assets must be
  // recognized first when they do NOT simultaneously handle backups, vaults, or trust roots.
  const hasHighValueOverride =
    trustRootHits.length > 0 ||
    backupAuthHits.some(
      (t) =>
        t === 'db_backup_archive' ||
        t === 'vault_kms_envelope' ||
        t === 'vpn_tunnel_kex' ||
        t === 'long_lived_auth_session'
    );

  if (ephemeralHits.length > 0 && !hasHighValueOverride) {
    return {
      classification: 'ephemeral_public',
      evidenceBasis: 'unverified_default',
      evidence: ephemeralHits.map((t) => `signal:${t}`),
    };
  }

  if (trustRootHits.length > 0) {
    return {
      classification: 'long_lived_trust_roots_and_signing',
      evidenceBasis: 'unverified_default',
      evidence: trustRootHits.map((t) => `signal:${t}`),
    };
  }

  if (backupAuthHits.length > 0) {
    // Only elevate DB backups/archives to regulated_health_finance_pii when verified schema
    // storage evidence exists in repository DDL/ORM definitions.
    if (backupAuthHits.includes('db_backup_archive') && hasVerifiedSchema) {
      return {
        classification: 'regulated_health_finance_pii',
        evidenceBasis: 'verified_schema_evidence',
        evidence: [
          ...backupAuthHits.map((t) => `signal:${t}`),
          input.repoRegulatedSignals![0] ?? 'verified_schema:regulated',
        ],
      };
    }
    return {
      classification: 'auth_secrets_and_backups',
      evidenceBasis: 'unverified_default',
      evidence: backupAuthHits.map((t) => `signal:${t}`),
    };
  }

  if (operationalHits.length > 0 && customerAppHits.length === 0) {
    return {
      classification: 'operational_internal',
      evidenceBasis: 'unverified_default',
      evidence: operationalHits.map((t) => `signal:${t}`),
    };
  }

  // Only inherit regulated_health_finance_pii when verified DDL/ORM storage schema evidence exists.
  if (
    hasVerifiedSchema &&
    (input.sourceKind === 'tls_probe' ||
      input.role === 'tls_key_exchange' ||
      input.role === 'asymmetric_encryption_or_wrap' ||
      customerAppHits.length > 0)
  ) {
    return {
      classification: 'regulated_health_finance_pii',
      evidenceBasis: 'verified_schema_evidence',
      evidence: [
        ...(customerAppHits.length > 0
          ? customerAppHits.map((t) => `signal:${t}`)
          : ['surface:tls_or_app']),
        input.repoRegulatedSignals![0] ?? 'verified_schema:regulated',
      ],
    };
  }

  if (
    customerAppHits.length > 0 ||
    input.sourceKind === 'tls_probe' ||
    input.role === 'tls_key_exchange' ||
    input.role === 'tls_min_floor'
  ) {
    return {
      classification: 'customer_application_traffic',
      evidenceBasis: 'unverified_default',
      evidence:
        customerAppHits.length > 0
          ? customerAppHits.map((t) => `signal:${t}`)
          : ['default:authenticated_tls_endpoint'],
    };
  }

  if (operationalHits.length > 0) {
    return {
      classification: 'operational_internal',
      evidenceBasis: 'unverified_default',
      evidence: operationalHits.map((t) => `signal:${t}`),
    };
  }

  return {
    classification: 'customer_application_traffic',
    evidenceBasis: 'unverified_default',
    evidence: ['default:application_asset'],
  };
}

// ---- Algorithm Quantum Profile & Co-Located Hybrid Pairing ----

type AlgorithmCategory =
  | 'quantum_safe_pqc'
  | 'hybrid_pqc'
  | 'quantum_safe_symmetric_hash'
  | 'classically_broken'
  | 'classical_confidentiality_kex'
  | 'tls_compatibility_floor'
  | 'classical_confidentiality_encryption'
  | 'classical_signature'
  | 'grover_reduced_symmetric';

interface AlgorithmProfile {
  category: AlgorithmCategory;
  role: HndlCryptoRole;
  quantumThreatVector: HndlQuantumThreatVector;
  hndlConfidentialityExposed: boolean;
  cnsa20Status: HndlCnsa20Status;
  cnsa20Target: string;
  cnsa20Deadline: string;
  weakKeyStrength: boolean;
}

function isPurePqcSignatureAlg(algorithm: string): boolean {
  return /\b(?:ml[-_]?dsa|slh[-_]?dsa|sphincs)/i.test(algorithm);
}

function isPureOrHybridKemAlg(algorithm: string): boolean {
  return /\b(?:ml[-_]?kem|x25519mlkem|secp256r1mlkem|secp384r1mlkem|x25519kyber|sntrup761x25519)/i.test(
    algorithm
  );
}

function classifyAlgorithmProfile(input: {
  algorithm: string;
  primitive: PqcPrimitive;
  pqcStatus?: PqcStatus;
  ruleId?: string;
  keySizeBits: number | null;
  contextText: string;
  sourcePath: string;
  sourceKind: 'cbom' | 'tls_probe';
  hybridPairedWith: string | null;
}): AlgorithmProfile {
  const alg = input.algorithm.trim();
  const lower = alg.toLowerCase();

  // 1. Co-located hybrid pairing (e.g., dual-signed Ed25519 + ML-DSA-65 or hybrid X25519 + ML-KEM-768)
  if (input.hybridPairedWith !== null) {
    const isSig = input.primitive === 'signature' && !isPureOrHybridKemAlg(input.hybridPairedWith);
    return {
      category: 'hybrid_pqc',
      role: isSig ? 'trust_root_signature' : 'tls_key_exchange',
      quantumThreatVector: 'mitigated',
      hndlConfidentialityExposed: false,
      cnsa20Status: 'hybrid_ready',
      cnsa20Target: isSig ? 'FIPS 204 ML-DSA-87' : 'FIPS 203 ML-KEM-1024',
      cnsa20Deadline: 'Hybrid active (track 2030/2031 CNSA 2.0)',
      weakKeyStrength: false,
    };
  }

  // 2. Hybrid PQC algorithms (explicit hybrid identifiers)
  if (
    /x25519mlkem|secp256r1mlkem|secp384r1mlkem|x25519kyber|mlkem768x25519|sntrup761x25519|ed25519\+ml-dsa|ecdsa\+ml-dsa|x25519\+ml-kem/i.test(
      alg
    ) ||
    input.pqcStatus === 'hybrid_ready'
  ) {
    const isSig = /ml-?dsa|slh-?dsa/i.test(alg);
    return {
      category: 'hybrid_pqc',
      role: isSig ? 'trust_root_signature' : 'tls_key_exchange',
      quantumThreatVector: 'mitigated',
      hndlConfidentialityExposed: false,
      cnsa20Status: 'hybrid_ready',
      cnsa20Target: isSig ? 'FIPS 204 ML-DSA-87' : 'FIPS 203 ML-KEM-1024',
      cnsa20Deadline: 'Hybrid active (track 2030/2031 CNSA 2.0)',
      weakKeyStrength: false,
    };
  }

  // 3. Pure NIST PQC algorithms (FIPS 203/204/205)
  if (/ml[-_]?kem/i.test(alg)) {
    const isCnsa1024 = alg.includes('1024');
    return {
      category: 'quantum_safe_pqc',
      role: 'tls_key_exchange',
      quantumThreatVector: 'mitigated',
      hndlConfidentialityExposed: false,
      cnsa20Status: isCnsa1024 ? 'compliant' : 'hybrid_ready',
      cnsa20Target: 'FIPS 203 ML-KEM-1024',
      cnsa20Deadline: isCnsa1024 ? 'Compliant' : 'Upgrade to ML-KEM-1024 for CNSA 2.0 NSS',
      weakKeyStrength: false,
    };
  }
  if (/ml[-_]?dsa|slh[-_]?dsa|sphincs/i.test(alg)) {
    const isCnsaTop = alg.includes('87') || /slh[-_]?dsa|sphincs/i.test(alg);
    return {
      category: 'quantum_safe_pqc',
      role: 'trust_root_signature',
      quantumThreatVector: 'mitigated',
      hndlConfidentialityExposed: false,
      cnsa20Status: isCnsaTop ? 'compliant' : 'hybrid_ready',
      cnsa20Target: /slh|sphincs/i.test(alg) ? 'FIPS 205 SLH-DSA' : 'FIPS 204 ML-DSA-87',
      cnsa20Deadline: isCnsaTop ? 'Compliant' : 'Track ML-DSA-87 for CNSA 2.0 NSS',
      weakKeyStrength: false,
    };
  }

  // 4. Quantum-safe 256-bit symmetric AEAD & 384/512-bit hashes
  if (
    /aes[-_]?256|chacha20[-_]?poly1305/i.test(alg) ||
    (input.primitive === 'symmetric' && input.pqcStatus === 'quantum_safe')
  ) {
    return {
      category: 'quantum_safe_symmetric_hash',
      role: 'symmetric_cipher',
      quantumThreatVector: 'mitigated',
      hndlConfidentialityExposed: false,
      cnsa20Status: 'compliant',
      cnsa20Target: 'AES-256-GCM',
      cnsa20Deadline: 'Compliant',
      weakKeyStrength: false,
    };
  }
  if (
    /sha[-_]?384|sha[-_]?512|sha3[-_]?384|sha3[-_]?512|blake2b|blake3/i.test(alg) ||
    (input.primitive === 'hash' && input.pqcStatus === 'quantum_safe')
  ) {
    return {
      category: 'quantum_safe_symmetric_hash',
      role: 'cryptographic_hash',
      quantumThreatVector: 'mitigated',
      hndlConfidentialityExposed: false,
      cnsa20Status: 'compliant',
      cnsa20Target: 'SHA-384 / SHA-512',
      cnsa20Deadline: 'Compliant',
      weakKeyStrength: false,
    };
  }

  // 5. Classically broken protocols, weak hashes, weak ciphers, unsigned JWT, sub-2048 RSA
  const isSmallRsa =
    /rsa/i.test(alg) &&
    input.keySizeBits !== null &&
    input.keySizeBits > 0 &&
    input.keySizeBits < 2048;
  const isBrokenProto = /^(?:sslv[23]|tls-?1\.[01]|tlsv1(?:\.[01])?)$/i.test(alg);
  const isBrokenHash = /^(?:md5|sha-?1)$/i.test(alg);
  const isBrokenCipher =
    /(?:3des|des-ede3|tripledes|rc4|arcfour|des\/ecb|des-cbc|aes-128-ecb)/i.test(alg);
  const isJwtNone = lower === 'jwt-none';

  if (
    isSmallRsa ||
    isBrokenProto ||
    isBrokenHash ||
    isBrokenCipher ||
    isJwtNone ||
    input.pqcStatus === 'deprecated_now'
  ) {
    return {
      category: 'classically_broken',
      role: isBrokenHash
        ? 'cryptographic_hash'
        : isBrokenCipher
          ? 'symmetric_cipher'
          : 'legacy_protocol_or_broken',
      quantumThreatVector: 'classical_broken_today',
      hndlConfidentialityExposed: isBrokenProto || isBrokenCipher || isSmallRsa,
      cnsa20Status: 'deprecated_now',
      cnsa20Target: isBrokenHash
        ? 'SHA-384 / SHA-512'
        : isBrokenCipher
          ? 'AES-256-GCM'
          : isBrokenProto
            ? 'TLS 1.3 + X25519MLKEM768'
            : 'FIPS 203 ML-KEM-1024 / FIPS 204 ML-DSA-87',
      cnsa20Deadline: 'Immediate',
      weakKeyStrength: isSmallRsa,
    };
  }

  // 6. Grover-reduced symmetric ciphers (AES-128) and SHA-256
  if (/aes[-_]?128/i.test(alg)) {
    return {
      category: 'grover_reduced_symmetric',
      role: 'symmetric_cipher',
      quantumThreatVector: 'grover_half_strength',
      hndlConfidentialityExposed: false,
      cnsa20Status: 'grover_reduced',
      cnsa20Target: 'AES-256-GCM',
      cnsa20Deadline: '2030-12-31 (CNSA 2.0 AES-256)',
      weakKeyStrength: true,
    };
  }
  if (/^sha[-_]?256$|^sha3[-_]?256$/i.test(alg)) {
    return {
      category: 'grover_reduced_symmetric',
      role: 'cryptographic_hash',
      quantumThreatVector: 'grover_half_strength',
      hndlConfidentialityExposed: false,
      cnsa20Status: 'grover_reduced',
      cnsa20Target: 'SHA-384 / SHA-512',
      cnsa20Deadline: '2030-12-31 (CNSA 2.0 SHA-384+)',
      weakKeyStrength: true,
    };
  }

  // 7. Classical asymmetric encryption / key wrapping (TRUE HNDL!)
  const isExplicitEncryptionAlg =
    /rsa[-_]?oaep|pkcs1[-_]?oaep|ecies|crypto[-_]?box|nacl[-_.]?box|box\.(?:seal|open)/i.test(alg);
  const contextSignalsEncryption =
    ASYMMETRIC_ENCRYPTION_CONTEXT_PATTERN.test(input.contextText) ||
    /(?:backup|archive|dump|encrypt|envelope|vault|kms)/i.test(input.sourcePath);

  if (
    isExplicitEncryptionAlg ||
    ((/rsa|pem-rsa|x25519|x448|ecdh/i.test(alg) || input.primitive === 'kem') &&
      contextSignalsEncryption &&
      !/\bjwt\b/i.test(alg) &&
      input.sourceKind === 'cbom')
  ) {
    return {
      category: 'classical_confidentiality_encryption',
      role: 'asymmetric_encryption_or_wrap',
      quantumThreatVector: 'shor_hndl_confidentiality',
      hndlConfidentialityExposed: true,
      cnsa20Status: 'vulnerable_2030',
      cnsa20Target: 'Hybrid X25519 + ML-KEM-768 / FIPS 203 ML-KEM-1024',
      cnsa20Deadline: '2027-01-01 (NSS) / 2030-12-31',
      weakKeyStrength: false,
    };
  }

  // 7b. TLS 1.2 minimum compatibility floor (allows TLS 1.3; distinct from TLS-1.2-only traffic)
  if (input.ruleId === 'pqc:tls_1_2_min_floor') {
    return {
      category: 'tls_compatibility_floor',
      role: 'tls_min_floor',
      quantumThreatVector: 'shor_hndl_confidentiality',
      hndlConfidentialityExposed: true,
      cnsa20Status: 'vulnerable_2030',
      cnsa20Target: 'TLS 1.3 + X25519MLKEM768 (raise minimum protocol floor)',
      cnsa20Deadline: '2030-12-31 (phase out TLS 1.2 fallback)',
      weakKeyStrength: false,
    };
  }

  // 8. Classical TLS / Key Exchange (TRUE HNDL!)
  if (
    input.primitive === 'kem' ||
    input.primitive === 'tls' ||
    /^(?:x25519|x448|ecdh|dh|tls-?1\.2|tls-?1\.3)$/i.test(alg) ||
    input.sourceKind === 'tls_probe'
  ) {
    return {
      category: 'classical_confidentiality_kex',
      role: 'tls_key_exchange',
      quantumThreatVector: 'shor_hndl_confidentiality',
      hndlConfidentialityExposed: true,
      cnsa20Status: 'vulnerable_2030',
      cnsa20Target: 'TLS 1.3 + X25519MLKEM768 (FIPS 203)',
      cnsa20Deadline: '2027-01-01 (NSS) / 2030-12-31',
      weakKeyStrength: false,
    };
  }

  // 9. Classical Digital Signatures (Ed25519, ECDSA, RSA signing, JWT, X.509 cert, JWK)
  return {
    category: 'classical_signature',
    role: 'application_signature',
    quantumThreatVector: 'shor_crqc_forgery',
    hndlConfidentialityExposed: false,
    cnsa20Status: 'vulnerable_2030',
    cnsa20Target: 'FIPS 204 ML-DSA-65 / CNSA 2.0 ML-DSA-87',
    cnsa20Deadline: '2030-12-31 (CNSA 2.0 / NIST IR 8547)',
    weakKeyStrength: false,
  };
}

function selectLeadSurface(
  profile: AlgorithmProfile,
  dataClass: HndlDataClassification
): HndlLeadSurface {
  if (dataClass === 'ephemeral_public') return 'ephemeral';
  if (dataClass === 'long_lived_trust_roots_and_signing') return 'trust_root';
  if (
    profile.role === 'asymmetric_encryption_or_wrap' ||
    dataClass === 'auth_secrets_and_backups'
  ) {
    return 'backup_archive';
  }
  if (profile.role === 'tls_key_exchange' || profile.role === 'tls_min_floor') return 'tls';
  if (profile.role === 'symmetric_cipher' || profile.role === 'cryptographic_hash') {
    return 'symmetric';
  }
  return 'application_code';
}

function findPolicyOverride(
  policy: ResolvedHndlPolicy,
  sourceKind: 'cbom' | 'tls_probe',
  sourcePath: string,
  hostname: string | null
): HndlPolicyOverride | null {
  for (const rule of policy.overrides) {
    if (sourceKind === 'tls_probe' && rule.hostPattern === undefined) {
      continue;
    }
    if (sourceKind === 'cbom' && rule.pattern === undefined) {
      continue;
    }
    const pathMatch =
      rule.pattern === undefined ? true : matchGlobPattern(rule.pattern, sourcePath);
    const hostMatch =
      rule.hostPattern === undefined
        ? true
        : hostname !== null && matchGlobPattern(rule.hostPattern, hostname);
    if (pathMatch && hostMatch) {
      return rule;
    }
  }
  return null;
}

function buildRecommendation(
  profile: AlgorithmProfile,
  dataClass: HndlDataClassification,
  tier: HndlUrgencyTier,
  algorithm: string
): string {
  if (tier === 'quantum_safe') {
    if (profile.cnsa20Status === 'compliant') {
      return `Quantum-safe primitive (${algorithm}) meets NIST FIPS 203/204/205 and CNSA 2.0 requirements; preserve parameter strength and key hygiene.`;
    }
    return `Hybrid PQC (${algorithm}) mitigates Harvest-Now-Decrypt-Later exposure today; track CNSA 2.0 ${profile.cnsa20Target} milestones for long-term full compliance.`;
  }

  if (profile.category === 'classically_broken') {
    if (profile.weakKeyStrength) {
      return `Immediately rotate ${algorithm} to >= 3072-bit interim keys or hybrid NIST FIPS 203 ML-KEM / FIPS 204 ML-DSA.`;
    }
    if (profile.role === 'cryptographic_hash') {
      return `Replace broken hash ${algorithm} immediately with SHA-384 or SHA-512 (or Argon2id for password hashing).`;
    }
    if (profile.role === 'symmetric_cipher') {
      return `Replace weak symmetric cipher ${algorithm} immediately with AES-256-GCM or ChaCha20-Poly1305.`;
    }
    return `Disable deprecated ${algorithm} immediately and require TLS 1.3 with X25519MLKEM768 hybrid key exchange and strong AEAD ciphers.`;
  }

  if (tier === 'ephemeral_low_risk') {
    return `De-prioritized ephemeral/public usage (${algorithm}): no immediate HNDL action required; adopt ${profile.cnsa20Target} during routine dependency upgrades.`;
  }

  if (profile.category === 'tls_compatibility_floor') {
    return `TLS 1.2 is configured as a minimum compatibility floor alongside TLS 1.3; verify TLS 1.3 + X25519MLKEM768 is active for modern clients and plan raising the minimum version to TLS 1.3 once legacy clients are retired.`;
  }

  if (profile.category === 'classical_confidentiality_kex') {
    return `Enable X25519MLKEM768 (IANA 0x11ec, FIPS 203) hybrid TLS 1.3 key share on edge/origin and phase out classical-only ${algorithm} / TLS 1.2.`;
  }

  if (profile.category === 'classical_confidentiality_encryption') {
    return `Wrap backup and archive data-encryption keys (DEKs) with hybrid X25519 + ML-KEM-768 (or ML-KEM-1024 for CNSA 2.0) and AES-256-GCM instead of classical-only ${algorithm}.`;
  }

  if (profile.category === 'classical_signature') {
    if (dataClass === 'long_lived_trust_roots_and_signing') {
      return `Dual-sign offline release artifacts, updater manifests, and trust roots with Ed25519 + ML-DSA-65 (FIPS 204) or ML-DSA-87 / SLH-DSA (FIPS 205) so field verifiers recognize PQC years before ${algorithm} deprecation.`;
    }
    return `Make ${algorithm} signature verification crypto-agile and schedule transition to FIPS 204 ML-DSA-65/87 before the NIST IR 8547 / CNSA 2.0 2030 deprecation milestone.`;
  }

  if (profile.category === 'grover_reduced_symmetric') {
    if (profile.role === 'cryptographic_hash') {
      return `Plan transition from ${algorithm} to SHA-384 or SHA-512 where CNSA 2.0 post-quantum collision margins apply.`;
    }
    return `Upgrade ${algorithm} (Grover effective 64-bit post-quantum strength) to AES-256-GCM or ChaCha20-Poly1305 for CNSA 2.0 128-bit post-quantum margins.`;
  }

  return `Plan crypto-agile transition from ${algorithm} to ${profile.cnsa20Target}.`;
}

function selectRuleId(
  profile: AlgorithmProfile,
  tier: HndlUrgencyTier
): { ruleId: string; cwe: 'CWE-327' | 'CWE-326' } {
  if (profile.category === 'classically_broken') {
    return profile.weakKeyStrength
      ? { ruleId: 'pqc_hndl:immediate_weak_key_strength', cwe: 'CWE-326' }
      : { ruleId: 'pqc_hndl:immediate_broken_crypto', cwe: 'CWE-327' };
  }
  if (tier === 'immediate_hndl') {
    return profile.category === 'classical_confidentiality_encryption'
      ? { ruleId: 'pqc_hndl:immediate_archive_encryption', cwe: 'CWE-327' }
      : { ruleId: 'pqc_hndl:immediate_tls_kex', cwe: 'CWE-327' };
  }
  if (tier === 'urgent_migration') {
    if (profile.category === 'classical_signature') {
      return { ruleId: 'pqc_hndl:urgent_trust_root_signing', cwe: 'CWE-327' };
    }
    return profile.category === 'classical_confidentiality_encryption'
      ? { ruleId: 'pqc_hndl:urgent_archive_encryption', cwe: 'CWE-327' }
      : { ruleId: 'pqc_hndl:urgent_tls_kex', cwe: 'CWE-327' };
  }
  if (profile.category === 'tls_compatibility_floor') {
    return { ruleId: 'pqc_hndl:plan_tls_min_floor', cwe: 'CWE-327' };
  }
  if (profile.category === 'grover_reduced_symmetric') {
    return { ruleId: 'pqc_hndl:plan_grover_symmetric', cwe: 'CWE-326' };
  }
  return { ruleId: 'pqc_hndl:plan_classical_asymmetric', cwe: 'CWE-327' };
}

function evaluateTierAndScore(input: {
  profile: AlgorithmProfile;
  dataClass: HndlDataClassification;
  mosca: HndlMoscaEvaluation;
  posture: HndlPostureProfile;
}): {
  tier: HndlUrgencyTier;
  wave: HndlMigrationWaveId;
  severity: Severity;
  urgencyScore: number;
} {
  const { profile, dataClass, mosca, posture } = input;

  if (
    profile.category === 'quantum_safe_pqc' ||
    profile.category === 'hybrid_pqc' ||
    profile.category === 'quantum_safe_symmetric_hash'
  ) {
    return {
      tier: 'quantum_safe',
      wave: 'quantum_safe_verified',
      severity: 'info',
      urgencyScore: profile.cnsa20Status === 'compliant' ? 0 : 5,
    };
  }

  if (profile.category === 'classically_broken') {
    const severeBroken =
      profile.hndlConfidentialityExposed || profile.weakKeyStrength || mosca.shelfLifeYears >= 5;
    const score = clamp(
      Math.round(90 + Math.min(10, Math.max(0, mosca.moscaMarginYears) * 1.5)),
      90,
      100
    );
    return {
      tier: 'immediate_hndl',
      wave: 'wave_0_immediate_hndl',
      severity: severeBroken ? 'critical' : 'high',
      urgencyScore: score,
    };
  }

  if (profile.category === 'tls_compatibility_floor') {
    if (dataClass === 'ephemeral_public' && !mosca.meetsOrExceedsHorizon) {
      return {
        tier: 'ephemeral_low_risk',
        wave: 'noise_suppressed_ephemeral',
        severity: 'info',
        urgencyScore: 10,
      };
    }
    const isStrict = posture === 'cnsa_2_0_strict';
    const score = clamp(
      Math.round((isStrict ? 32 : 22) + Math.max(-4, Math.min(4, mosca.moscaMarginYears)) * 2),
      16,
      40
    );
    return {
      tier: 'plan_transition',
      wave: 'wave_2_plan_transition',
      severity: isStrict ? 'medium' : 'low',
      urgencyScore: score,
    };
  }

  if (
    profile.category === 'classical_confidentiality_kex' ||
    profile.category === 'classical_confidentiality_encryption'
  ) {
    if (dataClass === 'ephemeral_public' && !mosca.meetsOrExceedsHorizon) {
      return {
        tier: 'ephemeral_low_risk',
        wave: 'noise_suppressed_ephemeral',
        severity: 'info',
        urgencyScore: clamp(Math.round(14 + Math.max(-6, mosca.moscaMarginYears)), 8, 18),
      };
    }
    if (mosca.moscaMarginYears >= 2) {
      const score = clamp(Math.round(80 + Math.min(20, mosca.moscaMarginYears * 3)), 85, 100);
      return {
        tier: 'immediate_hndl',
        wave: 'wave_0_immediate_hndl',
        severity: 'critical',
        urgencyScore: score,
      };
    }
    if (mosca.meetsOrExceedsHorizon) {
      const score = clamp(Math.round(66 + Math.max(0, mosca.moscaMarginYears) * 7), 66, 79);
      return {
        tier: 'urgent_migration',
        wave: 'wave_1_urgent_trust_roots',
        severity: 'high',
        urgencyScore: score,
      };
    }
    const score = clamp(Math.round(54 + mosca.moscaMarginYears * 5), 28, 54);
    return {
      tier: 'plan_transition',
      wave: 'wave_2_plan_transition',
      severity: 'medium',
      urgencyScore: score,
    };
  }

  if (profile.category === 'classical_signature') {
    if (dataClass === 'ephemeral_public' && !mosca.meetsOrExceedsHorizon) {
      return {
        tier: 'ephemeral_low_risk',
        wave: 'noise_suppressed_ephemeral',
        severity: 'info',
        urgencyScore: clamp(Math.round(10 + Math.max(-6, mosca.moscaMarginYears) * 0.5), 5, 14),
      };
    }
    if (dataClass === 'long_lived_trust_roots_and_signing' || mosca.meetsOrExceedsHorizon) {
      const score = clamp(Math.round(64 + Math.max(0, mosca.moscaMarginYears) * 3.5), 64, 82);
      return {
        tier: 'urgent_migration',
        wave: 'wave_1_urgent_trust_roots',
        severity: 'high',
        urgencyScore: score,
      };
    }
    const score = clamp(Math.round(46 + mosca.moscaMarginYears * 4), 22, 48);
    return {
      tier: 'plan_transition',
      wave: 'wave_2_plan_transition',
      severity: mosca.moscaMarginYears >= -2 ? 'medium' : 'low',
      urgencyScore: score,
    };
  }

  // Grover-reduced symmetric / hash (AES-128, SHA-256)
  if (
    dataClass === 'ephemeral_public' &&
    posture !== 'cnsa_2_0_strict' &&
    !mosca.meetsOrExceedsHorizon
  ) {
    return {
      tier: 'ephemeral_low_risk',
      wave: 'noise_suppressed_ephemeral',
      severity: 'info',
      urgencyScore: 8,
    };
  }
  const isAes128 = profile.role === 'symmetric_cipher';
  return {
    tier: 'plan_transition',
    wave: 'wave_2_plan_transition',
    severity: isAes128 ? 'medium' : 'low',
    urgencyScore: isAes128 ? (mosca.meetsOrExceedsHorizon ? 48 : 36) : 25,
  };
}

// ---- Extraction from CBOM (assets or CycloneDX 1.7 document) & TLS probes ----

function extractAssetsFromCbomInput(cbom?: CbomReportInput): DetectedCryptoAsset[] {
  if (!cbom) return [];
  if (cbom.assets !== undefined) {
    return cbom.assets.slice(0, HNDL_MAX_ASSETS);
  }
  const doc = isPlainObject(cbom.document) ? cbom.document : cbom;
  const rawComponents = Array.isArray(doc.components) ? doc.components : [];
  const extracted: DetectedCryptoAsset[] = [];

  for (const comp of rawComponents) {
    if (extracted.length >= HNDL_MAX_ASSETS) break;
    if (!isPlainObject(comp) || comp.type !== 'cryptographic-asset') continue;
    const algorithm = typeof comp.name === 'string' && comp.name.trim() ? comp.name.trim() : null;
    if (algorithm === null) continue;

    const cryptoProps = isPlainObject(comp.cryptoProperties) ? comp.cryptoProperties : {};
    const algProps = isPlainObject(cryptoProps.algorithmProperties)
      ? cryptoProps.algorithmProperties
      : {};
    const assetType = (
      typeof cryptoProps.assetType === 'string' ? cryptoProps.assetType : 'algorithm'
    ) as PqcAssetType;
    const primitive = (
      typeof algProps.primitive === 'string' ? algProps.primitive : 'unknown'
    ) as PqcPrimitive;
    const keySizeBits =
      typeof algProps.classicalSecurityLevel === 'number' &&
      Number.isFinite(algProps.classicalSecurityLevel)
        ? algProps.classicalSecurityLevel
        : null;

    let sourcePath = 'repository';
    let lineNumber = 1;
    const evidence = isPlainObject(comp.evidence) ? comp.evidence : {};
    if (Array.isArray(evidence.occurrences) && isPlainObject(evidence.occurrences[0])) {
      const loc = evidence.occurrences[0].location;
      if (typeof loc === 'string' && loc.trim()) {
        const lastColon = loc.lastIndexOf(':');
        if (lastColon > 0) {
          const maybeLine = Number(loc.slice(lastColon + 1));
          if (Number.isInteger(maybeLine) && maybeLine >= 1) {
            sourcePath = loc.slice(0, lastColon);
            lineNumber = maybeLine;
          } else {
            sourcePath = loc;
          }
        } else {
          sourcePath = loc;
        }
      }
    }

    const propMap = new Map<string, string>();
    if (Array.isArray(comp.properties)) {
      for (const p of comp.properties) {
        if (isPlainObject(p) && typeof p.name === 'string' && typeof p.value === 'string') {
          propMap.set(p.name, p.value);
        }
      }
    }

    const pqcStatus = (propMap.get('panoptes:pqc_status') ?? 'vulnerable_2030') as PqcStatus;
    const cnsa2Target = propMap.get('panoptes:cnsa2_target') ?? 'FIPS 203/204';
    const ruleId = propMap.get('panoptes:rule_id') ?? 'pqc:cbom_component';

    extracted.push({
      sourcePath: normalizePosixPath(sourcePath),
      lineNumber,
      assetType,
      algorithm,
      keySizeBits,
      primitive,
      pqcStatus,
      cnsa2Target,
      ruleId,
      severity: pqcStatus === 'deprecated_now' ? 'high' : 'info',
      description: `CycloneDX CBOM cryptographic asset ${algorithm}.`,
      remediation: `Track ${algorithm} for migration toward ${cnsa2Target}.`,
    });
  }

  return extracted;
}

interface NormalizedTlsProbe {
  hostname: string;
  port: number;
  tlsVersion: string | null;
  cipherSuite: string | null;
  keyExchangeGroup: string | null;
  keyExchangeCode: number | null;
  pqcHybridNegotiated: boolean;
  certSigAlg: string | null;
  certKeyAlg: string | null;
  certKeyBits: number | null;
  cnsa2Verdict: PqcTlsVerdict | null;
  error: string | null;
  endpointContext: string;
}

function normalizeTlsProbe(entry: HndlTlsProbeInput | TlsProbeBundleInput): NormalizedTlsProbe {
  if ('reading' in entry && isPlainObject(entry.reading)) {
    const r = entry.reading;
    const e = entry.evaluation;
    const code =
      e?.keyExchangeCode ??
      r.keyExchangeCode ??
      (r.keyExchangeGroup
        ? (TLS_GROUP_CODE_MAP.get(r.keyExchangeGroup.trim().toLowerCase()) ?? null)
        : null);
    const hybrid =
      e?.pqcHybridNegotiated ??
      ((r.keyExchangeGroup !== null &&
        HYBRID_TLS_GROUPS.has(r.keyExchangeGroup.trim().toLowerCase())) ||
        (code !== null && HYBRID_TLS_CODES.has(code)));
    return {
      hostname: r.hostname.trim().toLowerCase(),
      port: r.port,
      tlsVersion: r.tlsVersion,
      cipherSuite: r.cipherSuite,
      keyExchangeGroup: r.keyExchangeGroup,
      keyExchangeCode: code,
      pqcHybridNegotiated: hybrid,
      certSigAlg: r.certSigAlg,
      certKeyAlg: r.certKeyAlg,
      certKeyBits: r.certKeyBits,
      cnsa2Verdict: e?.cnsa2Verdict ?? null,
      error: r.error,
      endpointContext: entry.endpointContext ?? '',
    };
  }

  const p = entry as HndlTlsProbeInput;
  const ev = p.evaluation;
  const group = p.keyExchangeGroup ?? p.key_exchange_group ?? null;
  const code =
    ev?.keyExchangeCode ??
    p.keyExchangeCode ??
    p.key_exchange_code ??
    (group ? (TLS_GROUP_CODE_MAP.get(group.trim().toLowerCase()) ?? null) : null);
  const hybrid =
    ev?.pqcHybridNegotiated ??
    p.pqcHybridNegotiated ??
    p.pqc_hybrid_negotiated ??
    ((group !== null && HYBRID_TLS_GROUPS.has(group.trim().toLowerCase())) ||
      (code !== null && HYBRID_TLS_CODES.has(code)));

  return {
    hostname: p.hostname.trim().toLowerCase(),
    port: p.port ?? 443,
    tlsVersion: p.tlsVersion ?? p.tls_version ?? null,
    cipherSuite: p.cipherSuite ?? p.cipher_suite ?? null,
    keyExchangeGroup: group,
    keyExchangeCode: code,
    pqcHybridNegotiated: hybrid,
    certSigAlg: p.certSigAlg ?? p.cert_sig_alg ?? null,
    certKeyAlg: p.certKeyAlg ?? p.cert_key_alg ?? null,
    certKeyBits: p.certKeyBits ?? p.cert_key_bits ?? null,
    cnsa2Verdict: ev?.cnsa2Verdict ?? p.cnsa2Verdict ?? p.cnsa2_verdict ?? null,
    error: p.error ?? null,
    endpointContext: p.endpointContext ?? '',
  };
}

function findHybridPartner(
  asset: DetectedCryptoAsset,
  sameFileAssets: readonly DetectedCryptoAsset[],
  contextText: string
): string | null {
  if (asset.pqcStatus === 'quantum_safe' || asset.pqcStatus === 'hybrid_ready') return null;
  if (asset.pqcStatus === 'deprecated_now') return null;

  const hasHybridIntent = HYBRID_PAIRING_INTENT_PATTERN.test(contextText);
  for (const peer of sameFileAssets) {
    if (peer === asset) continue;
    const closeLines = Math.abs(peer.lineNumber - asset.lineNumber) <= 12;
    if (!closeLines) continue;

    // Classical signature paired with ML-DSA / SLH-DSA under explicit hybrid/dual-sign context.
    if (
      asset.primitive === 'signature' &&
      isPurePqcSignatureAlg(peer.algorithm) &&
      hasHybridIntent
    ) {
      return peer.algorithm;
    }

    // Classical KEX/encryption (never TLS 1.2 protocol directives or signature-primitive keys)
    // paired with ML-KEM / X25519MLKEM on the same directive or explicit hybrid block.
    const isKemOrEncryptCandidate =
      asset.primitive !== 'tls' &&
      asset.primitive !== 'signature' &&
      asset.primitive !== 'symmetric' &&
      asset.primitive !== 'hash' &&
      !/^tls/i.test(asset.algorithm) &&
      (asset.primitive === 'kem' ||
        /^(?:x25519|x448|ecdh|dh|rsa[-_]?oaep|ecies|nacl[-_.]?box)$/i.test(asset.algorithm));
    if (
      isKemOrEncryptCandidate &&
      isPureOrHybridKemAlg(peer.algorithm) &&
      (peer.lineNumber === asset.lineNumber || hasHybridIntent)
    ) {
      return peer.algorithm;
    }
  }
  return null;
}

function makeAssessmentId(parts: readonly (string | number | null)[]): string {
  return createHash('sha256').update(JSON.stringify(parts), 'utf8').digest('hex').slice(0, 16);
}

function buildRationale(input: {
  algorithm: string;
  profile: AlgorithmProfile;
  dataClass: HndlDataClassification;
  mosca: HndlMoscaEvaluation;
  tier: HndlUrgencyTier;
  hybridPairedWith: string | null;
}): string {
  const { algorithm, profile, dataClass, mosca, tier, hybridPairedWith } = input;
  const moscaExpr = `X(${mosca.shelfLifeYears}y) + Y(${mosca.migrationLeadYears}y) - Z(${mosca.threatHorizonYears}y) = ${mosca.moscaMarginYears >= 0 ? '+' : ''}${mosca.moscaMarginYears}y`;

  if (tier === 'quantum_safe') {
    if (hybridPairedWith !== null) {
      return `${algorithm} is paired with post-quantum ${hybridPairedWith} in a hybrid construction, mitigating quantum risk (${moscaExpr}).`;
    }
    return `${algorithm} is quantum-safe / hybrid PQC (${profile.cnsa20Status}), mitigating Harvest-Now-Decrypt-Later exposure for ${dataClass} (${moscaExpr}).`;
  }

  if (profile.category === 'classically_broken') {
    return `${algorithm} is already broken against classical attackers today (no CRQC required); immediate replacement is required regardless of shelf life (${moscaExpr}).`;
  }

  if (tier === 'ephemeral_low_risk') {
    return `${algorithm} protects ${dataClass} data with negative Mosca margin (${moscaExpr}); short-lived or public ephemeral usage is not exposed to retroactive HNDL decryption and is de-prioritized to suppress PQC noise.`;
  }

  if (profile.category === 'tls_compatibility_floor') {
    return `${algorithm} sets a TLS 1.2 minimum compatibility floor while still allowing TLS 1.3 (${moscaExpr}); legacy TLS 1.2 fallback lacks ML-KEM, so track retirement under planned CNSA 2.0 transition rather than active TLS-1.2-only encryption.`;
  }

  if (profile.hndlConfidentialityExposed) {
    return `${algorithm} protects ${dataClass} confidentiality without hybrid ML-KEM; recorded ciphertext is vulnerable to Harvest-Now-Decrypt-Later with Mosca margin ${moscaExpr}.`;
  }

  if (profile.category === 'classical_signature') {
    if (dataClass === 'long_lived_trust_roots_and_signing') {
      return `${algorithm} authenticates long-lived trust roots or offline verifiers (${moscaExpr}); although signatures are not retroactively decrypted, deployed verifiers must learn PQC years before classical deprecation.`;
    }
    return `${algorithm} is a classical signature algorithm (${moscaExpr}); signatures face CRQC forgery risk upon arrival rather than retroactive confidentiality theft, so transition can follow planned crypto-agility milestones.`;
  }

  return `${algorithm} experiences Grover quadratic security reduction (${moscaExpr}); schedule upgrade to ${profile.cnsa20Target} for CNSA 2.0 alignment.`;
}

function assessSingleCbomAsset(input: {
  asset: DetectedCryptoAsset;
  sameFileAssets: readonly DetectedCryptoAsset[];
  fileContent: string | undefined;
  policy: ResolvedHndlPolicy;
  repoContext: RepoDataContext;
}): HndlAssetAssessment {
  const { asset, sameFileAssets, fileContent, policy, repoContext } = input;
  const sourcePath = normalizePosixPath(asset.sourcePath);
  const contextText = extractContextWindow(fileContent, asset.lineNumber, 8);
  const hybridPairedWith = findHybridPartner(asset, sameFileAssets, contextText);

  const profile = classifyAlgorithmProfile({
    algorithm: asset.algorithm,
    primitive: asset.primitive,
    pqcStatus: asset.pqcStatus,
    ruleId: asset.ruleId,
    keySizeBits: asset.keySizeBits,
    contextText,
    sourcePath,
    sourceKind: 'cbom',
    hybridPairedWith,
  });

  const inferred = classifyDataSensitivity({
    sourceKind: 'cbom',
    sourcePath,
    contextText,
    role: profile.role,
    repoRegulatedSignals: repoContext.regulatedSignals,
  });

  const override = findPolicyOverride(policy, 'cbom', sourcePath, null);
  const dataClassification = override?.dataClassification ?? inferred.classification;
  const evidenceBasis: HndlEvidenceBasis =
    override !== null
      ? 'declared_policy'
      : inferred.evidenceBasis === 'verified_schema_evidence'
        ? 'verified_schema_evidence'
        : 'unverified_default';
  const role: HndlCryptoRole =
    profile.category === 'classical_signature' &&
    dataClassification === 'long_lived_trust_roots_and_signing'
      ? 'trust_root_signature'
      : profile.role;
  const effectiveProfile: AlgorithmProfile = { ...profile, role };

  const leadSurface = selectLeadSurface(effectiveProfile, dataClassification);
  const shelfLifeYears =
    override?.shelfLifeYears ?? policy.classificationDefaults[dataClassification];
  const migrationLeadYears =
    override?.migrationLeadYears ?? policy.migrationLeadDefaults[leadSurface];
  const threatHorizonYears = override?.threatHorizonYears ?? policy.threatHorizonYears;

  const mosca = computeMoscaMargin(shelfLifeYears, migrationLeadYears, threatHorizonYears);
  const evaluated = evaluateTierAndScore({
    profile: effectiveProfile,
    dataClass: dataClassification,
    mosca,
    posture: policy.posture,
  });
  // Standard TLS 1.2 (`vulnerable_2030`) is classically valid today and must not be falsely lumped
  // into `critical` immediate deprecation (like SSLv3/TLS 1.0/TLS 1.1) solely from inferred repo
  // schema heuristics. Escalate TLS 1.2 to `critical` only when an explicit long-shelf-life HNDL
  // policy override or explicit strict CNSA 2.0 policy requires it.
  const isTls12Protocol = asset.algorithm === 'TLS-1.2' && asset.pqcStatus === 'vulnerable_2030';
  const hasExplicitCriticalPolicy =
    override !== null || (policy.source !== 'default' && policy.posture === 'cnsa_2_0_strict');
  const { tier, wave, urgencyScore } = evaluated;
  const severity: Severity =
    isTls12Protocol && !hasExplicitCriticalPolicy && evaluated.severity === 'critical'
      ? 'high'
      : evaluated.severity;

  const { ruleId, cwe } = selectRuleId(effectiveProfile, tier);
  const recommendation = buildRecommendation(
    effectiveProfile,
    dataClassification,
    tier,
    asset.algorithm
  );
  const baseRationale = buildRationale({
    algorithm: asset.algorithm,
    profile: effectiveProfile,
    dataClass: dataClassification,
    mosca,
    tier,
    hybridPairedWith,
  });
  const rationale =
    isTls12Protocol && !hasExplicitCriticalPolicy && evaluated.severity === 'critical'
      ? `${baseRationale} Severity kept at high PQC transition planning (not critical immediate deprecation like TLS 1.0/SSLv3) because no explicit long-shelf-life HNDL critical policy override was configured.`
      : baseRationale;

  const evidence = [...inferred.evidence];
  if (override !== null) {
    evidence.push(
      `policy_override:${override.pattern ?? override.hostPattern ?? 'custom'}${override.reason ? ` (${override.reason})` : ''}`
    );
  }
  if (hybridPairedWith !== null) {
    evidence.push(`hybrid_paired:${hybridPairedWith}`);
  }

  return {
    id: makeAssessmentId(['cbom', sourcePath, asset.lineNumber, asset.assetType, asset.algorithm]),
    sourceKind: 'cbom',
    location: `${sourcePath}:${asset.lineNumber}`,
    sourcePath,
    lineNumber: asset.lineNumber,
    hostname: null,
    port: null,
    algorithm: asset.algorithm,
    assetType: asset.assetType,
    primitive: asset.primitive,
    keySizeBits: asset.keySizeBits,
    role,
    quantumThreatVector: effectiveProfile.quantumThreatVector,
    hndlConfidentialityExposed: effectiveProfile.hndlConfidentialityExposed,
    hybridPairedWith,
    dataClassification,
    evidenceBasis,
    classificationEvidence: evidence,
    policyOverrideApplied: override ? (override.reason ?? override.pattern ?? 'override') : null,
    mosca,
    tier,
    wave,
    severity,
    urgencyScore,
    cnsa20Status: effectiveProfile.cnsa20Status,
    cnsa20Target: effectiveProfile.cnsa20Target,
    cnsa20Deadline: effectiveProfile.cnsa20Deadline,
    ruleId,
    cwe,
    title: sanitizeSingleLineAscii(
      `${asset.algorithm} (${tier}) in ${sourcePath}:${asset.lineNumber}`,
      240
    ),
    rationale,
    recommendation,
  };
}

function assessSingleTlsProbe(input: {
  probe: NormalizedTlsProbe;
  policy: ResolvedHndlPolicy;
  repoContext: RepoDataContext;
}): HndlAssetAssessment {
  const { probe, policy, repoContext } = input;
  const version = (probe.tlsVersion ?? '').trim();
  const legacyTls =
    version === 'SSLv3' || version === 'TLSv1' || version === 'TLSv1.0' || version === 'TLSv1.1';
  const weakCipher =
    probe.cipherSuite !== null && /(RC4|3DES|DES-|NULL|EXPORT|MD5)/i.test(probe.cipherSuite);
  const weakSig = probe.certSigAlg !== null && /(sha1|md5)/i.test(probe.certSigAlg);
  const weakRsa =
    probe.certKeyAlg !== null &&
    /rsa/i.test(probe.certKeyAlg) &&
    probe.certKeyBits !== null &&
    probe.certKeyBits < 2048;
  const pqcCert =
    probe.certSigAlg !== null &&
    /(ml-?dsa|slh-?dsa|dilithium|sphincs|\b(?:hss-)?lms\b|\bxmss(?:-mt)?\b)/i.test(
      probe.certSigAlg
    );

  const isLegacyInsecure =
    probe.cnsa2Verdict === 'legacy_insecure' || legacyTls || weakCipher || weakSig || weakRsa;
  const isHybridTls13 =
    !isLegacyInsecure &&
    (probe.cnsa2Verdict === 'compliant' ||
      probe.cnsa2Verdict === 'hybrid_ready' ||
      (version === 'TLSv1.3' && probe.pqcHybridNegotiated));

  const algorithm = isLegacyInsecure
    ? legacyTls
      ? version
      : weakRsa
        ? `RSA-${probe.certKeyBits ?? 1024}`
        : (probe.cipherSuite ?? version)
    : isHybridTls13
      ? (probe.keyExchangeGroup ?? 'X25519MLKEM768')
      : `${version || 'TLS'}/${probe.keyExchangeGroup ?? 'classical-kex'}`;

  let profile: AlgorithmProfile;
  if (isLegacyInsecure) {
    profile = {
      category: 'classically_broken',
      role: 'legacy_protocol_or_broken',
      quantumThreatVector: 'classical_broken_today',
      hndlConfidentialityExposed: true,
      cnsa20Status: 'deprecated_now',
      cnsa20Target: 'TLS 1.3 + X25519MLKEM768',
      cnsa20Deadline: 'Immediate',
      weakKeyStrength: weakRsa && !legacyTls && !weakCipher,
    };
  } else if (isHybridTls13) {
    const fullyCompliant = probe.cnsa2Verdict === 'compliant' || pqcCert;
    profile = {
      category: fullyCompliant ? 'quantum_safe_pqc' : 'hybrid_pqc',
      role: 'tls_key_exchange',
      quantumThreatVector: 'mitigated',
      hndlConfidentialityExposed: false,
      cnsa20Status: fullyCompliant ? 'compliant' : 'hybrid_ready',
      cnsa20Target: fullyCompliant
        ? 'TLS 1.3 + ML-KEM-1024 + ML-DSA-87'
        : 'TLS 1.3 + X25519MLKEM768 (track ML-DSA leaf cert)',
      cnsa20Deadline: fullyCompliant ? 'Compliant' : 'Hybrid active (track 2030/2031 CNSA 2.0)',
      weakKeyStrength: false,
    };
  } else {
    profile = {
      category: 'classical_confidentiality_kex',
      role: 'tls_key_exchange',
      quantumThreatVector: 'shor_hndl_confidentiality',
      hndlConfidentialityExposed: true,
      cnsa20Status: 'vulnerable_2030',
      cnsa20Target: 'TLS 1.3 + X25519MLKEM768 (FIPS 203)',
      cnsa20Deadline: '2027-01-01 (NSS) / 2030-12-31',
      weakKeyStrength: false,
    };
  }

  const sarifUri = tlsEndpointSarifUri(probe.hostname, probe.port);
  const inferred = classifyDataSensitivity({
    sourceKind: 'tls_probe',
    sourcePath: sarifUri,
    hostname: probe.hostname,
    contextText: probe.endpointContext,
    role: profile.role,
    repoRegulatedSignals: repoContext.regulatedSignals,
  });

  const override = findPolicyOverride(policy, 'tls_probe', sarifUri, probe.hostname);
  const dataClassification = override?.dataClassification ?? inferred.classification;
  const evidenceBasis: HndlEvidenceBasis =
    override !== null
      ? 'declared_policy'
      : inferred.evidenceBasis === 'verified_schema_evidence'
        ? 'verified_schema_evidence'
        : 'unverified_default';
  const leadSurface = selectLeadSurface(profile, dataClassification);
  const shelfLifeYears =
    override?.shelfLifeYears ?? policy.classificationDefaults[dataClassification];
  const migrationLeadYears =
    override?.migrationLeadYears ?? policy.migrationLeadDefaults[leadSurface];
  const threatHorizonYears = override?.threatHorizonYears ?? policy.threatHorizonYears;

  const mosca = computeMoscaMargin(shelfLifeYears, migrationLeadYears, threatHorizonYears);
  const { tier, wave, severity, urgencyScore } = evaluateTierAndScore({
    profile,
    dataClass: dataClassification,
    mosca,
    posture: policy.posture,
  });

  const { ruleId, cwe } = selectRuleId(profile, tier);
  const recommendation = buildRecommendation(profile, dataClassification, tier, algorithm);
  const rationale = buildRationale({
    algorithm,
    profile,
    dataClass: dataClassification,
    mosca,
    tier,
    hybridPairedWith: null,
  });

  const evidence = [...inferred.evidence];
  if (override !== null) {
    evidence.push(
      `policy_override:${override.hostPattern ?? override.pattern ?? 'custom'}${override.reason ? ` (${override.reason})` : ''}`
    );
  }
  if (probe.keyExchangeCode !== null) {
    evidence.push(`tls_kex_code:0x${probe.keyExchangeCode.toString(16)}`);
  }

  return {
    id: makeAssessmentId(['tls_probe', probe.hostname, probe.port, algorithm]),
    sourceKind: 'tls_probe',
    location: `${probe.hostname}:${probe.port}`,
    sourcePath: sarifUri,
    lineNumber: 1,
    hostname: probe.hostname,
    port: probe.port,
    algorithm,
    assetType: 'tls_endpoint',
    primitive: 'tls',
    keySizeBits: probe.certKeyBits,
    role: profile.role,
    quantumThreatVector: profile.quantumThreatVector,
    hndlConfidentialityExposed: profile.hndlConfidentialityExposed,
    hybridPairedWith: null,
    dataClassification,
    evidenceBasis,
    classificationEvidence: evidence,
    policyOverrideApplied: override
      ? (override.reason ?? override.hostPattern ?? 'override')
      : null,
    mosca,
    tier,
    wave,
    severity,
    urgencyScore,
    cnsa20Status: profile.cnsa20Status,
    cnsa20Target: profile.cnsa20Target,
    cnsa20Deadline: profile.cnsa20Deadline,
    ruleId,
    cwe,
    title: sanitizeSingleLineAscii(
      `TLS ${probe.hostname}:${probe.port} ${algorithm} (${tier})`,
      240
    ),
    rationale,
    recommendation,
  };
}

function buildWaves(assessments: readonly HndlAssetAssessment[]): HndlMigrationWave[] {
  const waveDefs: readonly { id: HndlMigrationWaveId; label: string; objective: string }[] = [
    {
      id: 'wave_0_immediate_hndl',
      label: 'Wave 0: Immediate HNDL',
      objective:
        'Eliminate active Harvest-Now-Decrypt-Later confidentiality exposure (Mosca margin >= +2y) and classically broken cryptography immediately.',
    },
    {
      id: 'wave_1_urgent_trust_roots',
      label: 'Wave 1: Urgent Trust Roots',
      objective:
        'Dual-sign long-lived trust roots, offline release verifiers, and close-margin confidentiality endpoints (Mosca margin >= 0y) before verifier rollout windows close.',
    },
    {
      id: 'wave_2_plan_transition',
      label: 'Wave 2: Planned CNSA 2.0 Transition',
      objective:
        'Schedule crypto-agile upgrades for negative-margin classical asymmetric assets and Grover-reduced symmetric primitives ahead of 2030 deprecation.',
    },
    {
      id: 'noise_suppressed_ephemeral',
      label: 'Noise Suppressed: Ephemeral Classical',
      objective:
        'Explicitly de-prioritized public/ephemeral low-sensitivity classical cryptography to keep engineering focus on true HNDL risks.',
    },
  ];

  return waveDefs.map((def) => {
    const items = assessments.filter((a) => a.wave === def.id);
    const maxUrgencyScore = items.reduce((max, item) => Math.max(max, item.urgencyScore), 0);
    return {
      id: def.id,
      label: def.label,
      objective: def.objective,
      count: items.length,
      maxUrgencyScore,
      assessments: items,
    };
  });
}

function computeSummary(
  assessments: readonly HndlAssetAssessment[],
  skippedProbes: readonly HndlSkippedProbe[],
  policy: ResolvedHndlPolicy
): HndlSummary {
  let immediateHndl = 0;
  let urgentMigration = 0;
  let planTransition = 0;
  let ephemeralLowRisk = 0;
  let quantumSafe = 0;
  let moscaViolations = 0;
  let maxUrgencyScore = 0;
  let readinessWeightSum = 0;

  for (const item of assessments) {
    if (item.urgencyScore > maxUrgencyScore) maxUrgencyScore = item.urgencyScore;
    if (item.tier === 'immediate_hndl') {
      immediateHndl += 1;
      if (item.mosca.meetsOrExceedsHorizon) moscaViolations += 1;
      readinessWeightSum += 0.0;
    } else if (item.tier === 'urgent_migration') {
      urgentMigration += 1;
      if (item.mosca.meetsOrExceedsHorizon) moscaViolations += 1;
      readinessWeightSum += 0.25;
    } else if (item.tier === 'plan_transition') {
      planTransition += 1;
      if (item.mosca.meetsOrExceedsHorizon) moscaViolations += 1;
      readinessWeightSum += 0.6;
    } else if (item.tier === 'ephemeral_low_risk') {
      ephemeralLowRisk += 1;
      readinessWeightSum += 0.9;
    } else {
      quantumSafe += 1;
      readinessWeightSum += item.cnsa20Status === 'compliant' ? 1.0 : 0.92;
    }
  }

  const totalAssets = assessments.length;
  const actionableCount = immediateHndl + urgentMigration + planTransition;
  const classicalNonSafe = actionableCount + ephemeralLowRisk;
  const noiseReductionPercent =
    classicalNonSafe === 0 ? 0 : Math.round((ephemeralLowRisk / classicalNonSafe) * 100);
  const hndlReadinessScore =
    totalAssets === 0 ? 100 : Math.round((readinessWeightSum / totalAssets) * 100);

  return {
    totalAssets,
    immediateHndl,
    urgentMigration,
    planTransition,
    ephemeralLowRisk,
    quantumSafe,
    actionableCount,
    noiseSuppressedCount: ephemeralLowRisk,
    noiseReductionPercent,
    moscaViolations,
    maxUrgencyScore,
    hndlReadinessScore,
    posture: policy.posture,
    threatHorizonYears: policy.threatHorizonYears,
    skippedTlsProbes: skippedProbes.length,
    cnsa20Milestones: CNSA_2_0_MILESTONES,
  };
}

/**
 * Evaluates CBOM cryptographic assets and live TLS 1.3 probes for Harvest-Now-Decrypt-Later
 * (HNDL) urgency using Mosca's Theorem (X + Y > Z), data sensitivity, and CNSA 2.0 timelines.
 */
export function assessHndlExposure(options: AssessHndlOptions): HndlAssessmentReport {
  const now = options.now ?? new Date();

  // Resolve policy: explicit policy takes precedence, else .panoptes-hndl.json from files or rootDir.
  let resolvedPolicy: ResolvedHndlPolicy;
  if (options.policy !== undefined) {
    resolvedPolicy = resolveHndlPolicy(options.policy, 'explicit');
  } else {
    const inMemoryPolicyFile = options.files?.find(
      (f) => normalizePosixPath(f.path) === HNDL_POLICY_FILENAME
    );
    if (inMemoryPolicyFile !== undefined) {
      resolvedPolicy = resolveHndlPolicy(
        parseHndlPolicyText(inMemoryPolicyFile.content),
        'policy_file'
      );
    } else if (options.rootDir !== undefined) {
      const diskPolicy = loadHndlPolicySync(options.rootDir);
      resolvedPolicy = diskPolicy
        ? resolveHndlPolicy(diskPolicy, 'policy_file')
        : resolveHndlPolicy(null, 'default');
    } else {
      resolvedPolicy = resolveHndlPolicy(null, 'default');
    }
  }

  // Gather repository context files (in-memory files take precedence over disk walk).
  const contextFiles: { path: string; content: string }[] = [];
  if (options.rootDir !== undefined) {
    contextFiles.push(...collectDiskContextFiles(options.rootDir));
  }
  if (options.files !== undefined) {
    for (const f of options.files) {
      contextFiles.push({ path: normalizePosixPath(f.path), content: f.content });
    }
  }
  const repoContext = buildRepoDataContext(contextFiles);

  // 1. Assess CBOM assets grouped by file for co-located hybrid pairing detection.
  const cbomAssets = extractAssetsFromCbomInput(options.cbom);
  const byFile = new Map<string, DetectedCryptoAsset[]>();
  for (const asset of cbomAssets) {
    const p = normalizePosixPath(asset.sourcePath);
    const list = byFile.get(p) ?? [];
    list.push(asset);
    byFile.set(p, list);
  }

  const dedup = new Map<string, HndlAssetAssessment>();
  for (const asset of cbomAssets) {
    const p = normalizePosixPath(asset.sourcePath);
    const evaluated = assessSingleCbomAsset({
      asset,
      sameFileAssets: byFile.get(p) ?? [asset],
      fileContent: repoContext.fileContents.get(p),
      policy: resolvedPolicy,
      repoContext,
    });
    const dedupKey = `cbom\0${evaluated.sourcePath}\0${evaluated.lineNumber}\0${evaluated.assetType}\0${evaluated.algorithm}`;
    if (!dedup.has(dedupKey)) {
      dedup.set(dedupKey, evaluated);
    }
  }

  // 2. Assess TLS probes (tracking errored probes transparently; never count error as safe).
  const skippedProbes: HndlSkippedProbe[] = [];
  for (const rawProbe of options.tlsProbes ?? []) {
    const probe = normalizeTlsProbe(rawProbe);
    if (probe.error !== null || probe.tlsVersion === null || probe.cnsa2Verdict === 'error') {
      skippedProbes.push({
        hostname: probe.hostname,
        port: probe.port,
        error: sanitizeSingleLineAscii(probe.error ?? 'TLS handshake did not complete', 300),
      });
      continue;
    }
    const evaluated = assessSingleTlsProbe({
      probe,
      policy: resolvedPolicy,
      repoContext,
    });
    const dedupKey = `tls\0${evaluated.hostname ?? ''}\0${evaluated.port ?? 443}\0${evaluated.algorithm}`;
    if (!dedup.has(dedupKey)) {
      dedup.set(dedupKey, evaluated);
    }
  }

  const assessments = [...dedup.values()].sort(
    (a, b) =>
      b.urgencyScore - a.urgencyScore ||
      b.mosca.moscaMarginYears - a.mosca.moscaMarginYears ||
      TIER_RANK[a.tier] - TIER_RANK[b.tier] ||
      a.sourcePath.localeCompare(b.sourcePath) ||
      a.lineNumber - b.lineNumber ||
      a.algorithm.localeCompare(b.algorithm)
  );

  skippedProbes.sort((a, b) => a.hostname.localeCompare(b.hostname) || a.port - b.port);

  const waves = buildWaves(assessments);
  const summary = computeSummary(assessments, skippedProbes, resolvedPolicy);

  return {
    version: PANOPTES_HNDL_VERSION,
    generatedAt: now.toISOString(),
    policy: resolvedPolicy,
    repoContextSignals: repoContext.regulatedSignals,
    summary,
    waves,
    assessments,
    skippedProbes,
  };
}

// ---- Markdown Executive Roadmap Formatter ----

function escapeMdCell(value: string): string {
  return sanitizeSingleLineAscii(value, 240).replaceAll('|', '\\|');
}

function formatSignedYears(years: number): string {
  return `${years >= 0 ? '+' : ''}${years}y`;
}

/** Formats an `HndlAssessmentReport` as a pure-ASCII Markdown executive migration roadmap. */
export function formatHndlRoadmapMarkdown(report: HndlAssessmentReport): string {
  const { summary, policy, waves, assessments, skippedProbes } = report;
  const lines: string[] = [];

  lines.push('# Panoptes HNDL Post-Quantum Migration Roadmap');
  lines.push('');
  lines.push(
    `Generated: ${report.generatedAt} | Posture: \`${policy.posture}\` | Threat horizon Z: ${policy.threatHorizonYears}y | Mosca formula: \`X + Y > Z\``
  );
  lines.push('');
  lines.push('## Executive Summary');
  lines.push('');
  lines.push('| Metric | Count / Value |');
  lines.push('| --- | --- |');
  lines.push(`| Total cryptographic assets assessed | ${summary.totalAssets} |`);
  lines.push(`| Wave 0: Immediate HNDL (critical/broken) | ${summary.immediateHndl} |`);
  lines.push(`| Wave 1: Urgent Trust Roots & Horizon | ${summary.urgentMigration} |`);
  lines.push(`| Wave 2: Planned CNSA 2.0 Transition | ${summary.planTransition} |`);
  lines.push(
    `| Noise Suppressed: Ephemeral Classical | ${summary.noiseSuppressedCount} (${summary.noiseReductionPercent}% non-safe noise suppressed) |`
  );
  lines.push(`| Quantum-Safe / Hybrid Ready | ${summary.quantumSafe} |`);
  lines.push(`| Mosca Horizon Violations (X + Y >= Z) | ${summary.moscaViolations} |`);
  lines.push(`| HNDL Readiness Score | ${summary.hndlReadinessScore} / 100 |`);
  if (skippedProbes.length > 0) {
    lines.push(`| Skipped / Errored TLS Probes (not_run) | ${skippedProbes.length} |`);
  }
  lines.push('');

  for (const wave of waves) {
    lines.push(`## ${wave.label} (${wave.count})`);
    lines.push('');
    lines.push(wave.objective);
    lines.push('');
    if (wave.assessments.length === 0) {
      lines.push('No assets in this wave.');
      lines.push('');
      continue;
    }
    lines.push(
      '| Location | Algorithm | Data Class | Mosca (X+Y-Z) | Urgency | CNSA 2.0 Status | Action |'
    );
    lines.push('| --- | --- | --- | --- | --- | --- | --- |');
    for (const item of wave.assessments) {
      const moscaCol = `${item.mosca.shelfLifeYears}+${item.mosca.migrationLeadYears}-${item.mosca.threatHorizonYears} = ${formatSignedYears(item.mosca.moscaMarginYears)}`;
      lines.push(
        `| \`${escapeMdCell(item.location)}\` | \`${escapeMdCell(item.algorithm)}\` | \`${item.dataClassification}\` | ${moscaCol} | ${item.urgencyScore}/100 (${item.severity}) | \`${item.cnsa20Status}\` | ${escapeMdCell(item.recommendation)} |`
      );
    }
    lines.push('');
  }

  const safeAssets = assessments.filter((a) => a.tier === 'quantum_safe');
  if (safeAssets.length > 0) {
    lines.push(`## Quantum-Safe / Hybrid Verified (${safeAssets.length})`);
    lines.push('');
    lines.push('| Location | Algorithm | CNSA 2.0 Status | Target |');
    lines.push('| --- | --- | --- | --- |');
    for (const item of safeAssets) {
      lines.push(
        `| \`${escapeMdCell(item.location)}\` | \`${escapeMdCell(item.algorithm)}\` | \`${item.cnsa20Status}\` | ${escapeMdCell(item.cnsa20Target)} |`
      );
    }
    lines.push('');
  }

  if (skippedProbes.length > 0) {
    lines.push(`## Incomplete TLS Probes (${skippedProbes.length})`);
    lines.push('');
    lines.push(
      'The following TLS endpoints could not be probed and are NOT counted as quantum-safe:'
    );
    lines.push('');
    for (const probe of skippedProbes) {
      lines.push(
        `- \`${escapeMdCell(`${probe.hostname}:${probe.port}`)}\`: ${escapeMdCell(probe.error)}`
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

// ---- SARIF 2.1.0 Emitter ----

/**
 * Converts an `HndlAssessmentReport` into a valid SARIF 2.1.0 document compatible with
 * GitHub Code Scanning and Panoptes SARIF report intake (`inspectDocument`).
 *
 * Emits results ONLY for actionable tiers (`immediate_hndl`, `urgent_migration`, and
 * optionally `plan_transition`), suppressing `ephemeral_low_risk` and `quantum_safe`.
 */
export function hndlToSarif(
  report: HndlAssessmentReport,
  options: HndlSarifOptions = {}
): HndlSarifDocument {
  const includePlanTransition = options.includePlanTransition ?? true;
  const toolName = options.toolName ?? 'Panoptes HNDL';

  const actionable = report.assessments.filter((item) => {
    if (item.tier === 'immediate_hndl' || item.tier === 'urgent_migration') return true;
    if (item.tier === 'plan_transition') return includePlanTransition;
    return false;
  });

  const ruleIdsSet = new Set<string>();
  for (const item of actionable) {
    ruleIdsSet.add(item.ruleId);
  }
  const sortedRuleIds = [...ruleIdsSet].sort();
  const ruleIndexById = new Map<string, number>(sortedRuleIds.map((id, idx) => [id, idx]));

  const rules: HndlSarifRule[] = sortedRuleIds.map((id) => {
    const meta = RULE_METADATA[id] ?? {
      name: id,
      shortDescription: `Post-quantum HNDL urgency rule ${id}`,
      fullDescription: `Cryptographic asset matched HNDL rule ${id}.`,
      help: 'Migrate vulnerable cryptography to NIST FIPS 203/204/205 (CNSA 2.0) primitives.',
      cwe: 'CWE-327' as const,
      defaultLevel: 'warning' as const,
      defaultScore: '5.5',
    };
    return {
      id,
      name: meta.name,
      shortDescription: { text: meta.shortDescription },
      fullDescription: { text: meta.fullDescription },
      help: { text: meta.help },
      defaultConfiguration: { level: meta.defaultLevel },
      properties: {
        'security-severity': meta.defaultScore,
        tags: ['security', 'post-quantum', 'hndl', 'cnsa-2.0', 'nist-ir-8547', meta.cwe],
        cwe: meta.cwe,
        standards: ['CNSA-2.0', 'NIST-IR-8547', 'FIPS-203', 'FIPS-204', 'FIPS-205'],
      },
    };
  });

  const results: HndlSarifResult[] = actionable.map((item) => {
    const level = SARIF_LEVEL_BY_SEVERITY[item.severity];
    const score = SARIF_SCORE_BY_SEVERITY[item.severity];
    const fingerprint = createHash('sha256')
      .update(
        JSON.stringify([
          item.ruleId,
          item.sourcePath,
          item.lineNumber,
          item.algorithm,
          item.severity,
          item.tier,
          item.hostname ?? '',
        ]),
        'utf8'
      )
      .digest('hex');

    const messageText = sanitizeSingleLineAscii(
      `[${item.tier}] ${item.algorithm} (${item.dataClassification}; Mosca X=${item.mosca.shelfLifeYears}y + Y=${item.mosca.migrationLeadYears}y - Z=${item.mosca.threatHorizonYears}y = ${formatSignedYears(item.mosca.moscaMarginYears)}; urgency ${item.urgencyScore}/100): ${item.rationale} Remediation: ${item.recommendation}`,
      2_000
    );

    return {
      ruleId: item.ruleId,
      ruleIndex: ruleIndexById.get(item.ruleId) ?? 0,
      level,
      message: { text: messageText },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: item.sourcePath },
            region: { startLine: Math.max(1, item.lineNumber) },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint,
      },
      properties: {
        engine: 'panoptes_hndl',
        severity: item.severity,
        'security-severity': score,
        tier: item.tier,
        wave: item.wave,
        urgencyScore: item.urgencyScore,
        dataClassification: item.dataClassification,
        evidenceBasis: item.evidenceBasis,
        moscaShelfLifeYears: item.mosca.shelfLifeYears,
        moscaMigrationLeadYears: item.mosca.migrationLeadYears,
        moscaThreatHorizonYears: item.mosca.threatHorizonYears,
        moscaMarginYears: item.mosca.moscaMarginYears,
        algorithm: item.algorithm,
        role: item.role,
        quantumThreatVector: item.quantumThreatVector,
        hndlConfidentialityExposed: item.hndlConfidentialityExposed,
        cnsa20Status: item.cnsa20Status,
        cnsa20Target: item.cnsa20Target,
        cnsa20Deadline: item.cnsa20Deadline,
        cwe: item.cwe,
        standards: ['CNSA-2.0', 'NIST-IR-8547'],
        remediation: item.recommendation,
      },
    };
  });

  return {
    $schema: HNDL_SARIF_SCHEMA_URI,
    version: HNDL_SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            version: PANOPTES_HNDL_VERSION,
            informationUri: HNDL_TOOL_INFO_URI,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              engine: 'panoptes_hndl',
              posture: report.policy.posture,
              threatHorizonYears: report.policy.threatHorizonYears,
              totalAssets: report.summary.totalAssets,
              actionableCount: report.summary.actionableCount,
              immediateHndl: report.summary.immediateHndl,
              urgentMigration: report.summary.urgentMigration,
              planTransition: report.summary.planTransition,
              noiseSuppressedCount: report.summary.noiseSuppressedCount,
              quantumSafe: report.summary.quantumSafe,
              skippedTlsProbes: report.summary.skippedTlsProbes,
            },
          },
        ],
        results,
      },
    ],
  };
}
