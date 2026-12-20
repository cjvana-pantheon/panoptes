// Core types, check-class definitions, and typed validation errors for the
// Panoptes Surface-First Defensive Security Dogfooding & Coverage-Ledger
// Framework.
//
// Strictly defensive: tracks static surface discovery, risk-ordered review
// plans, dual-principal authorization verification, and honest coverage
// reporting. Never stores raw credentials or executes active exploits.

export const DOGFOOD_SCHEMA_VERSION = 1 as const;

export const ENGAGEMENT_MODES = ['internal-dogfood', 'authorized-design-review'] as const;
export type EngagementMode = (typeof ENGAGEMENT_MODES)[number];

export const ENGAGEMENT_ENVIRONMENTS = ['local', 'staging', 'production'] as const;
export type EngagementEnvironment = (typeof ENGAGEMENT_ENVIRONMENTS)[number];

export const SURFACE_KINDS = [
  'http',
  'ipc',
  'cli',
  'config-parser',
  'url-scheme',
  'update-channel',
  'db-policy',
  'background-job',
  'ai-mcp-tool',
  'dependency',
  'crypto-tls',
  'flow',
] as const;
export type SurfaceKind = (typeof SURFACE_KINDS)[number];

export const REACHABILITY_LEVELS = [
  'internet',
  'authenticated',
  'tenant-admin',
  'local-process',
  'ci-build',
] as const;
export type ReachabilityLevel = (typeof REACHABILITY_LEVELS)[number];

export const CHECK_STATUSES = ['open', 'pass', 'finding', 'blocked', 'na'] as const;
export type CheckStatus = (typeof CHECK_STATUSES)[number];

export const PRIORITIES = ['critical', 'high', 'medium', 'low'] as const;
export type Priority = (typeof PRIORITIES)[number];

export const FINDING_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type FindingSeverity = (typeof FINDING_SEVERITIES)[number];

export const FINDING_CONFIDENCES = ['confirmed', 'likely'] as const;
export type FindingConfidence = (typeof FINDING_CONFIDENCES)[number];

export const SCOPE_ENTRY_KINDS = ['host', 'host-port', 'path-prefix', 'cidr', 'glob'] as const;
export type ScopeEntryKind = (typeof SCOPE_ENTRY_KINDS)[number];

export const INPUT_LOCATIONS = [
  'path',
  'query',
  'header',
  'body',
  'arg',
  'env',
  'file',
  'sql',
  'tool-param',
] as const;
export type InputLocation = (typeof INPUT_LOCATIONS)[number];

export const EVIDENCE_KINDS = [
  'source-line',
  'unit-test',
  'rls-test',
  'scanner-output',
  'config-review',
  'design-note',
] as const;
export type EvidenceKind = (typeof EVIDENCE_KINDS)[number];

export const CHECK_CLASS_IDS = [
  'authn',
  'authz-object',
  'authz-role',
  'input-validation',
  'injection-sink',
  'ssrf-egress',
  'crypto-hndl',
  'supply-chain',
  'mcp-agent-surface',
  'proxy-parity',
  'secrets-hygiene',
  'update-integrity',
  'data-isolation',
  'rate-limiting',
  'audit-logging',
] as const;
export type CheckClassId = (typeof CHECK_CLASS_IDS)[number];

export type DualPrincipalDimension = 'tenant-or-identity' | 'role';

export interface CheckClassDefinition {
  readonly id: CheckClassId;
  readonly title: string;
  readonly description: string;
  readonly passCriteria: string;
  readonly cwe: string;
  readonly owasp: string;
  readonly requiresTwoPrincipals: boolean;
  readonly dualPrincipalDimension?: DualPrincipalDimension;
  readonly baseRiskWeight: number;
}

export const CHECK_CLASSES: Readonly<Record<CheckClassId, CheckClassDefinition>> = Object.freeze({
  authn: Object.freeze({
    id: 'authn',
    title: 'Authentication enforcement',
    description:
      'Verifies that non-public entry points enforce server-side session, JWT, or signed token verification before accessing protected logic.',
    passCriteria:
      'Cite auth middleware/verifier source lines and automated unit or integration test proof showing unauthenticated and invalid-credential requests fail closed.',
    cwe: 'CWE-287',
    owasp: 'A07:2021-Identification and Authentication Failures',
    requiresTwoPrincipals: false,
    baseRiskWeight: 42,
  }),
  'authz-object': Object.freeze({
    id: 'authz-object',
    title: 'Object-level authorization (IDOR / tenant boundary)',
    description:
      'Verifies that object identifiers, foreign keys, and database queries enforce caller ownership or tenant membership on every read and write.',
    passCriteria:
      'Verify with at least two registered principals across distinct tenants or identities via automated RLS/authorization tests and query review proving cross-tenant object access is denied.',
    cwe: 'CWE-639',
    owasp: 'A01:2021-Broken Access Control',
    requiresTwoPrincipals: true,
    dualPrincipalDimension: 'tenant-or-identity',
    baseRiskWeight: 45,
  }),
  'authz-role': Object.freeze({
    id: 'authz-role',
    title: 'Role and capability authorization',
    description:
      'Verifies that privileged actions, admin operations, and capability scopes enforce server-side role checks rather than client-supplied flags.',
    passCriteria:
      'Verify with at least two registered principals holding distinct roles via automated authorization tests and policy review proving lower-privilege roles are denied.',
    cwe: 'CWE-862',
    owasp: 'A01:2021-Broken Access Control',
    requiresTwoPrincipals: true,
    dualPrincipalDimension: 'role',
    baseRiskWeight: 44,
  }),
  'input-validation': Object.freeze({
    id: 'input-validation',
    title: 'Input schema, bounds, and path validation',
    description:
      'Verifies strict type, length, range, encoding, and path-traversal validation on untrusted inputs before domain processing.',
    passCriteria:
      'Cite strict schema/parser definitions (such as Zod strict objects or bounded parsers) and negative unit tests covering malformed, oversized, and traversal inputs.',
    cwe: 'CWE-20',
    owasp: 'A03:2021-Injection',
    requiresTwoPrincipals: false,
    baseRiskWeight: 32,
  }),
  'injection-sink': Object.freeze({
    id: 'injection-sink',
    title: 'Injection sink safety (SQL, command, template, HTML)',
    description:
      'Verifies parameterized queries, argv-only subprocess invocation, safe templating, and strict output encoding at dangerous sinks.',
    passCriteria:
      'Cite sink implementation lines showing parameterized SQL, shell:false argv arrays, or safe DOM/template APIs plus static scanner (OpenGrep) and unit test evidence.',
    cwe: 'CWE-89',
    owasp: 'A03:2021-Injection',
    requiresTwoPrincipals: false,
    baseRiskWeight: 40,
  }),
  'ssrf-egress': Object.freeze({
    id: 'ssrf-egress',
    title: 'Outbound egress and SSRF protection',
    description:
      'Verifies explicit host/scheme allowlists, disabled unsafe redirects, DNS resolution validation, and blocking of private/loopback/metadata IP ranges.',
    passCriteria:
      'Cite outbound fetch guard source lines and unit tests proving IP literals, private/link-local/metadata ranges, and redirect hops are blocked.',
    cwe: 'CWE-918',
    owasp: 'A10:2021-Server-Side Request Forgery',
    requiresTwoPrincipals: false,
    baseRiskWeight: 40,
  }),
  'crypto-hndl': Object.freeze({
    id: 'crypto-hndl',
    title: 'Cryptography, TLS, and PQC harvest-now-decrypt-later readiness',
    description:
      'Verifies modern authenticated encryption, TLS 1.3 posture, safe key lengths, constant-time secret comparison, and PQC/CNSA 2.0 crypto-agility inventory.',
    passCriteria:
      'Cite cryptographic configuration/source lines and Panoptes PQC scanner or unit test output confirming no weak ciphers, unverified TLS, or deprecated primitives.',
    cwe: 'CWE-327',
    owasp: 'A02:2021-Cryptographic Failures',
    requiresTwoPrincipals: false,
    baseRiskWeight: 34,
  }),
  'supply-chain': Object.freeze({
    id: 'supply-chain',
    title: 'Dependency, CI workflow, and artifact supply-chain integrity',
    description:
      'Verifies immutable SHA action pins, frozen lockfiles, permissive license hygiene, provenance attestations, and vulnerability-free dependency inventories.',
    passCriteria:
      'Cite lockfile/workflow review and Panoptes scanner (Trivy, OSV-Scanner, Zizmor, Actionlint) evidence showing pinned artifacts and no unaddressed critical CVEs.',
    cwe: 'CWE-829',
    owasp: 'A08:2021-Software and Data Integrity Failures',
    requiresTwoPrincipals: false,
    baseRiskWeight: 35,
  }),
  'mcp-agent-surface': Object.freeze({
    id: 'mcp-agent-surface',
    title: 'AI, LLM, and MCP tool boundary guardrails',
    description:
      'Verifies untrusted-data framing, least-privilege MCP tool scopes, human approval gates on write actions, and prompt-injection isolation.',
    passCriteria:
      'Cite MCP/agent tool definitions, untrusted framing wrappers, and automated guardrail tests proving write tools require explicit authorization and untrusted inputs cannot escalate agency.',
    cwe: 'CWE-284',
    owasp: 'LLM06:2025-Excessive Agency',
    requiresTwoPrincipals: false,
    baseRiskWeight: 40,
  }),
  'proxy-parity': Object.freeze({
    id: 'proxy-parity',
    title: 'Edge, reverse-proxy, header, and listener parity',
    description:
      'Verifies alignment between reverse-proxy/CDN policies (CSP, HSTS, CORS, Access auth, listener separation) and origin server enforcement.',
    passCriteria:
      'Cite proxy/header config and origin middleware source lines plus config-parity tests confirming security headers and listener boundaries match across environments.',
    cwe: 'CWE-436',
    owasp: 'A05:2021-Security Misconfiguration',
    requiresTwoPrincipals: false,
    baseRiskWeight: 33,
  }),
  'secrets-hygiene': Object.freeze({
    id: 'secrets-hygiene',
    title: 'Secrets handling, redaction, and least-privilege file modes',
    description:
      'Verifies zero hardcoded secrets, secret-file isolation (0400/0600), zero secret values in env/logs/reports, and automatic output redaction.',
    passCriteria:
      'Cite secret-loader/redaction source lines and Panoptes Gitleaks/Kingfisher plus file-mode test evidence confirming no raw secrets leak in code, env, or logs.',
    cwe: 'CWE-798',
    owasp: 'A02:2021-Cryptographic Failures',
    requiresTwoPrincipals: false,
    baseRiskWeight: 38,
  }),
  'update-integrity': Object.freeze({
    id: 'update-integrity',
    title: 'Software update channel signature and rollback integrity',
    description:
      'Verifies HTTPS transport, cryptographic signature or SHA-256 digest verification, anti-downgrade controls, and safe rollback on desktop/service updaters.',
    passCriteria:
      'Cite updater manifest/source lines and verification tests confirming every release payload is digest/signature-checked before installation and preserves rollback safety.',
    cwe: 'CWE-494',
    owasp: 'A08:2021-Software and Data Integrity Failures',
    requiresTwoPrincipals: false,
    baseRiskWeight: 39,
  }),
  'data-isolation': Object.freeze({
    id: 'data-isolation',
    title: 'Tenant data isolation, redaction, and response projection',
    description:
      'Verifies row-level security, explicit response column projection, cache key tenant partitioning, and sensitive field omission on shared/public views.',
    passCriteria:
      'Cite RLS policy / serializer source lines and automated projection/RLS tests proving hidden fields, soft-deleted rows, and foreign-tenant records are never returned.',
    cwe: 'CWE-200',
    owasp: 'A01:2021-Broken Access Control',
    requiresTwoPrincipals: false,
    baseRiskWeight: 37,
  }),
  'rate-limiting': Object.freeze({
    id: 'rate-limiting',
    title: 'Rate limiting, quotas, and resource bounds',
    description:
      'Verifies request rate caps, body/file size limits, pagination bounds, and timeout ceilings on internet-exposed or expensive operations.',
    passCriteria:
      'Cite limiter/cap middleware configuration and automated tests confirming burst/oversize inputs are bounded and return explicit rejection responses.',
    cwe: 'CWE-770',
    owasp: 'API4:2023-Unrestricted Resource Consumption',
    requiresTwoPrincipals: false,
    baseRiskWeight: 28,
  }),
  'audit-logging': Object.freeze({
    id: 'audit-logging',
    title: 'Security audit logging and denial visibility',
    description:
      'Verifies immutable audit events on state changes and authorization failures with actor/target attribution and zero raw secret logging.',
    passCriteria:
      'Cite audit logging hooks and automated tests confirming both successful writes and denied attempts emit structured, secret-free audit records.',
    cwe: 'CWE-778',
    owasp: 'A09:2021-Security Logging and Monitoring Failures',
    requiresTwoPrincipals: false,
    baseRiskWeight: 25,
  }),
});

export const CHECK_CLASS_LIST: readonly CheckClassDefinition[] = Object.freeze(
  CHECK_CLASS_IDS.map((id) => CHECK_CLASSES[id])
);

export interface ScopeEntry {
  id: string;
  kind: ScopeEntryKind;
  pattern: string;
  addedAt: string;
  note?: string;
}

export interface ScopeRefusal {
  timestamp: string;
  source: string;
  target: string;
  reason: string;
  count: number;
}

export interface DogfoodPrincipal {
  name: string;
  role: string;
  tenant: string;
  description: string;
  registeredAt: string;
}

export interface SurfaceInput {
  name: string;
  location: InputLocation;
  required?: boolean;
  schemaType?: string;
}

export interface SurfaceEntry {
  id: string;
  kind: SurfaceKind;
  identifier: string;
  source: string;
  filePath?: string;
  line?: number;
  method?: string;
  path?: string;
  host?: string;
  port?: number;
  reach: ReachabilityLevel;
  authDeclared: boolean;
  securitySchemes?: string[];
  inputs: SurfaceInput[];
  hasTenantParams: boolean;
  tags: string[];
  description?: string;
  discoveredAt: string;
}

export interface CheckRecord {
  id: string;
  surfaceId: string;
  checkClass: CheckClassId;
  riskScore: number;
  priority: Priority;
  rationale: string;
  status: CheckStatus;
  note?: string;
  unblockReason?: string;
  verifiedPrincipals: string[];
  evidenceIds: string[];
  findingIds: string[];
  writeAction: boolean;
  updatedAt: string;
}

export interface EvidenceItem {
  id: string;
  kind: EvidenceKind;
  title: string;
  summary: string;
  filePath?: string;
  line?: number;
  command?: string;
  digestSha256: string;
  recordedAt: string;
}

export interface DogfoodFinding {
  id: string;
  surfaceId: string;
  checkClass: CheckClassId;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  rechecked: boolean;
  recheckedAt?: string;
  recheckNote?: string;
  title: string;
  verificationSummary: string;
  remediation: string;
  evidenceIds: string[];
  filePath?: string;
  line?: number;
  cwe: string;
  owasp: string;
  recordedAt: string;
}

export interface DogfoodEngagement {
  schemaVersion: typeof DOGFOOD_SCHEMA_VERSION;
  id: string;
  name: string;
  repository?: string;
  workspace?: string;
  branch?: string;
  commitSha?: string;
  mode: EngagementMode;
  environment: EngagementEnvironment;
  writeGuardAcknowledged: boolean;
  createdAt: string;
  updatedAt: string;
  scope: ScopeEntry[];
  scopeRefusals: ScopeRefusal[];
  principals: DogfoodPrincipal[];
  surfaces: SurfaceEntry[];
  checks: CheckRecord[];
  evidence: EvidenceItem[];
  findings: DogfoodFinding[];
}

export type DogfoodErrorCode =
  | 'INVALID_INPUT'
  | 'INVALID_SCOPE'
  | 'SECRET_LEAK_BLOCKED'
  | 'CREDENTIAL_FIELD_REJECTED'
  | 'DUPLICATE_PRINCIPAL'
  | 'UNKNOWN_PRINCIPAL'
  | 'DUAL_PRINCIPAL_REQUIRED'
  | 'DUAL_PRINCIPAL_TENANT_REQUIRED'
  | 'DUAL_PRINCIPAL_ROLE_REQUIRED'
  | 'PASS_NOTE_REQUIRED'
  | 'BLOCKED_REASON_REQUIRED'
  | 'FINDING_REQUIRED'
  | 'UNKNOWN_SURFACE'
  | 'UNKNOWN_CHECK'
  | 'UNKNOWN_EVIDENCE'
  | 'UNKNOWN_FINDING'
  | 'WRITE_GUARD_REQUIRED'
  | 'STORAGE_ERROR'
  | 'ENGAGEMENT_EXISTS'
  | 'ENGAGEMENT_NOT_FOUND'
  | 'SYMLINK_REFUSED'
  | 'FILE_TOO_LARGE';

export class DogfoodValidationError extends Error {
  readonly code: DogfoodErrorCode;
  readonly details?: Record<string, unknown>;

  constructor(code: DogfoodErrorCode, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'DogfoodValidationError';
    this.code = code;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

export function isEngagementMode(value: unknown): value is EngagementMode {
  return typeof value === 'string' && (ENGAGEMENT_MODES as readonly string[]).includes(value);
}

export function isEngagementEnvironment(value: unknown): value is EngagementEnvironment {
  return (
    typeof value === 'string' && (ENGAGEMENT_ENVIRONMENTS as readonly string[]).includes(value)
  );
}

export function isSurfaceKind(value: unknown): value is SurfaceKind {
  return typeof value === 'string' && (SURFACE_KINDS as readonly string[]).includes(value);
}

export function isReachabilityLevel(value: unknown): value is ReachabilityLevel {
  return typeof value === 'string' && (REACHABILITY_LEVELS as readonly string[]).includes(value);
}

export function isCheckStatus(value: unknown): value is CheckStatus {
  return typeof value === 'string' && (CHECK_STATUSES as readonly string[]).includes(value);
}

export function isCheckClassId(value: unknown): value is CheckClassId {
  return typeof value === 'string' && (CHECK_CLASS_IDS as readonly string[]).includes(value);
}

export function isFindingSeverity(value: unknown): value is FindingSeverity {
  return typeof value === 'string' && (FINDING_SEVERITIES as readonly string[]).includes(value);
}

export function isFindingConfidence(value: unknown): value is FindingConfidence {
  return typeof value === 'string' && (FINDING_CONFIDENCES as readonly string[]).includes(value);
}

export function isScopeEntryKind(value: unknown): value is ScopeEntryKind {
  return typeof value === 'string' && (SCOPE_ENTRY_KINDS as readonly string[]).includes(value);
}

export function isEvidenceKind(value: unknown): value is EvidenceKind {
  return typeof value === 'string' && (EVIDENCE_KINDS as readonly string[]).includes(value);
}

export function isInputLocation(value: unknown): value is InputLocation {
  return typeof value === 'string' && (INPUT_LOCATIONS as readonly string[]).includes(value);
}
