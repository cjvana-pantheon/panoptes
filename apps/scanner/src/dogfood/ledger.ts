// Anti-handwaving coverage ledger, secret/credential leak guard, and atomic
// symlink-safe state storage (.panoptes-dogfood/engagement.json).
//
// Enforces structural verification gates:
// - `pass` requires a concrete note (>= 10 chars).
// - `blocked` requires an explicit unblockReason.
// - `authz-object` and `authz-role` HARD-FAIL on `pass` without >= 2 distinct
//   registered principals (distinct tenants for authz-object; distinct roles
//   for authz-role).
// - `finding` requires surfaceId, checkClass, severity, title,
//   verificationSummary, remediation, and valid evidenceIds.
// - Real credential/token/cookie patterns are refused across all fields.

import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { computeCheckRiskScore, checkRecordId, sortChecksDeterministically } from './planner.js';
import { normalizeRepoRelativePath } from './scope.js';
import { MAX_IMPORT_BYTES, MAX_JSONL_LINES, readRegularFileSafe } from './surface.js';
import {
  CHECK_CLASSES,
  DOGFOOD_SCHEMA_VERSION,
  DogfoodValidationError,
  type CheckClassId,
  type CheckRecord,
  type CheckStatus,
  type DogfoodEngagement,
  type DogfoodFinding,
  type DogfoodPrincipal,
  type EngagementEnvironment,
  type EngagementMode,
  type EvidenceItem,
  type EvidenceKind,
  type FindingConfidence,
  type FindingSeverity,
  assertNoSecretLeak,
  detectSecretLeakLabels,
  isCheckClassId,
  isCheckStatus,
  isEngagementEnvironment,
  isEngagementMode,
  isEvidenceKind,
  isFindingConfidence,
  isFindingSeverity,
  redactSecretText,
  sanitizeRefusalText,
} from './types.js';

export { assertNoSecretLeak, detectSecretLeakLabels, redactSecretText, sanitizeRefusalText };

export const DOGFOOD_DIR_NAME = '.panoptes-dogfood';
export const DOGFOOD_STATE_FILE = 'engagement.json';
export const DOGFOOD_LOCK_FILE = 'engagement.lock';
export const DOGFOOD_GITIGNORE_FILE = '.gitignore';
export const MAX_STATE_BYTES = 16 * 1024 * 1024;
export const MIN_PASS_NOTE_LENGTH = 10;
export const MIN_BLOCKED_REASON_LENGTH = 5;

const DEFAULT_LOCK_TIMEOUT_MS = 5_000;
const DEFAULT_LOCK_STALE_MS = 30_000;
const LOCK_RETRY_DELAY_MS = 20;
const LOCK_SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));
const ACTIVE_PROCESS_LOCKS = new Set<string>();

const POSIX = process.platform !== 'win32';

const FORBIDDEN_PRINCIPAL_KEYS = new Set([
  'password',
  'passwd',
  'passphrase',
  'secret',
  'secrets',
  'token',
  'tokens',
  'accesstoken',
  'access_token',
  'refreshtoken',
  'refresh_token',
  'idtoken',
  'id_token',
  'cookie',
  'cookies',
  'session',
  'sessionid',
  'session_id',
  'sessioncookie',
  'session_cookie',
  'apikey',
  'api_key',
  'jwt',
  'bearer',
  'authorization',
  'authheader',
  'auth_header',
  'privatekey',
  'private_key',
  'credential',
  'credentials',
]);

export interface CreateEngagementInput {
  id?: string;
  name: string;
  mode?: EngagementMode;
  environment?: EngagementEnvironment;
  repository?: string;
  workspace?: string;
  branch?: string;
  commitSha?: string;
  writeGuardAcknowledged?: boolean;
  now?: string;
}

export function createEngagement(input: CreateEngagementInput): DogfoodEngagement {
  const name = input.name.trim();
  if (name.length === 0 || name.length > 200) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      'Engagement name must be between 1 and 200 characters.'
    );
  }
  assertNoSecretLeak(name, 'name');

  const mode: EngagementMode = input.mode ?? 'internal-dogfood';
  if (!isEngagementMode(mode)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid engagement mode '${String(mode)}'. Expected internal-dogfood or authorized-design-review.`
    );
  }

  const environment: EngagementEnvironment = input.environment ?? 'local';
  if (!isEngagementEnvironment(environment)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid environment '${String(environment)}'. Expected local, staging, or production.`
    );
  }

  const now = input.now ?? new Date().toISOString();
  let id: string;
  if (input.id !== undefined && input.id.trim().length > 0) {
    const customId = input.id.trim();
    assertNoSecretLeak(customId, 'engagement.id');
    if (!/^[A-Za-z0-9._-]{3,80}$/.test(customId)) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        'Engagement id must be 3-80 characters of [A-Za-z0-9._-].'
      );
    }
    id = customId;
  } else {
    id = `eng_${createHash('sha256')
      .update(`${name}:${now}:${randomBytes(8).toString('hex')}`)
      .digest('hex')
      .slice(0, 12)}`;
  }

  const engagement: DogfoodEngagement = {
    schemaVersion: DOGFOOD_SCHEMA_VERSION,
    id,
    name,
    mode,
    environment,
    writeGuardAcknowledged: input.writeGuardAcknowledged === true,
    createdAt: now,
    updatedAt: now,
    scope: [],
    scopeRefusals: [],
    principals: [],
    surfaces: [],
    checks: [],
    evidence: [],
    findings: [],
  };

  if (input.repository !== undefined && input.repository.trim().length > 0) {
    assertNoSecretLeak(input.repository, 'repository');
    engagement.repository = input.repository.trim();
  }
  if (input.workspace !== undefined && input.workspace.trim().length > 0) {
    assertNoSecretLeak(input.workspace, 'workspace');
    engagement.workspace = input.workspace.trim();
  }
  if (input.branch !== undefined && input.branch.trim().length > 0) {
    assertNoSecretLeak(input.branch, 'branch');
    engagement.branch = input.branch.trim();
  }
  if (input.commitSha !== undefined && input.commitSha.trim().length > 0) {
    const sha = input.commitSha.trim().toLowerCase();
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(sha)) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        'commitSha must be a 40-character or 64-character hex commit hash.'
      );
    }
    engagement.commitSha = sha;
  }

  return engagement;
}

export interface AddPrincipalInput {
  name: string;
  role: string;
  tenant: string;
  description: string;
  now?: string;
  [extraKey: string]: unknown;
}

/**
 * Registers test principal metadata ONLY (name, role, tenant, description).
 * Explicitly rejects any credential-like fields or secret values.
 */
export function addPrincipal(
  engagement: DogfoodEngagement,
  input: AddPrincipalInput
): DogfoodPrincipal {
  const allowedKeys = new Set(['name', 'role', 'tenant', 'description', 'now']);
  for (const key of Object.keys(input)) {
    const lowerKey = key.toLowerCase();
    if (
      FORBIDDEN_PRINCIPAL_KEYS.has(lowerKey) ||
      /(?:pass|secret|token|cookie|credential|bearer|jwt|apikey|api_key|private_?key|session)/i.test(
        lowerKey
      )
    ) {
      throw new DogfoodValidationError(
        'CREDENTIAL_FIELD_REJECTED',
        `Principal registration stores metadata ONLY and refuses credential field '${key}'. Never store passwords, tokens, or cookies in dogfood state.`,
        { rejectedField: key }
      );
    }
    if (!allowedKeys.has(key)) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        `Unexpected field '${key}' on principal metadata. Allowed fields: name, role, tenant, description.`
      );
    }
  }

  const name = typeof input.name === 'string' ? input.name.trim() : '';
  const role = typeof input.role === 'string' ? input.role.trim() : '';
  const tenant = typeof input.tenant === 'string' ? input.tenant.trim() : '';
  const description = typeof input.description === 'string' ? input.description.trim() : '';

  if (name.length === 0 || !/^[A-Za-z0-9._@-]{1,80}$/.test(name)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      'Principal name must be 1-80 characters of [A-Za-z0-9._@-].'
    );
  }
  if (role.length === 0 || role.length > 80) {
    throw new DogfoodValidationError('INVALID_INPUT', 'Principal role must be 1-80 characters.');
  }
  if (tenant.length === 0 || tenant.length > 80) {
    throw new DogfoodValidationError('INVALID_INPUT', 'Principal tenant must be 1-80 characters.');
  }
  if (description.length === 0 || description.length > 400) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      'Principal description must be 1-400 characters.'
    );
  }

  assertNoSecretLeak(name, 'principal.name');
  assertNoSecretLeak(role, 'principal.role');
  assertNoSecretLeak(tenant, 'principal.tenant');
  assertNoSecretLeak(description, 'principal.description');

  const duplicate = engagement.principals.find((p) => p.name.toLowerCase() === name.toLowerCase());
  if (duplicate !== undefined) {
    throw new DogfoodValidationError(
      'DUPLICATE_PRINCIPAL',
      `Principal '${name}' is already registered.`
    );
  }

  const now = typeof input.now === 'string' ? input.now : new Date().toISOString();
  const principal: DogfoodPrincipal = {
    name,
    role,
    tenant,
    description,
    registeredAt: now,
  };
  engagement.principals.push(principal);
  engagement.principals.sort((a, b) => a.name.localeCompare(b.name));
  engagement.updatedAt = now;
  return principal;
}

export interface AddEvidenceInput {
  id?: string;
  kind: EvidenceKind;
  title: string;
  summary: string;
  filePath?: string;
  line?: number;
  command?: string;
  now?: string;
}

export function addEvidence(engagement: DogfoodEngagement, input: AddEvidenceInput): EvidenceItem {
  if (!isEvidenceKind(input.kind)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid evidence kind '${String(input.kind)}'.`
    );
  }
  const title = input.title.trim();
  const summary = input.summary.trim();
  if (title.length === 0 || title.length > 200) {
    throw new DogfoodValidationError('INVALID_INPUT', 'Evidence title must be 1-200 characters.');
  }
  if (summary.length === 0 || summary.length > 4000) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      'Evidence summary must be 1-4000 characters.'
    );
  }
  assertNoSecretLeak(title, 'evidence.title');
  assertNoSecretLeak(summary, 'evidence.summary');
  if (input.id !== undefined) {
    assertNoSecretLeak(input.id, 'evidence.id');
  }
  if (input.filePath !== undefined) {
    assertNoSecretLeak(input.filePath, 'evidence.filePath');
  }
  if (input.command !== undefined) {
    assertNoSecretLeak(input.command, 'evidence.command');
  }

  let filePath: string | undefined;
  if (input.filePath !== undefined && input.filePath.trim().length > 0) {
    const norm = normalizeRepoRelativePath(input.filePath);
    if (norm === null) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        `Invalid repo-relative filePath: ${input.filePath}`
      );
    }
    filePath = norm;
  }

  if (input.line !== undefined && (!Number.isInteger(input.line) || input.line < 1)) {
    throw new DogfoodValidationError('INVALID_INPUT', 'Evidence line must be a positive integer.');
  }

  const now = input.now ?? new Date().toISOString();
  const digestSha256 = createHash('sha256')
    .update(
      JSON.stringify({
        kind: input.kind,
        title,
        summary,
        filePath: filePath ?? null,
        line: input.line ?? null,
        command: input.command?.trim() ?? null,
      }),
      'utf8'
    )
    .digest('hex');

  let id = input.id?.trim() ?? `ev_${digestSha256.slice(0, 12)}`;
  if (!/^[A-Za-z0-9._-]{3,80}$/.test(id)) {
    throw new DogfoodValidationError('INVALID_INPUT', `Invalid evidence id '${id}'.`);
  }
  if (engagement.evidence.some((e) => e.id === id)) {
    id = `ev_${createHash('sha256').update(`${digestSha256}:${now}:${engagement.evidence.length}`).digest('hex').slice(0, 12)}`;
  }

  const item: EvidenceItem = {
    id,
    kind: input.kind,
    title,
    summary,
    digestSha256,
    recordedAt: now,
  };
  if (filePath !== undefined) item.filePath = filePath;
  if (input.line !== undefined) item.line = input.line;
  if (input.command !== undefined && input.command.trim().length > 0) {
    item.command = input.command.trim();
  }
  engagement.evidence.push(item);
  engagement.updatedAt = now;
  return item;
}

export interface RecordCheckInput {
  checkId?: string;
  surfaceId?: string;
  checkClass?: CheckClassId;
  status: CheckStatus;
  note?: string;
  unblockReason?: string;
  verifiedPrincipals?: string[];
  evidenceIds?: string[];
  findingIds?: string[];
  writeAction?: boolean;
  now?: string;
}

function resolveVerifiedPrincipals(
  engagement: DogfoodEngagement,
  rawNames: readonly string[] | undefined
): DogfoodPrincipal[] {
  if (!rawNames || rawNames.length === 0) return [];
  const byLower = new Map(engagement.principals.map((p) => [p.name.toLowerCase(), p]));
  const seen = new Set<string>();
  const resolved: DogfoodPrincipal[] = [];
  for (const raw of rawNames) {
    const trimmed = raw.trim();
    if (trimmed.length === 0) continue;
    assertNoSecretLeak(trimmed, 'verifiedPrincipals');
    const principal = byLower.get(trimmed.toLowerCase());
    if (principal === undefined) {
      throw new DogfoodValidationError(
        'UNKNOWN_PRINCIPAL',
        `Principal '${trimmed}' is not registered in this engagement. Register principals with 'principal add' first.`
      );
    }
    if (!seen.has(principal.name)) {
      seen.add(principal.name);
      resolved.push(principal);
    }
  }
  return resolved;
}

/**
 * Records or updates a check outcome in the anti-handwaving coverage ledger.
 */
export function recordCheckOutcome(
  engagement: DogfoodEngagement,
  input: RecordCheckInput
): CheckRecord {
  if (!isCheckStatus(input.status)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid check status '${String(input.status)}'. Expected open, pass, finding, blocked, or na.`
    );
  }

  const targetId =
    input.checkId !== undefined && input.checkId.trim().length > 0
      ? input.checkId.trim()
      : input.surfaceId !== undefined && input.checkClass !== undefined
        ? checkRecordId(input.surfaceId.trim(), input.checkClass)
        : '';

  const check = engagement.checks.find((c) => c.id === targetId);
  if (check === undefined) {
    throw new DogfoodValidationError(
      'UNKNOWN_CHECK',
      `Check '${targetId || '(missing)'}' does not exist in the review plan. Run 'plan' first.`
    );
  }

  const writeAction = input.writeAction === true || check.writeAction;
  if (writeAction && engagement.environment !== 'local' && !engagement.writeGuardAcknowledged) {
    throw new DogfoodValidationError(
      'WRITE_GUARD_REQUIRED',
      `Recording non-read-only test plan items in '${engagement.environment}' requires writeGuardAcknowledged=true on the engagement.`
    );
  }

  const note = input.note?.trim();
  const unblockReason = input.unblockReason?.trim();
  assertNoSecretLeak(note, 'check.note');
  assertNoSecretLeak(unblockReason, 'check.unblockReason');

  // Validate referenced evidence IDs
  const evidenceIds = [
    ...new Set([...(input.evidenceIds ?? [])].map((e) => e.trim()).filter(Boolean)),
  ];
  const knownEvidence = new Set(engagement.evidence.map((e) => e.id));
  for (const evId of evidenceIds) {
    if (!knownEvidence.has(evId)) {
      throw new DogfoodValidationError(
        'UNKNOWN_EVIDENCE',
        `Evidence ID '${evId}' is not recorded in this engagement.`
      );
    }
  }

  // Validate referenced finding IDs
  const findingIds = [
    ...new Set([...(input.findingIds ?? [])].map((f) => f.trim()).filter(Boolean)),
  ];
  const knownFindings = new Set(engagement.findings.map((f) => f.id));
  for (const fId of findingIds) {
    if (!knownFindings.has(fId)) {
      throw new DogfoodValidationError(
        'UNKNOWN_FINDING',
        `Finding ID '${fId}' is not recorded in this engagement.`
      );
    }
  }

  const principals = resolveVerifiedPrincipals(engagement, input.verifiedPrincipals);
  const classDef = CHECK_CLASSES[check.checkClass];

  if (input.status === 'pass') {
    if (note === undefined || note.length < MIN_PASS_NOTE_LENGTH) {
      throw new DogfoodValidationError(
        'PASS_NOTE_REQUIRED',
        `Closing check '${check.id}' as 'pass' requires a concrete note of at least ${MIN_PASS_NOTE_LENGTH} characters citing source lines, tests, or scanner output.`
      );
    }
    if (classDef.requiresTwoPrincipals) {
      if (principals.length < 2) {
        throw new DogfoodValidationError(
          'DUAL_PRINCIPAL_REQUIRED',
          `Closing '${check.checkClass}' as 'pass' requires verification across at least 2 distinct registered principals (got ${principals.length}).`,
          { checkId: check.id, checkClass: check.checkClass, count: principals.length }
        );
      }
      if (classDef.dualPrincipalDimension === 'tenant-or-identity') {
        const distinctTenants = new Set(principals.map((p) => p.tenant.toLowerCase()));
        if (distinctTenants.size < 2) {
          throw new DogfoodValidationError(
            'DUAL_PRINCIPAL_TENANT_REQUIRED',
            `Closing 'authz-object' as 'pass' requires at least 2 registered principals spanning distinct tenants/identities (distinct 'tenant' values).`,
            { checkId: check.id, tenants: [...distinctTenants] }
          );
        }
      } else if (classDef.dualPrincipalDimension === 'role') {
        const distinctRoles = new Set(principals.map((p) => p.role.toLowerCase()));
        if (distinctRoles.size < 2) {
          throw new DogfoodValidationError(
            'DUAL_PRINCIPAL_ROLE_REQUIRED',
            `Closing 'authz-role' as 'pass' requires at least 2 registered principals spanning distinct roles.`,
            { checkId: check.id, roles: [...distinctRoles] }
          );
        }
      }
    }
  } else if (input.status === 'blocked') {
    if (unblockReason === undefined || unblockReason.length < MIN_BLOCKED_REASON_LENGTH) {
      throw new DogfoodValidationError(
        'BLOCKED_REASON_REQUIRED',
        `Closing check '${check.id}' as 'blocked' requires a non-empty unblockReason (>= ${MIN_BLOCKED_REASON_LENGTH} characters) explaining what is missing.`
      );
    }
  } else if (input.status === 'na') {
    if (note === undefined || note.length < MIN_PASS_NOTE_LENGTH) {
      throw new DogfoodValidationError(
        'PASS_NOTE_REQUIRED',
        `Marking check '${check.id}' as 'na' requires a concrete justification note of at least ${MIN_PASS_NOTE_LENGTH} characters.`
      );
    }
  } else if (input.status === 'finding') {
    const mergedFindings = [...new Set([...check.findingIds, ...findingIds])];
    if (mergedFindings.length === 0) {
      throw new DogfoodValidationError(
        'FINDING_REQUIRED',
        `Setting check '${check.id}' to 'finding' requires at least one recorded finding ID (use 'finding add' first).`
      );
    }
    check.findingIds = mergedFindings;
  }

  const now = input.now ?? new Date().toISOString();
  check.status = input.status;
  check.writeAction = writeAction;
  check.updatedAt = now;
  if (note !== undefined && note.length > 0) {
    check.note = note;
  } else if (input.status === 'open') {
    delete check.note;
  }
  if (unblockReason !== undefined && unblockReason.length > 0) {
    check.unblockReason = unblockReason;
  } else if (input.status !== 'blocked') {
    delete check.unblockReason;
  }
  if (principals.length > 0) {
    check.verifiedPrincipals = principals.map((p) => p.name);
  } else if (input.status === 'open') {
    check.verifiedPrincipals = [];
  }
  if (evidenceIds.length > 0) {
    check.evidenceIds = [...new Set([...check.evidenceIds, ...evidenceIds])];
  }
  if (findingIds.length > 0) {
    check.findingIds = [...new Set([...check.findingIds, ...findingIds])];
  }
  engagement.updatedAt = now;
  return check;
}

export interface AddFindingInput {
  id?: string;
  surfaceId: string;
  checkClass: CheckClassId;
  severity: FindingSeverity;
  confidence?: FindingConfidence;
  rechecked?: boolean;
  recheckNote?: string;
  title: string;
  verificationSummary: string;
  remediation: string;
  evidenceIds: string[];
  filePath?: string;
  line?: number;
  now?: string;
}

export function addFinding(engagement: DogfoodEngagement, input: AddFindingInput): DogfoodFinding {
  const surface = engagement.surfaces.find((s) => s.id === input.surfaceId.trim());
  if (surface === undefined) {
    throw new DogfoodValidationError(
      'UNKNOWN_SURFACE',
      `Surface '${input.surfaceId}' does not exist in this engagement.`
    );
  }
  if (!isCheckClassId(input.checkClass)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid checkClass '${String(input.checkClass)}'.`
    );
  }
  if (!isFindingSeverity(input.severity)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid finding severity '${String(input.severity)}'.`
    );
  }
  const confidence: FindingConfidence =
    input.confidence ?? (input.rechecked === true ? 'confirmed' : 'likely');
  if (!isFindingConfidence(confidence)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid finding confidence '${String(confidence)}'.`
    );
  }

  const title = input.title.trim();
  const verificationSummary = input.verificationSummary.trim();
  const remediation = input.remediation.trim();
  if (title.length === 0 || title.length > 240) {
    throw new DogfoodValidationError('INVALID_INPUT', 'Finding title must be 1-240 characters.');
  }
  if (verificationSummary.length < MIN_PASS_NOTE_LENGTH || verificationSummary.length > 4000) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Finding verificationSummary must be ${MIN_PASS_NOTE_LENGTH}-4000 characters.`
    );
  }
  if (remediation.length < MIN_PASS_NOTE_LENGTH || remediation.length > 4000) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Finding remediation must be ${MIN_PASS_NOTE_LENGTH}-4000 characters.`
    );
  }
  if (!Array.isArray(input.evidenceIds) || input.evidenceIds.length === 0) {
    throw new DogfoodValidationError(
      'UNKNOWN_EVIDENCE',
      'Recording a finding requires at least one recorded evidenceId.'
    );
  }
  const evidenceIds = [...new Set(input.evidenceIds.map((e) => e.trim()).filter(Boolean))];
  if (evidenceIds.length === 0) {
    throw new DogfoodValidationError(
      'UNKNOWN_EVIDENCE',
      'Recording a finding requires at least one non-empty evidenceId.'
    );
  }
  const knownEvidence = new Set(engagement.evidence.map((e) => e.id));
  for (const evId of evidenceIds) {
    if (!knownEvidence.has(evId)) {
      throw new DogfoodValidationError(
        'UNKNOWN_EVIDENCE',
        `Evidence ID '${evId}' is not recorded in this engagement.`
      );
    }
  }

  assertNoSecretLeak(title, 'finding.title');
  assertNoSecretLeak(verificationSummary, 'finding.verificationSummary');
  assertNoSecretLeak(remediation, 'finding.remediation');
  if (input.id !== undefined) {
    assertNoSecretLeak(input.id, 'finding.id');
  }
  if (input.filePath !== undefined) {
    assertNoSecretLeak(input.filePath, 'finding.filePath');
  }
  if (input.recheckNote !== undefined) {
    assertNoSecretLeak(input.recheckNote, 'finding.recheckNote');
  }

  let filePath = surface.filePath;
  if (input.filePath !== undefined && input.filePath.trim().length > 0) {
    const norm = normalizeRepoRelativePath(input.filePath);
    if (norm === null) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        `Invalid repo-relative filePath: ${input.filePath}`
      );
    }
    filePath = norm;
  }

  const line = input.line ?? surface.line;
  if (line !== undefined && (!Number.isInteger(line) || line < 1)) {
    throw new DogfoodValidationError('INVALID_INPUT', 'Finding line must be a positive integer.');
  }

  const now = input.now ?? new Date().toISOString();
  const classDef = CHECK_CLASSES[input.checkClass];
  const digest = createHash('sha256')
    .update(
      JSON.stringify([surface.id, input.checkClass, title, filePath ?? '', line ?? 0]),
      'utf8'
    )
    .digest('hex');

  let id = input.id?.trim() ?? `find_${digest.slice(0, 12)}`;
  if (!/^[A-Za-z0-9._-]{3,80}$/.test(id)) {
    throw new DogfoodValidationError('INVALID_INPUT', `Invalid finding id '${id}'.`);
  }
  if (engagement.findings.some((f) => f.id === id)) {
    id = `find_${createHash('sha256').update(`${digest}:${now}:${engagement.findings.length}`).digest('hex').slice(0, 12)}`;
  }

  const finding: DogfoodFinding = {
    id,
    surfaceId: surface.id,
    checkClass: input.checkClass,
    severity: input.severity,
    confidence,
    rechecked: input.rechecked === true,
    title,
    verificationSummary,
    remediation,
    evidenceIds,
    cwe: classDef.cwe,
    owasp: classDef.owasp,
    recordedAt: now,
  };
  if (input.rechecked === true) {
    finding.recheckedAt = now;
  }
  if (input.recheckNote !== undefined && input.recheckNote.trim().length > 0) {
    finding.recheckNote = input.recheckNote.trim();
  }
  if (filePath !== undefined) finding.filePath = filePath;
  if (line !== undefined) finding.line = line;

  engagement.findings.push(finding);

  // Sync or create the corresponding check record and transition it to 'finding'.
  const cid = checkRecordId(surface.id, input.checkClass);
  let check = engagement.checks.find((c) => c.id === cid);
  if (check === undefined) {
    const scored = computeCheckRiskScore(surface, input.checkClass);
    check = {
      id: cid,
      surfaceId: surface.id,
      checkClass: input.checkClass,
      riskScore: scored.riskScore,
      priority: scored.priority,
      rationale: scored.rationale,
      status: 'finding',
      note: verificationSummary,
      verifiedPrincipals: [],
      evidenceIds: [...evidenceIds],
      findingIds: [finding.id],
      writeAction: false,
      updatedAt: now,
    };
    engagement.checks = sortChecksDeterministically([...engagement.checks, check]);
  } else {
    check.status = 'finding';
    check.note = verificationSummary;
    delete check.unblockReason;
    check.evidenceIds = [...new Set([...check.evidenceIds, ...evidenceIds])];
    check.findingIds = [...new Set([...check.findingIds, finding.id])];
    check.updatedAt = now;
  }

  engagement.updatedAt = now;
  return finding;
}

export function recheckFinding(
  engagement: DogfoodEngagement,
  findingId: string,
  options: { note: string; confidence?: FindingConfidence; now?: string }
): DogfoodFinding {
  const finding = engagement.findings.find((f) => f.id === findingId.trim());
  if (finding === undefined) {
    throw new DogfoodValidationError('UNKNOWN_FINDING', `Finding '${findingId}' not found.`);
  }
  const note = options.note.trim();
  if (note.length < MIN_PASS_NOTE_LENGTH) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Recheck note must be at least ${MIN_PASS_NOTE_LENGTH} characters.`
    );
  }
  assertNoSecretLeak(note, 'finding.recheckNote');
  const confidence = options.confidence ?? 'confirmed';
  if (!isFindingConfidence(confidence)) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Invalid confidence '${String(confidence)}'.`
    );
  }
  const now = options.now ?? new Date().toISOString();
  finding.rechecked = true;
  finding.recheckedAt = now;
  finding.recheckNote = note;
  finding.confidence = confidence;
  engagement.updatedAt = now;
  return finding;
}

/**
 * Atomically validates and applies a JSONL batch of check outcomes. If any line
 * fails validation or violates a ledger rule, zero mutations are applied.
 */
export function recordBulkChecksJsonl(
  engagement: DogfoodEngagement,
  jsonlText: string,
  now: string = new Date().toISOString()
): { updated: CheckRecord[] } {
  if (Buffer.byteLength(jsonlText, 'utf8') > MAX_IMPORT_BYTES) {
    throw new DogfoodValidationError(
      'FILE_TOO_LARGE',
      `Bulk check JSONL exceeds maximum size (${MAX_IMPORT_BYTES} bytes).`
    );
  }
  const lines = jsonlText.split(/\r?\n/);
  if (lines.length > MAX_JSONL_LINES) {
    throw new DogfoodValidationError(
      'INVALID_INPUT',
      `Bulk check JSONL exceeds maximum line limit (${MAX_JSONL_LINES}).`
    );
  }

  const working: DogfoodEngagement = structuredClone(engagement);
  const updatedIds: string[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const raw = (lines[i] ?? '').trim();
    if (raw.length === 0 || raw.startsWith('#')) continue;
    const lineNo = i + 1;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        `Bulk check JSONL line ${lineNo} is not valid JSON.`
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        `Bulk check JSONL line ${lineNo} must be a JSON object.`
      );
    }
    const obj = parsed as Record<string, unknown>;
    if (!isCheckStatus(obj.status)) {
      throw new DogfoodValidationError(
        'INVALID_INPUT',
        `Bulk check JSONL line ${lineNo} has invalid 'status'.`
      );
    }

    const input: RecordCheckInput = {
      status: obj.status,
      now,
    };
    if (typeof obj.checkId === 'string') input.checkId = obj.checkId;
    if (typeof obj.id === 'string' && input.checkId === undefined) input.checkId = obj.id;
    if (typeof obj.surfaceId === 'string') input.surfaceId = obj.surfaceId;
    if (isCheckClassId(obj.checkClass)) input.checkClass = obj.checkClass;
    if (typeof obj.note === 'string') input.note = obj.note;
    if (typeof obj.unblockReason === 'string') input.unblockReason = obj.unblockReason;
    if (Array.isArray(obj.verifiedPrincipals)) {
      input.verifiedPrincipals = obj.verifiedPrincipals.filter(
        (v): v is string => typeof v === 'string'
      );
    }
    if (Array.isArray(obj.evidenceIds)) {
      input.evidenceIds = obj.evidenceIds.filter((v): v is string => typeof v === 'string');
    }
    if (Array.isArray(obj.findingIds)) {
      input.findingIds = obj.findingIds.filter((v): v is string => typeof v === 'string');
    }
    if (typeof obj.writeAction === 'boolean') input.writeAction = obj.writeAction;

    try {
      const updated = recordCheckOutcome(working, input);
      updatedIds.push(updated.id);
    } catch (err) {
      if (err instanceof DogfoodValidationError) {
        throw new DogfoodValidationError(
          err.code,
          `Bulk check JSONL line ${lineNo}: ${err.message}`,
          { ...(err.details ?? {}), line: lineNo }
        );
      }
      throw err;
    }
  }

  engagement.checks = working.checks;
  engagement.updatedAt = working.updatedAt;
  const updatedSet = new Set(updatedIds);
  return { updated: engagement.checks.filter((c) => updatedSet.has(c.id)) };
}

// ---------------------------------------------------------------------------
// Atomic, symlink-safe state store (.panoptes-dogfood/)
// ---------------------------------------------------------------------------

export function dogfoodStateDir(baseDir: string): string {
  return join(resolve(baseDir), DOGFOOD_DIR_NAME);
}

export function dogfoodStatePath(baseDir: string): string {
  return join(dogfoodStateDir(baseDir), DOGFOOD_STATE_FILE);
}

function assertNotSymlinkIfExists(filePath: string): void {
  try {
    const stat = lstatSync(filePath);
    if (stat.isSymbolicLink()) {
      throw new DogfoodValidationError(
        'SYMLINK_REFUSED',
        `Refused symlink in dogfood state path: ${filePath}`
      );
    }
  } catch (error) {
    if (error instanceof DogfoodValidationError) throw error;
    const code =
      error instanceof Error && 'code' in error ? String((error as { code?: unknown }).code) : '';
    if (code !== 'ENOENT') {
      throw new DogfoodValidationError('STORAGE_ERROR', `Failed to inspect path: ${filePath}`);
    }
  }
}

function fsyncDirectoryBestEffort(dirPath: string): void {
  if (!POSIX) return;
  let dirFd: number | undefined;
  try {
    dirFd = openSync(dirPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    fsyncSync(dirFd);
  } catch {
    // Some filesystems do not support fsync on directories; best-effort only.
  } finally {
    if (dirFd !== undefined) {
      try {
        closeSync(dirFd);
      } catch {
        // Ignore close error.
      }
    }
  }
}

function isPidDead(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return true;
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    const code =
      error instanceof Error && 'code' in error ? String((error as { code?: unknown }).code) : '';
    return code === 'ESRCH';
  }
}

function tryReadLockMetadata(
  lockPath: string
): { pid?: number; token?: string; createdAt?: number } | null {
  try {
    const fd = openSync(lockPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    try {
      const info = fstatSync(fd);
      if (!info.isFile() || info.size > 4096) return null;
      const raw = readFileSync(fd, 'utf8');
      const parsed: unknown = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
      const rec = parsed as Record<string, unknown>;
      const out: { pid?: number; token?: string; createdAt?: number } = {};
      if (typeof rec.pid === 'number') out.pid = rec.pid;
      if (typeof rec.token === 'string') out.token = rec.token;
      if (typeof rec.createdAt === 'number') out.createdAt = rec.createdAt;
      return out;
    } finally {
      closeSync(fd);
    }
  } catch {
    return null;
  }
}

function atomicWritePrivateFile(targetPath: string, content: string): void {
  assertNotSymlinkIfExists(targetPath);
  const dir = resolve(targetPath, '..');
  const tmpName = `.tmp-${process.pid}-${randomBytes(8).toString('hex')}`;
  const tmpPath = join(dir, tmpName);
  const flags =
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);
  let fd: number | undefined;
  try {
    fd = openSync(tmpPath, flags, 0o600);
    if (POSIX) fchmodSync(fd, 0o600);
    writeFileSync(fd, content, 'utf8');
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    assertNotSymlinkIfExists(targetPath);
    renameSync(tmpPath, targetPath);
    fsyncDirectoryBestEffort(dir);
  } catch (error) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors during cleanup.
      }
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup errors.
    }
    if (error instanceof DogfoodValidationError) throw error;
    throw new DogfoodValidationError(
      'STORAGE_ERROR',
      `Atomic write failed for ${targetPath}: ${error instanceof Error ? error.message : 'unknown error'}`
    );
  }
}

export function ensureDogfoodStoreDir(baseDir: string): string {
  const absBase = resolve(baseDir);
  const stateDir = join(absBase, DOGFOOD_DIR_NAME);

  try {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  } catch (error) {
    const code =
      error instanceof Error && 'code' in error ? String((error as { code?: unknown }).code) : '';
    if (code !== 'EEXIST') {
      throw new DogfoodValidationError(
        'STORAGE_ERROR',
        `Unable to create state directory: ${stateDir}`
      );
    }
  }

  if (POSIX) {
    let dirFd: number | undefined;
    try {
      dirFd = openSync(stateDir, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      const stat = fstatSync(dirFd);
      if (!stat.isDirectory()) {
        throw new DogfoodValidationError(
          'SYMLINK_REFUSED',
          `Refused non-directory state directory: ${stateDir}`
        );
      }
      fchmodSync(dirFd, 0o700);
    } catch (error) {
      if (error instanceof DogfoodValidationError) throw error;
      const code =
        error instanceof Error && 'code' in error ? String((error as { code?: unknown }).code) : '';
      if (code === 'ELOOP' || code === 'ENOTDIR') {
        throw new DogfoodValidationError(
          'SYMLINK_REFUSED',
          `Refused symlink or non-directory state directory: ${stateDir}`
        );
      }
      throw new DogfoodValidationError(
        'STORAGE_ERROR',
        `Unable to secure state directory permissions: ${stateDir}`
      );
    } finally {
      if (dirFd !== undefined) {
        try {
          closeSync(dirFd);
        } catch {
          // Ignore close error.
        }
      }
    }
  } else {
    let existing;
    try {
      existing = lstatSync(stateDir);
    } catch {
      throw new DogfoodValidationError(
        'STORAGE_ERROR',
        `Unable to inspect state directory: ${stateDir}`
      );
    }
    if (existing.isSymbolicLink() || !existing.isDirectory()) {
      throw new DogfoodValidationError(
        'SYMLINK_REFUSED',
        `Refused non-directory or symlink state directory: ${stateDir}`
      );
    }
  }

  const gitignorePath = join(stateDir, DOGFOOD_GITIGNORE_FILE);
  let gitignoreMatches = false;
  try {
    gitignoreMatches = readRegularFileSafe(gitignorePath, 64).content === '*\n';
  } catch (error) {
    if (error instanceof DogfoodValidationError && error.code === 'SYMLINK_REFUSED') {
      throw error;
    }
  }
  if (!gitignoreMatches) {
    atomicWritePrivateFile(gitignorePath, '*\n');
  }
  return stateDir;
}

export interface EngagementLockOptions {
  readonly createDir?: boolean;
  readonly timeoutMs?: number;
  readonly staleMs?: number;
}

/**
 * Serializes read-modify-write mutations to `.panoptes-dogfood/engagement.json`
 * via an exclusive `O_CREAT | O_EXCL` lock file with stale-lock recovery and
 * guaranteed cleanup in `finally`. Re-entrant within the same process.
 */
export function withEngagementLock<T>(
  baseDir: string,
  fn: () => T,
  options: EngagementLockOptions = {}
): T {
  const stateDir = dogfoodStateDir(baseDir);
  const lockPath = join(stateDir, DOGFOOD_LOCK_FILE);

  if (ACTIVE_PROCESS_LOCKS.has(lockPath)) {
    return fn();
  }

  if (options.createDir === true) {
    ensureDogfoodStoreDir(baseDir);
  } else {
    let dirStat;
    try {
      dirStat = lstatSync(stateDir);
    } catch {
      throw new DogfoodValidationError(
        'ENGAGEMENT_NOT_FOUND',
        `No dogfood engagement found in ${stateDir}. Run 'init' first.`
      );
    }
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new DogfoodValidationError(
        'SYMLINK_REFUSED',
        `Refused symlink or non-directory state folder: ${stateDir}`
      );
    }
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
  const staleMs = options.staleMs ?? DEFAULT_LOCK_STALE_MS;
  const deadline = Date.now() + timeoutMs;
  const token = randomBytes(12).toString('hex');
  const flags =
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);

  let acquired = false;
  while (!acquired) {
    let fd: number | undefined;
    try {
      fd = openSync(lockPath, flags, 0o600);
      if (POSIX) fchmodSync(fd, 0o600);
      writeFileSync(
        fd,
        `${JSON.stringify({ pid: process.pid, token, createdAt: Date.now() })}\n`,
        'utf8'
      );
      fsyncSync(fd);
      closeSync(fd);
      fd = undefined;
      acquired = true;
    } catch (error) {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close error.
        }
      }
      const code =
        error instanceof Error && 'code' in error ? String((error as { code?: unknown }).code) : '';
      if (code === 'ELOOP') {
        throw new DogfoodValidationError(
          'SYMLINK_REFUSED',
          `Refused symlink dogfood lock file: ${lockPath}`
        );
      }
      if (code !== 'EEXIST') {
        throw new DogfoodValidationError(
          'STORAGE_ERROR',
          `Failed to acquire engagement lock at ${lockPath}: ${error instanceof Error ? error.message : 'unknown error'}`
        );
      }

      // Inspect existing lock for symlinks or staleness.
      let stat;
      try {
        stat = lstatSync(lockPath);
      } catch {
        // Lock disappeared between open and lstat; retry immediately.
        continue;
      }
      if (stat.isSymbolicLink()) {
        throw new DogfoodValidationError(
          'SYMLINK_REFUSED',
          `Refused symlink dogfood lock file: ${lockPath}`
        );
      }

      const meta = tryReadLockMetadata(lockPath);
      const ageMs = Date.now() - Math.min(stat.mtimeMs, meta?.createdAt ?? stat.mtimeMs);
      const ownerDead = meta?.pid !== undefined && meta.pid !== process.pid && isPidDead(meta.pid);
      if (ageMs > staleMs || ownerDead) {
        try {
          unlinkSync(lockPath);
        } catch {
          // Another waiter may have already removed the stale lock.
        }
        continue;
      }

      if (Date.now() >= deadline) {
        throw new DogfoodValidationError(
          'STORAGE_ERROR',
          `Timed out waiting for engagement lock (${lockPath}). Another dogfood command may still be running.`
        );
      }
      Atomics.wait(LOCK_SLEEP_BUFFER, 0, 0, LOCK_RETRY_DELAY_MS);
    }
  }

  ACTIVE_PROCESS_LOCKS.add(lockPath);
  try {
    return fn();
  } finally {
    ACTIVE_PROCESS_LOCKS.delete(lockPath);
    try {
      const current = tryReadLockMetadata(lockPath);
      if (current === null || current.token === token) {
        unlinkSync(lockPath);
      }
    } catch {
      // Ignore cleanup errors if already removed.
    }
  }
}

export function saveEngagement(baseDir: string, engagement: DogfoodEngagement): string {
  const serialized = `${JSON.stringify(engagement, null, 2)}\n`;
  if (Buffer.byteLength(serialized, 'utf8') > MAX_STATE_BYTES) {
    throw new DogfoodValidationError(
      'FILE_TOO_LARGE',
      `Serialized engagement exceeds maximum state size (${MAX_STATE_BYTES} bytes).`
    );
  }
  // Final fail-closed pre-write secret-leak gate across the entire serialized engagement.
  assertNoSecretLeak(serialized, 'engagement');

  return withEngagementLock(
    baseDir,
    () => {
      const stateDir = ensureDogfoodStoreDir(baseDir);
      const stateFile = join(stateDir, DOGFOOD_STATE_FILE);
      atomicWritePrivateFile(stateFile, serialized);
      return stateFile;
    },
    { createDir: true }
  );
}

export function initEngagementStore(
  baseDir: string,
  input: CreateEngagementInput,
  options: { force?: boolean } = {}
): { engagement: DogfoodEngagement; statePath: string } {
  const engagement = createEngagement(input);
  return withEngagementLock(
    baseDir,
    () => {
      const stateFile = dogfoodStatePath(baseDir);
      let exists = false;
      try {
        const stat = lstatSync(stateFile);
        if (stat.isSymbolicLink()) {
          throw new DogfoodValidationError(
            'SYMLINK_REFUSED',
            `Refused symlink in dogfood state path: ${stateFile}`
          );
        }
        exists = true;
      } catch (error) {
        if (error instanceof DogfoodValidationError) throw error;
      }
      if (exists && !options.force) {
        throw new DogfoodValidationError(
          'ENGAGEMENT_EXISTS',
          `A dogfood engagement already exists at ${stateFile}. Pass --force to replace it.`
        );
      }
      const saved = saveEngagement(baseDir, engagement);
      return { engagement, statePath: saved };
    },
    { createDir: true }
  );
}

export function loadEngagement(baseDir: string): DogfoodEngagement {
  const stateDir = dogfoodStateDir(baseDir);
  let dirStat;
  try {
    dirStat = lstatSync(stateDir);
  } catch {
    throw new DogfoodValidationError(
      'ENGAGEMENT_NOT_FOUND',
      `No dogfood engagement found in ${stateDir}. Run 'init' first.`
    );
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new DogfoodValidationError(
      'SYMLINK_REFUSED',
      `Refused symlink or non-directory state folder: ${stateDir}`
    );
  }
  const stateFile = join(stateDir, DOGFOOD_STATE_FILE);
  let content: string;
  try {
    content = readRegularFileSafe(stateFile, MAX_STATE_BYTES).content;
  } catch (error) {
    if (error instanceof DogfoodValidationError && error.code === 'STORAGE_ERROR') {
      throw new DogfoodValidationError(
        'ENGAGEMENT_NOT_FOUND',
        `Engagement state file not found or unreadable at ${stateFile}.`
      );
    }
    throw error;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    throw new DogfoodValidationError(
      'STORAGE_ERROR',
      `Corrupted JSON in engagement state file: ${stateFile}`
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new DogfoodValidationError('STORAGE_ERROR', 'Engagement state must be a JSON object.');
  }
  const obj = parsed as Record<string, unknown>;
  if (
    obj.schemaVersion !== DOGFOOD_SCHEMA_VERSION ||
    typeof obj.id !== 'string' ||
    typeof obj.name !== 'string' ||
    !Array.isArray(obj.scope) ||
    !Array.isArray(obj.scopeRefusals) ||
    !Array.isArray(obj.principals) ||
    !Array.isArray(obj.surfaces) ||
    !Array.isArray(obj.checks) ||
    !Array.isArray(obj.evidence) ||
    !Array.isArray(obj.findings)
  ) {
    throw new DogfoodValidationError(
      'STORAGE_ERROR',
      'Engagement state file does not match schemaVersion 1 structure.'
    );
  }
  return obj as unknown as DogfoodEngagement;
}
