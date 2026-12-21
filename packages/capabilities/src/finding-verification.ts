// Finding remediation verification visibility, shared remediation grouping, and scoped
// authorized recheck (`findings.recheck`).
//
// Keeps repository scan state clearly separate from deployed revision state, surfaces sanitized
// per-engine coverage failures with actionable recovery hints, distinguishes auto-verifiable
// multi-branch engines from manual-review-only sources (`history:*`, `deep_analysis`, imported
// CI reports), and groups shared fixes without hiding individual paths or counts.

import {
  type DeploymentStatus,
  FINDING_STATUSES,
  JOB_STATES,
  PanoptesError,
  SCANNER_ENGINES,
  SCAN_ENGINE_RUN_OUTCOMES,
  SEVERITIES,
  type FindingStatus,
  type ScannerEngine,
  type Severity,
  deploymentStatusSchema,
  sanitizeEngineFailureReason,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { type HandlerCtx, defineCapability } from './define.js';
import { surfaceCheckJob } from './domains.js';
import { branchSchema, githubRepoOf, isWatchableBranch, repoNameSchema } from './repos.js';
import {
  CIEM_SCAN,
  CODE_SCAN,
  DEPENDABOT_CHECK,
  DSPM_SCAN,
  HOSTED_DRIFT,
  IMAGES_SCAN,
  INTEL_MATCH,
  INVENTORY_SYNC,
  NUCLEI_PASSIVE_SCAN,
  PQC_SCAN,
  PQC_TLS_PROBE,
  PULLS_SCAN,
  SCAN_KINDS,
  SUPPLY_CHECK,
  SURFACE_CHECK,
  enqueueScanJob,
} from './scan-queue.js';
import {
  ciemJob,
  codeScanJob,
  dependabotJob,
  dspmJob,
  hostedDriftJob,
  imagesScanJob,
  matchJob,
  pullsScanJob,
  supplyCheckJob,
  syncJob,
} from './scans.js';
import { nucleiPassiveJob, pqcScanJob, pqcTlsProbeJob } from './scanners-v2.js';

export const CLOSURE_MODES = ['auto_all_watched_branches', 'manual_review_only'] as const;
export type ClosureMode = (typeof CLOSURE_MODES)[number];

export const REPOSITORY_VERIFICATION_STATES = [
  'open_on_production',
  'awaiting_promotion',
  'clean_all_watched',
  'stale_or_partial_coverage',
  'unwatched',
] as const;
export type RepositoryVerificationState = (typeof REPOSITORY_VERIFICATION_STATES)[number];

export const NEXT_CHECK_CADENCES = [
  'hourly',
  'daily',
  'change_triggered',
  'queued',
  'manual',
  'unwatched',
] as const;
export type NextCheckCadence = (typeof NEXT_CHECK_CADENCES)[number];

export const findingClosureEvidenceSchema = z.object({
  engine: z.string(),
  branches_verified: z.array(z.string()),
  commits: z.record(z.string(), z.string()),
  job_id: z.guid().nullable(),
  verified_at: z.string(),
  mode: z.enum(CLOSURE_MODES),
});
export type FindingClosureEvidence = z.infer<typeof findingClosureEvidenceSchema>;

export const findingEngineRunInfoSchema = z.object({
  finished_at: z.date(),
  outcome: z.enum(SCAN_ENGINE_RUN_OUTCOMES),
  job_id: z.guid().nullable(),
  branch: z.string().nullable(),
});

export const findingCoverageGapSchema = z.object({
  engine: z.string(),
  branch: z.string().nullable(),
  outcome: z.enum(['failed', 'partial', 'not_run', 'never_run']),
  finished_at: z.date().nullable(),
  job_id: z.guid().nullable(),
  reason: z.string(),
  recovery_hint: z.string(),
});

export const findingNextScheduledCheckSchema = z.object({
  estimated_at: z.date().nullable(),
  cadence: z.enum(NEXT_CHECK_CADENCES),
  note: z.string(),
});

export const findingDeployedStateSchema = z.object({
  deployment_status: deploymentStatusSchema,
  deployed_revision: z.string().nullable(),
  production_revision: z.string().nullable(),
  staging_revision: z.string().nullable(),
  matches_observed_commit: z.boolean().nullable(),
  note: z.string(),
});

export const findingSharedRemediationPathSchema = z.object({
  finding_id: z.guid(),
  path: untrustedTextSchema,
  status: z.enum(FINDING_STATUSES),
  severity: z.enum(SEVERITIES),
});

export const findingSharedRemediationSchema = z.object({
  group_key: z.string(),
  label: z.string(),
  matching_count: z.int().min(1),
  active_count: z.int().min(0),
  paths: z.array(findingSharedRemediationPathSchema),
});

export const findingVerificationSchema = z.object({
  last_observed_commit: z.string().nullable(),
  watched_branches: z.array(z.string()),
  seen_branches: z.array(z.string()),
  relevant_engine: z.string(),
  last_successful_engine_run: findingEngineRunInfoSchema.nullable(),
  failed_or_skipped_coverage: z.array(findingCoverageGapSchema),
  next_scheduled_check: findingNextScheduledCheckSchema,
  closure_mode: z.enum(CLOSURE_MODES),
  closure_mode_reason: z.string(),
  repository_state: z.enum(REPOSITORY_VERIFICATION_STATES),
  deployed_state: findingDeployedStateSchema,
  closure_evidence: findingClosureEvidenceSchema.nullable(),
  verified_absent_at: z.date().nullable(),
  reopened_at: z.date().nullable(),
  sla_reopen_policy: z.string(),
  fresh_review_required: z.boolean(),
  fresh_review_reason: z.string().nullable(),
  shared_remediation: findingSharedRemediationSchema,
});
export type FindingVerification = z.infer<typeof findingVerificationSchema>;

export const findingVerificationSummarySchema = z.object({
  relevant_engine: z.string(),
  closure_mode: z.enum(CLOSURE_MODES),
  repository_state: z.enum(REPOSITORY_VERIFICATION_STATES),
  reopened_at: z.date().nullable(),
  verified_absent_at: z.date().nullable(),
  fresh_review_required: z.boolean(),
  fresh_review_reason: z.string().nullable(),
  shared_remediation_group_key: z.string(),
  shared_remediation_count: z.int().min(1),
  path: untrustedTextSchema.nullable(),
});
export type FindingVerificationSummary = z.infer<typeof findingVerificationSummarySchema>;

const SCANNER_ENGINE_SET: ReadonlySet<string> = new Set(SCANNER_ENGINES);
const ACTIVE_STATUS_SET: ReadonlySet<string> = new Set(['open', 'triaged', 'awaiting_promotion']);
const PRODUCTION_BRANCHES: ReadonlySet<string> = new Set(['main', 'master', 'production']);
const COMMIT_SHA_RE = /^[0-9a-f]{7,64}$/i;
const HOURLY_MS = 3_600_000;
const DAILY_MS = 24 * 3_600_000;
const SHARED_REMEDIATION_PATHS_LIMIT = 100;

export interface ResolvedFindingEngine {
  engine: string;
  scannerEngine: ScannerEngine | null;
  scanKind: (typeof SCAN_KINDS)[number] | null;
  targetKind: 'repo' | 'domain' | 'desk' | 'none';
  cadence: 'hourly' | 'daily' | 'manual';
  closureMode: ClosureMode;
  closureModeReason: string;
}

/** Determines which engine owns a finding and whether clean all-branch scans can auto-close it. */
export function resolveFindingEngine(input: {
  source: string;
  rule_id: string;
  is_intake_report: boolean;
  asset_kind?: string;
}): ResolvedFindingEngine {
  const rule = input.rule_id.toLowerCase();

  if (input.is_intake_report) {
    return {
      engine: 'ci_intake',
      scannerEngine: null,
      scanKind: null,
      targetKind: 'none',
      cadence: 'manual',
      closureMode: 'manual_review_only',
      closureModeReason:
        'Imported CI or external report findings are owned by the upstream report stream and require a fresh report upload or manual review rather than scanner auto-closure.',
    };
  }
  if (input.source === 'deep_analysis' || rule.startsWith('deep_audit:')) {
    return {
      engine: 'deep_audit',
      scannerEngine: null,
      scanKind: null,
      targetKind: 'none',
      cadence: 'manual',
      closureMode: 'manual_review_only',
      closureModeReason:
        'Deep analysis findings come from bounded AI code reviews and require manual verification or a targeted re-review rather than automatic scanner closure.',
    };
  }
  if (rule.startsWith('history:')) {
    return {
      engine: 'gitleaks_history',
      scannerEngine: null,
      scanKind: null,
      targetKind: 'none',
      cadence: 'manual',
      closureMode: 'manual_review_only',
      closureModeReason:
        'Git-history secret findings reflect credentials persisted in commit history; removing a file from HEAD does not purge history, so manual rotation and analyst closure are required.',
    };
  }
  if (input.source === 'pentest') {
    return {
      engine: 'pentest',
      scannerEngine: null,
      scanKind: null,
      targetKind: 'none',
      cadence: 'manual',
      closureMode: 'manual_review_only',
      closureModeReason:
        'Pentest findings require an explicit proof-of-fix retest attestation before closure.',
    };
  }
  if (input.source === 'detection') {
    return {
      engine: 'detection',
      scannerEngine: null,
      scanKind: null,
      targetKind: 'none',
      cadence: 'manual',
      closureMode: 'manual_review_only',
      closureModeReason:
        'Runtime detection findings represent observed activity events and require analyst review rather than repository scan auto-closure.',
    };
  }
  if (input.source === 'pqc' || rule.startsWith('pqc:') || rule.startsWith('pqc_tls:')) {
    if (rule.startsWith('pqc_tls:') || input.asset_kind === 'domain') {
      return {
        engine: 'pqc',
        scannerEngine: 'pqc',
        scanKind: PQC_TLS_PROBE,
        targetKind: 'domain',
        cadence: 'daily',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed when a clean live PQC TLS probe confirms the target domain passes this check.',
      };
    }
    return {
      engine: 'pqc',
      scannerEngine: 'pqc',
      scanKind: PQC_SCAN,
      targetKind: 'repo',
      cadence: 'daily',
      closureMode: 'auto_all_watched_branches',
      closureModeReason:
        'Automatically closes as fixed only after clean, full-coverage PQC CBOM scans confirm absence across every watched branch.',
    };
  }
  if (input.source === 'intel') {
    if (input.asset_kind === 'container_image') {
      return {
        engine: 'images',
        scannerEngine: null,
        scanKind: IMAGES_SCAN,
        targetKind: 'repo',
        cadence: 'daily',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed once clean container image scans confirm no affected image digest remains on any watched branch.',
      };
    }
    return {
      engine: 'intel',
      scannerEngine: null,
      scanKind: INTEL_MATCH,
      targetKind: 'repo',
      cadence: 'hourly',
      closureMode: 'auto_all_watched_branches',
      closureModeReason:
        'Automatically closes as fixed once complete inventory syncs and advisory matching confirm no affected version remains on any watched branch.',
    };
  }
  if (input.source === 'scanner') {
    const codeEngineMap: ReadonlyArray<readonly [string, string, ScannerEngine | null]> = [
      ['osv:', 'osv', 'osv'],
      ['trivy_vuln:', 'trivy', 'trivy'],
      ['trivy_config:', 'trivy', 'trivy'],
      ['opengrep:', 'opengrep', 'opengrep'],
      ['gitleaks:', 'gitleaks', 'gitleaks'],
      ['kingfisher:', 'kingfisher', 'kingfisher'],
      ['zizmor:', 'zizmor', 'zizmor'],
      ['actionlint:', 'actionlint', 'actionlint'],
      ['panoptes:', 'panoptes', null],
    ];
    for (const [prefix, engine, scannerEngine] of codeEngineMap) {
      if (rule.startsWith(prefix)) {
        return {
          engine,
          scannerEngine,
          scanKind: CODE_SCAN,
          targetKind: 'repo',
          cadence: 'daily',
          closureMode: 'auto_all_watched_branches',
          closureModeReason: `Automatically closes as fixed only after clean, full-coverage ${engine} scans confirm absence across every watched branch.`,
        };
      }
    }
    if (rule.startsWith('eol:')) {
      return {
        engine: 'intel',
        scannerEngine: null,
        scanKind: INTEL_MATCH,
        targetKind: 'repo',
        cadence: 'hourly',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed once complete inventory syncs and runtime EOL checks confirm every watched branch uses a supported version.',
      };
    }
    if (rule.startsWith('supply:')) {
      return {
        engine: 'supply',
        scannerEngine: null,
        scanKind: SUPPLY_CHECK,
        targetKind: 'repo',
        cadence: 'daily',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed once a clean supply-chain check confirms the affected dependency is gone across all watched branches.',
      };
    }
    return {
      engine: 'manual_scanner_report',
      scannerEngine: null,
      scanKind: null,
      targetKind: 'none',
      cadence: 'manual',
      closureMode: 'manual_review_only',
      closureModeReason:
        'Custom or manually filed scanner findings are not owned by a scheduled scanner engine and require manual review before closure.',
    };
  }
  if (input.source === 'posture') {
    if (rule.startsWith('dependabot:') || rule.startsWith('github:')) {
      return {
        engine: 'dependabot',
        scannerEngine: null,
        scanKind: DEPENDABOT_CHECK,
        targetKind: 'repo',
        cadence: 'daily',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed when a clean GitHub repository settings check passes.',
      };
    }
    if (rule.startsWith('inventory:')) {
      return {
        engine: 'inventory',
        scannerEngine: null,
        scanKind: INVENTORY_SYNC,
        targetKind: 'repo',
        cadence: 'hourly',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed when a complete branch inventory sync parses every lockfile and manifest cleanly.',
      };
    }
    if (rule.startsWith('surface:')) {
      return {
        engine: 'surface',
        scannerEngine: null,
        scanKind: SURFACE_CHECK,
        targetKind: 'domain',
        cadence: 'daily',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed when a clean website surface check passes for the watched domain.',
      };
    }
    if (rule.startsWith('nuclei:') || rule.startsWith('nuclei_passive:')) {
      return {
        engine: 'nuclei_passive',
        scannerEngine: 'nuclei_passive',
        scanKind: NUCLEI_PASSIVE_SCAN,
        targetKind: 'domain',
        cadence: 'daily',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed when a clean passive Nuclei surface check passes for the watched domain.',
      };
    }
    if (rule.startsWith('ciem:')) {
      return {
        engine: 'ciem',
        scannerEngine: null,
        scanKind: CIEM_SCAN,
        targetKind: 'repo',
        cadence: 'daily',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed when a clean CIEM scan confirms the access issue is resolved.',
      };
    }
    if (rule.startsWith('dspm:')) {
      return {
        engine: 'dspm',
        scannerEngine: null,
        scanKind: DSPM_SCAN,
        targetKind: 'repo',
        cadence: 'daily',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed when a clean DSPM scan confirms the data posture issue is resolved.',
      };
    }
    if (rule.startsWith('hosted_drift:')) {
      return {
        engine: 'hosted_drift',
        scannerEngine: null,
        scanKind: HOSTED_DRIFT,
        targetKind: 'desk',
        cadence: 'daily',
        closureMode: 'auto_all_watched_branches',
        closureModeReason:
          'Automatically closes as fixed when a clean hosted configuration drift check matches the baseline.',
      };
    }
    return {
      engine: 'manual_posture',
      scannerEngine: null,
      scanKind: null,
      targetKind: 'none',
      cadence: 'manual',
      closureMode: 'manual_review_only',
      closureModeReason:
        'Manually filed posture findings are not managed by an automated scanner check and require manual review before closure.',
    };
  }
  if (input.source === 'cloud_posture') {
    const engine: ScannerEngine =
      rule.startsWith('kspm:') || rule.startsWith('k8s')
        ? 'k8s_posture'
        : rule.startsWith('host_cis:') || rule.startsWith('host_')
          ? 'host_posture'
          : 'cloud_posture';
    return {
      engine,
      scannerEngine: engine,
      scanKind: null,
      targetKind: 'desk',
      cadence: 'daily',
      closureMode: 'auto_all_watched_branches',
      closureModeReason:
        'Automatically closes as fixed when a clean posture scan confirms the control passes.',
    };
  }
  return {
    engine: 'manual_review',
    scannerEngine: null,
    scanKind: null,
    targetKind: 'none',
    cadence: 'manual',
    closureMode: 'manual_review_only',
    closureModeReason: 'This finding requires manual verification before closure.',
  };
}

/** Maps a sanitized engine failure reason to an actionable operator recovery hint. */
export function recoveryHintForEngineFailure(engine: string, reason: string | null): string {
  const code = (reason ?? '').toLowerCase();
  if (code === 'trivy_db_unavailable' || code.includes('trivy_db')) {
    return 'Enable Trivy vulnerability DB updates (PANOPTES_SCANNER_TRIVY_DB_UPDATE=true) or pre-populate the scanner trivy-cache volume, then recheck.';
  }
  if (code === 'trivy_cache_unwritable') {
    return 'Ensure the scanner scratch/cache directory is writable for Trivy cache metadata, then recheck.';
  }
  if (code === 'binary_missing') {
    return `Verify the ${engine} binary is installed in the scanner image and reachable on PATH, then recheck.`;
  }
  if (code === 'not_configured' || code === 'disabled') {
    return `Enable the ${engine} scanner engine flag on the scanner service, then recheck.`;
  }
  if (code === 'never_run') {
    return `No clean full-coverage ${engine} scan has completed on this watched branch yet. Trigger Recheck now or wait for the next scheduled sweep.`;
  }
  if (code.includes('timeout')) {
    return `The ${engine} scan timed out before full coverage completed. Review excluded generated directories or increase the engine timeout, then recheck.`;
  }
  if (code.includes('truncated') || code.includes('capped') || code.includes('too_large')) {
    return `The ${engine} scan hit its file or findings cap (partial coverage). Review excluded build artifacts and recheck.`;
  }
  if (code.includes('malformed') || code.includes('invalid_output')) {
    return `The ${engine} output could not be wholly parsed. Check scanner binary compatibility with scripts/scanner-live-compat.mjs and recheck.`;
  }
  if (code.includes('file_errors') || code.includes('unscoped_errors')) {
    return `Some files produced parse errors during the ${engine} scan, leaving partial coverage. Fix syntax issues or adjust exclusions, then recheck.`;
  }
  if (code === 'stale_commit') {
    return `A newer commit was observed on this branch after the last clean ${engine} scan. Run Recheck now or wait for the change-triggered sweep.`;
  }
  return `Resolve the ${engine} failure (${code || 'engine_failed'}) in scanner diagnostics and run Recheck now to verify full coverage.`;
}

function extractString(obj: Record<string, unknown> | null, key: string): string | null {
  if (obj === null) return null;
  const val = obj[key];
  return typeof val === 'string' && val.trim() !== '' ? val.trim() : null;
}

function extractCommit(obj: Record<string, unknown> | null): string | null {
  const raw = extractString(obj, 'commit') ?? extractString(obj, 'commit_sha');
  return raw !== null && COMMIT_SHA_RE.test(raw) ? raw.toLowerCase() : null;
}

/** Extracts the best display file/lockfile path from a finding's location/evidence. */
export function extractFindingPath(
  location: Record<string, unknown> | null,
  evidence: Record<string, unknown> | null,
  fallbackAssetKey: string
): string {
  const direct =
    extractString(location, 'path') ??
    extractString(evidence, 'path') ??
    extractString(location, 'file') ??
    extractString(evidence, 'file');
  if (direct !== null) return direct;
  const files = location?.files ?? evidence?.files;
  if (Array.isArray(files)) {
    const first = files.find(
      (item): item is string => typeof item === 'string' && item.trim() !== ''
    );
    if (first !== undefined) return first.trim();
  }
  return fallbackAssetKey;
}

/** Computes a deterministic shared-remediation grouping key & label without hiding paths. */
export function sharedRemediationKeyOf(input: {
  assetKey: string;
  source: string;
  ruleId: string;
  location: Record<string, unknown> | null;
  evidence: Record<string, unknown> | null;
}): { groupKey: string; packageName: string | null; label: string } {
  const pkg = extractString(input.evidence, 'package') ?? extractString(input.location, 'package');
  if (pkg !== null) {
    const normPkg = pkg.toLowerCase();
    return {
      groupKey: `${input.assetKey}|${input.source}|${input.ruleId}|pkg:${normPkg}`,
      packageName: pkg,
      label: `${pkg} (${input.ruleId})`,
    };
  }
  return {
    groupKey: `${input.assetKey}|${input.source}|${input.ruleId}`,
    packageName: null,
    label: `${input.ruleId} on ${input.assetKey}`,
  };
}

/** Extracts the watched repository name from an asset key or parent key. */
export function repoNameFromAssetKeys(assetKey: string, parentKey: string | null): string | null {
  if (parentKey !== null && parentKey.startsWith('repo:')) return parentKey.slice(5);
  if (assetKey.startsWith('repo:')) return assetKey.slice(5);
  if (assetKey.startsWith('pull:')) {
    const hash = assetKey.lastIndexOf('#');
    if (hash > 5) return assetKey.slice(5, hash);
  }
  return null;
}

function parseClosureEvidence(raw: unknown): FindingClosureEvidence | null {
  if (raw === null || raw === undefined) return null;
  const parsed = findingClosureEvidenceSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

function slaReopenPolicyText(reopenedAt: Date | null): string {
  if (reopenedAt !== null) {
    return `Regression reopen recorded at ${reopenedAt.toISOString()}. SLA deadlines continue measuring from first_seen_at rather than resetting on reopen.`;
  }
  return 'SLA deadlines measure from first_seen_at. If a closed finding reappears on a later scan, it reopens against the original first_seen_at clock and records reopened_at.';
}

function buildDeployedState(input: {
  deploymentStatus: DeploymentStatus;
  prodSha: string | null;
  stagingSha: string | null;
  lastObservedCommit: string | null;
}): z.infer<typeof findingDeployedStateSchema> {
  const deployedRevision = input.prodSha ?? input.stagingSha;
  const matchesObservedCommit =
    deployedRevision !== null && input.lastObservedCommit !== null
      ? deployedRevision.toLowerCase() === input.lastObservedCommit.toLowerCase()
      : null;

  let note: string;
  if (input.prodSha === null && input.stagingSha === null) {
    note =
      'No deployed commit is recorded for this repository. Repository branch scan results reflect git branches only, not live deployed revisions.';
  } else if (input.prodSha === null) {
    note =
      'Only a staging deployment revision is recorded. Production deployment state is unconfirmed and separate from repository branch state.';
  } else if (matchesObservedCommit === true) {
    note =
      'Recorded production deployment revision matches the finding commit; repository state and live deployment are currently aligned.';
  } else if (matchesObservedCommit === false) {
    note =
      'Recorded production deployment revision differs from the finding observed commit. Verify production rollout independently of repository branch scans.';
  } else {
    note =
      'Production deployment revision is recorded, but this finding has no commit SHA to compare directly against production.';
  }

  return {
    deployment_status: input.deploymentStatus,
    deployed_revision: deployedRevision,
    production_revision: input.prodSha,
    staging_revision: input.stagingSha,
    matches_observed_commit: matchesObservedCommit,
    note,
  };
}

interface BranchScanStateEntry {
  commit: string | null;
  scannedAt: Date | null;
  complete: boolean;
  truncated: boolean;
  engineOutcome: string | null;
}

function readBranchScanState(
  scanState: Record<string, unknown>,
  branch: string,
  engine: string
): BranchScanStateEntry | null {
  const raw = scanState[branch];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const entry = raw as Record<string, unknown>;
  const commit = extractCommit(entry);
  const scannedRaw = typeof entry.scanned_at === 'string' ? new Date(entry.scanned_at) : null;
  const scannedAt = scannedRaw !== null && !Number.isNaN(scannedRaw.getTime()) ? scannedRaw : null;
  const complete = entry.complete === true;
  const truncated = entry.truncated === true;
  const engines =
    typeof entry.engines === 'object' && entry.engines !== null && !Array.isArray(entry.engines)
      ? (entry.engines as Record<string, unknown>)
      : null;
  const engineOutcome =
    engines !== null && typeof engines[engine] === 'string' ? String(engines[engine]) : null;
  return { commit, scannedAt, complete, truncated, engineOutcome };
}

function readBranchSyncState(
  syncState: Record<string, unknown>,
  branch: string
): { commit: string | null; syncedAt: Date | null; complete: boolean } | null {
  const raw = syncState[branch];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const entry = raw as Record<string, unknown>;
  const commit = extractCommit(entry);
  const syncedRaw = typeof entry.synced_at === 'string' ? new Date(entry.synced_at) : null;
  const syncedAt = syncedRaw !== null && !Number.isNaN(syncedRaw.getTime()) ? syncedRaw : null;
  return { commit, syncedAt, complete: entry.complete === true };
}

export interface FindingVerificationInput {
  id: string;
  asset_id: string;
  asset_key: string;
  asset_kind: string;
  parent_key: string | null;
  source: string;
  rule_id: string;
  status: FindingStatus;
  severity: Severity;
  location: Record<string, unknown> | null;
  evidence: Record<string, unknown> | null;
  seen_on: Record<string, unknown>;
  first_seen_at: Date;
  last_seen_at: Date;
  resolved_at: Date | null;
  reopened_at: Date | null;
  fresh_review_required: boolean;
  fresh_review_reason: string | null;
  verified_absent_at: Date | null;
  closure_evidence: Record<string, unknown> | null;
  deployment_status: DeploymentStatus;
  prod_sha?: string | null;
  staging_sha?: string | null;
}

/**
 * Builds the complete remediation verification payload for `findings.get`:
 * watched vs seen branches, relevant engine health from `scan_engine_runs`, sanitized coverage
 * failures with recovery guidance, next scheduled check, repo vs deployed state, closure mode
 * and evidence, SLA reopen policy, FP drift alert, and shared remediation grouping.
 */
export async function buildFindingVerification(
  db: TransactionSql,
  finding: FindingVerificationInput,
  now: Date
): Promise<FindingVerification> {
  const [intakeRow] = await db<{ is_intake: boolean }[]>`
    select exists(select 1 from intake_entries where finding_id = ${finding.id}) as is_intake`;
  const isIntakeReport = intakeRow?.is_intake === true;

  const engineInfo = resolveFindingEngine({
    source: finding.source,
    rule_id: finding.rule_id,
    is_intake_report: isIntakeReport,
    asset_kind: finding.asset_kind,
  });

  const repoName = repoNameFromAssetKeys(finding.asset_key, finding.parent_key);
  const domainName = finding.asset_key.startsWith('domain:') ? finding.asset_key.slice(7) : null;

  const seenSet = new Set<string>(Object.keys(finding.seen_on));
  const locBranch = extractString(finding.location, 'branch');
  if (seenSet.size === 0 && locBranch !== null) seenSet.add(locBranch);
  const seenBranches = [...seenSet].sort();

  let repo: {
    id: string;
    name: string;
    branches: string[];
    enabled: boolean;
    sync_state: Record<string, unknown>;
    scan_state: Record<string, unknown>;
    match_state: Record<string, unknown>;
  } | null = null;

  if (repoName !== null) {
    const [repoRow] = await db<
      {
        id: string;
        name: string;
        branches: string[];
        enabled: boolean;
        sync_state: Record<string, unknown>;
        scan_state: Record<string, unknown>;
        match_state: Record<string, unknown>;
      }[]
    >`
      select id, name, branches, enabled, sync_state, scan_state, match_state
      from repos where name = ${repoName}`;
    repo = repoRow ?? null;
  }

  let prodSha = finding.prod_sha ?? null;
  let stagingSha = finding.staging_sha ?? null;
  if (repoName !== null && finding.prod_sha === undefined && finding.staging_sha === undefined) {
    const depRows = await db<{ environment: string; commit_sha: string }[]>`
      select environment, commit_sha from deployed_commits where repo_name = ${repoName}`;
    for (const dep of depRows) {
      if (dep.environment === 'production') prodSha = dep.commit_sha;
      else if (dep.environment === 'staging') stagingSha = dep.commit_sha;
    }
  }

  const watchedBranches = repo !== null && repo.enabled ? [...repo.branches] : [];

  let lastObservedCommit =
    extractCommit(finding.location) ?? extractCommit(finding.evidence) ?? null;
  if (lastObservedCommit === null && repo !== null) {
    for (const branch of [...seenBranches, ...watchedBranches]) {
      const fromScan = readBranchScanState(repo.scan_state, branch, engineInfo.engine)?.commit;
      const fromSync = readBranchSyncState(repo.sync_state, branch)?.commit;
      if (fromScan !== undefined && fromScan !== null) {
        lastObservedCommit = fromScan;
        break;
      }
      if (fromSync !== undefined && fromSync !== null) {
        lastObservedCommit = fromSync;
        break;
      }
    }
  }

  // Per-engine execution health from `scan_engine_runs` (authoritative for all 13 SCANNER_ENGINES).
  let lastSuccessfulRun: z.infer<typeof findingEngineRunInfoSchema> | null = null;
  const coverageGaps: z.infer<typeof findingCoverageGapSchema>[] = [];
  const latestBranchClean = new Map<string, boolean>();
  const latestBranchCleanAt = new Map<string, Date>();
  let latestAnyRunAt: Date | null = null;
  let hasStaleObservedCommit = false;

  if (engineInfo.scannerEngine !== null && SCANNER_ENGINE_SET.has(engineInfo.scannerEngine)) {
    const runRows =
      repo !== null
        ? await db<
            {
              job_id: string | null;
              branch: string | null;
              outcome: string;
              partial_coverage: boolean;
              failure_reason: string | null;
              finished_at: Date;
            }[]
          >`
            select job_id, branch, outcome, partial_coverage, failure_reason, finished_at
            from scan_engine_runs
            where engine = ${engineInfo.scannerEngine}
              and (repo_id = ${repo.id} or repo_name = ${repo.name})
            order by finished_at desc, id desc
            limit 60`
        : domainName !== null
          ? await db<
              {
                job_id: string | null;
                branch: string | null;
                outcome: string;
                partial_coverage: boolean;
                failure_reason: string | null;
                finished_at: Date;
              }[]
            >`
              select job_id, branch, outcome, partial_coverage, failure_reason, finished_at
              from scan_engine_runs
              where engine = ${engineInfo.scannerEngine}
                and repo_name = ${domainName}
              order by finished_at desc, id desc
              limit 20`
          : [];

    if (runRows[0] !== undefined) latestAnyRunAt = runRows[0].finished_at;

    const okRow = runRows.find((r) => r.outcome === 'ok' && !r.partial_coverage);
    if (okRow !== undefined) {
      lastSuccessfulRun = {
        finished_at: okRow.finished_at,
        outcome: z.enum(SCAN_ENGINE_RUN_OUTCOMES).parse(okRow.outcome),
        job_id: okRow.job_id,
        branch: okRow.branch,
      };
    }

    if (repo !== null && watchedBranches.length > 0) {
      const latestByBranch = new Map<string, (typeof runRows)[number]>();
      for (const row of runRows) {
        if (row.branch !== null && !latestByBranch.has(row.branch)) {
          latestByBranch.set(row.branch, row);
        }
      }
      for (const branch of watchedBranches) {
        const latest = latestByBranch.get(branch);
        if (latest === undefined) {
          latestBranchClean.set(branch, false);
          coverageGaps.push({
            engine: engineInfo.engine,
            branch,
            outcome: 'never_run',
            finished_at: null,
            job_id: null,
            reason: 'never_run',
            recovery_hint: recoveryHintForEngineFailure(engineInfo.engine, 'never_run'),
          });
        } else if (latest.outcome !== 'ok' || latest.partial_coverage) {
          latestBranchClean.set(branch, false);
          const sanitizedReason =
            sanitizeEngineFailureReason(latest.failure_reason) ??
            (latest.outcome === 'failed'
              ? `${engineInfo.engine}_failed`
              : latest.outcome === 'partial' || latest.partial_coverage
                ? `${engineInfo.engine}_partial`
                : 'not_run');
          const gapOutcome =
            latest.outcome === 'failed'
              ? 'failed'
              : latest.outcome === 'not_run'
                ? 'not_run'
                : 'partial';
          coverageGaps.push({
            engine: engineInfo.engine,
            branch,
            outcome: gapOutcome,
            finished_at: latest.finished_at,
            job_id: latest.job_id,
            reason: sanitizedReason,
            recovery_hint: recoveryHintForEngineFailure(engineInfo.engine, sanitizedReason),
          });
        } else {
          latestBranchClean.set(branch, true);
          latestBranchCleanAt.set(branch, latest.finished_at);
        }
      }
    } else if (
      runRows[0] !== undefined &&
      (runRows[0].outcome !== 'ok' || runRows[0].partial_coverage)
    ) {
      const latest = runRows[0];
      const sanitizedReason =
        sanitizeEngineFailureReason(latest.failure_reason) ??
        `${engineInfo.engine}_${latest.outcome}`;
      coverageGaps.push({
        engine: engineInfo.engine,
        branch: latest.branch,
        outcome:
          latest.outcome === 'failed'
            ? 'failed'
            : latest.outcome === 'not_run'
              ? 'not_run'
              : 'partial',
        finished_at: latest.finished_at,
        job_id: latest.job_id,
        reason: sanitizedReason,
        recovery_hint: recoveryHintForEngineFailure(engineInfo.engine, sanitizedReason),
      });
    }
  } else if (repo !== null && engineInfo.closureMode === 'auto_all_watched_branches') {
    // Non-scan_engine_runs auto engines (`panoptes`, `intel`, `inventory`, `dependabot`, `supply`).
    for (const branch of watchedBranches) {
      if (engineInfo.engine === 'panoptes') {
        const state = readBranchScanState(repo.scan_state, branch, 'panoptes');
        const clean = state !== null && !state.truncated && state.engineOutcome === 'ok';
        latestBranchClean.set(branch, clean);
        if (clean && state.scannedAt !== null) latestBranchCleanAt.set(branch, state.scannedAt);
        if (state?.scannedAt !== null && state?.scannedAt !== undefined) {
          if (latestAnyRunAt === null || state.scannedAt > latestAnyRunAt) {
            latestAnyRunAt = state.scannedAt;
          }
          if (
            clean &&
            (lastSuccessfulRun === null || state.scannedAt > lastSuccessfulRun.finished_at)
          ) {
            lastSuccessfulRun = {
              finished_at: state.scannedAt,
              outcome: 'ok',
              job_id: null,
              branch,
            };
          }
        }
        if (!clean) {
          const reason =
            state === null
              ? 'never_run'
              : state.truncated
                ? 'panoptes_truncated_tree'
                : 'panoptes_partial';
          coverageGaps.push({
            engine: engineInfo.engine,
            branch,
            outcome: state === null ? 'never_run' : 'partial',
            finished_at: state?.scannedAt ?? null,
            job_id: null,
            reason,
            recovery_hint: recoveryHintForEngineFailure(engineInfo.engine, reason),
          });
        }
      } else if (engineInfo.engine === 'intel' || engineInfo.engine === 'inventory') {
        const sync = readBranchSyncState(repo.sync_state, branch);
        const clean = sync !== null && sync.complete;
        latestBranchClean.set(branch, clean);
        if (clean && sync.syncedAt !== null) latestBranchCleanAt.set(branch, sync.syncedAt);
        if (sync?.syncedAt !== null && sync?.syncedAt !== undefined) {
          if (latestAnyRunAt === null || sync.syncedAt > latestAnyRunAt) {
            latestAnyRunAt = sync.syncedAt;
          }
          if (
            clean &&
            (lastSuccessfulRun === null || sync.syncedAt > lastSuccessfulRun.finished_at)
          ) {
            lastSuccessfulRun = {
              finished_at: sync.syncedAt,
              outcome: 'ok',
              job_id: null,
              branch,
            };
          }
        }
        if (!clean) {
          const reason = sync === null ? 'never_run' : 'inventory_incomplete';
          coverageGaps.push({
            engine: engineInfo.engine,
            branch,
            outcome: sync === null ? 'never_run' : 'partial',
            finished_at: sync?.syncedAt ?? null,
            job_id: null,
            reason,
            recovery_hint: recoveryHintForEngineFailure(engineInfo.engine, reason),
          });
        }
      }
    }
  }

  // Check whether any watched branch has a newer inventory commit than the last clean scan commit.
  if (
    repo !== null &&
    watchedBranches.length > 0 &&
    (engineInfo.scanKind === CODE_SCAN || engineInfo.scanKind === PQC_SCAN)
  ) {
    const latestCbomByBranch = new Map<string, string>();
    if (engineInfo.scanKind === PQC_SCAN) {
      const cbomRows = await db<{ branch: string | null; commit_sha: string | null }[]>`
        select distinct on (branch) branch, commit_sha
        from sbom_snapshots
        where repo_id = ${repo.id}
          and format = 'cbom_cyclonedx_1_7'
          and generator = 'panoptes_pqc'
          and branch is not null
        order by branch, created_at desc, id desc`;
      for (const row of cbomRows) {
        if (row.branch !== null && row.commit_sha !== null) {
          latestCbomByBranch.set(row.branch, row.commit_sha);
        }
      }
    }
    for (const branch of watchedBranches) {
      const syncInfo = readBranchSyncState(repo.sync_state, branch);
      const observedCommit = syncInfo?.commit ?? null;
      if (observedCommit === null) continue;
      const scanInfo =
        engineInfo.scanKind === PQC_SCAN
          ? null
          : readBranchScanState(repo.scan_state, branch, engineInfo.engine);
      const scannedCommit =
        engineInfo.scanKind === PQC_SCAN
          ? (latestCbomByBranch.get(branch) ?? null)
          : (scanInfo?.commit ?? null);
      const scanIsNewerThanSync =
        syncInfo?.syncedAt !== null &&
        syncInfo?.syncedAt !== undefined &&
        scanInfo?.scannedAt !== null &&
        scanInfo?.scannedAt !== undefined &&
        scanInfo.scannedAt.getTime() > syncInfo.syncedAt.getTime();
      if (
        scannedCommit !== null &&
        scannedCommit.toLowerCase() !== observedCommit.toLowerCase() &&
        !scanIsNewerThanSync
      ) {
        hasStaleObservedCommit = true;
      }
    }
  }

  // Check for an already-queued or claimed scan job for this repo/domain & engine.
  let activeJobRunAfter: Date | null = null;
  if (engineInfo.scanKind !== null) {
    const [liveJob] =
      repo !== null
        ? await db<{ run_after: Date }[]>`
            select run_after from scan_jobs
            where kind = ${engineInfo.scanKind}
              and payload ->> 'repo' = ${repo.name}
              and state in ('queued', 'claimed')
            order by created_at desc limit 1`
        : domainName !== null
          ? await db<{ run_after: Date }[]>`
              select run_after from scan_jobs
              where kind = ${engineInfo.scanKind}
                and payload ->> 'domain' = ${domainName}
                and state in ('queued', 'claimed')
              order by created_at desc limit 1`
          : [];
    activeJobRunAfter = liveJob?.run_after ?? null;
  }

  // Compute next_scheduled_check.
  let nextScheduledCheck: z.infer<typeof findingNextScheduledCheckSchema>;
  if (engineInfo.closureMode === 'manual_review_only') {
    nextScheduledCheck = {
      estimated_at: null,
      cadence: 'manual',
      note: 'Manual verification only; scheduled scans do not auto-close this finding.',
    };
  } else if (engineInfo.targetKind === 'repo' && (repo === null || !repo.enabled)) {
    nextScheduledCheck = {
      estimated_at: null,
      cadence: 'unwatched',
      note:
        repo === null
          ? 'Repository is not currently watched; add it to Repositories & scans to schedule automated checks.'
          : 'Repository watching is paused; resume watching to schedule automated checks.',
    };
  } else if (activeJobRunAfter !== null) {
    nextScheduledCheck = {
      estimated_at: activeJobRunAfter,
      cadence: 'queued',
      note: 'A verification scan job is already queued or running for this target.',
    };
  } else if (hasStaleObservedCommit) {
    nextScheduledCheck = {
      estimated_at: new Date(now.getTime() + 60_000),
      cadence: 'change_triggered',
      note: 'A newer branch commit was observed; a change-triggered recheck is due on the next scheduler pass.',
    };
  } else {
    const intervalMs = engineInfo.cadence === 'hourly' ? HOURLY_MS : DAILY_MS;
    const baseTime = latestAnyRunAt ?? lastSuccessfulRun?.finished_at ?? null;
    const estimated =
      baseTime === null
        ? new Date(now.getTime() + 60_000)
        : new Date(Math.max(now.getTime() + 60_000, baseTime.getTime() + intervalMs));
    nextScheduledCheck = {
      estimated_at: estimated,
      cadence: engineInfo.cadence === 'hourly' ? 'hourly' : 'daily',
      note: `Scheduled ${engineInfo.cadence} sweep across all watched branches, or sooner if a new commit is observed.`,
    };
  }

  // Compute repository_state.
  const hasProdSeen = seenBranches.some((b) => PRODUCTION_BRANCHES.has(b));
  const stagingCleanAt = latestBranchCleanAt.get('staging');
  const verificationAnchor = finding.reopened_at ?? finding.first_seen_at;
  const stagingCleanAfterObservation =
    latestBranchClean.get('staging') === true &&
    (stagingCleanAt === undefined || stagingCleanAt.getTime() >= verificationAnchor.getTime());
  let repositoryState: RepositoryVerificationState;
  if (engineInfo.targetKind === 'repo' && (repo === null || !repo.enabled)) {
    repositoryState = 'unwatched';
  } else if (
    finding.status === 'fixed' ||
    (finding.verified_absent_at !== null && coverageGaps.length === 0 && !hasStaleObservedCommit)
  ) {
    repositoryState = 'clean_all_watched';
  } else if (
    hasProdSeen &&
    (finding.status === 'awaiting_promotion' ||
      (watchedBranches.includes('staging') &&
        !seenBranches.includes('staging') &&
        stagingCleanAfterObservation))
  ) {
    repositoryState = 'awaiting_promotion';
  } else if (hasProdSeen) {
    repositoryState = 'open_on_production';
  } else if (coverageGaps.length > 0 || hasStaleObservedCommit) {
    repositoryState = 'stale_or_partial_coverage';
  } else if (seenBranches.length > 0) {
    repositoryState = 'open_on_production';
  } else {
    repositoryState = 'clean_all_watched';
  }

  // Compute shared_remediation across sibling findings on the same asset/source/rule (+ package when present)
  // without hiding individual paths or counts.
  const sharedMeta = sharedRemediationKeyOf({
    assetKey: finding.asset_key,
    source: finding.source,
    ruleId: finding.rule_id,
    location: finding.location,
    evidence: finding.evidence,
  });

  const siblingRows = await db<
    {
      id: string;
      status: string;
      severity: string;
      location: Record<string, unknown> | null;
      evidence: Record<string, unknown> | null;
      total: number;
      active_total: number;
    }[]
  >`
    select f.id, f.status, f.severity, f.location, f.evidence,
           count(*) over()::int as total,
           count(*) filter (where f.status in ('open', 'triaged', 'awaiting_promotion')) over()::int as active_total
    from findings f
    where f.asset_id = ${finding.asset_id}
      and f.source = ${finding.source}
      and f.rule_id = ${finding.rule_id}
      ${
        sharedMeta.packageName === null
          ? db``
          : db`and lower(coalesce(f.evidence ->> 'package', f.location ->> 'package', '')) = ${sharedMeta.packageName.toLowerCase()}`
      }
    order by coalesce(f.location ->> 'path', f.evidence ->> 'path', '') asc, f.id asc
    limit ${SHARED_REMEDIATION_PATHS_LIMIT}`;

  const matchingCount = Math.max(1, siblingRows[0]?.total ?? 1);
  const activeCount =
    siblingRows[0]?.active_total ?? (ACTIVE_STATUS_SET.has(finding.status) ? 1 : 0);
  const paths =
    siblingRows.length > 0
      ? siblingRows.map((row) => ({
          finding_id: row.id,
          path: untrusted(extractFindingPath(row.location, row.evidence, finding.asset_key)),
          status: z.enum(FINDING_STATUSES).parse(row.status),
          severity: z.enum(SEVERITIES).parse(row.severity),
        }))
      : [
          {
            finding_id: finding.id,
            path: untrusted(
              extractFindingPath(finding.location, finding.evidence, finding.asset_key)
            ),
            status: finding.status,
            severity: finding.severity,
          },
        ];

  return findingVerificationSchema.parse({
    last_observed_commit: lastObservedCommit,
    watched_branches: watchedBranches,
    seen_branches: seenBranches,
    relevant_engine: engineInfo.engine,
    last_successful_engine_run: lastSuccessfulRun,
    failed_or_skipped_coverage: coverageGaps,
    next_scheduled_check: nextScheduledCheck,
    closure_mode: engineInfo.closureMode,
    closure_mode_reason: engineInfo.closureModeReason,
    repository_state: repositoryState,
    deployed_state: buildDeployedState({
      deploymentStatus: finding.deployment_status,
      prodSha,
      stagingSha,
      lastObservedCommit,
    }),
    closure_evidence: parseClosureEvidence(finding.closure_evidence),
    verified_absent_at: finding.verified_absent_at,
    reopened_at: finding.reopened_at,
    sla_reopen_policy: slaReopenPolicyText(finding.reopened_at),
    fresh_review_required: finding.fresh_review_required,
    fresh_review_reason: finding.fresh_review_reason,
    shared_remediation: {
      group_key: sharedMeta.groupKey,
      label: sharedMeta.label,
      matching_count: matchingCount,
      active_count: activeCount,
      paths,
    },
  });
}

export interface FindingListVerificationRow {
  id: string;
  asset_id: string;
  asset_key: string;
  asset_kind: string;
  parent_key: string | null;
  source: string;
  rule_id: string;
  status: FindingStatus;
  location: Record<string, unknown> | null;
  evidence: Record<string, unknown> | null;
  seen_on: Record<string, unknown>;
  reopened_at: Date | null;
  verified_absent_at: Date | null;
  fresh_review_required: boolean;
  fresh_review_reason: string | null;
  is_intake_report: boolean;
  repo_enabled: boolean | null;
  repo_branches: string[] | null;
}

/** Batch-computes compact verification summaries for a page of `findings.search` rows. */
export async function buildFindingVerificationSummaries(
  db: TransactionSql,
  rows: readonly FindingListVerificationRow[]
): Promise<Map<string, FindingVerificationSummary>> {
  const result = new Map<string, FindingVerificationSummary>();
  if (rows.length === 0) return result;

  // Batch count shared remediation siblings per (asset_id, source, rule_id, package).
  const assetIds = [...new Set(rows.map((r) => r.asset_id))];
  const ruleIds = [...new Set(rows.map((r) => r.rule_id))];
  const countRows = await db<
    { asset_id: string; source: string; rule_id: string; pkg: string; total: number }[]
  >`
    select asset_id, source, rule_id,
           lower(coalesce(evidence ->> 'package', location ->> 'package', '')) as pkg,
           count(*)::int as total
    from findings
    where asset_id = any(${assetIds}::uuid[])
      and rule_id = any(${ruleIds}::text[])
    group by asset_id, source, rule_id, 4`;

  const exactCounts = new Map<string, number>();
  const ruleCounts = new Map<string, number>();
  for (const row of countRows) {
    const exactKey = `${row.asset_id}|${row.source}|${row.rule_id}|${row.pkg}`;
    exactCounts.set(exactKey, row.total);
    const ruleKey = `${row.asset_id}|${row.source}|${row.rule_id}`;
    ruleCounts.set(ruleKey, (ruleCounts.get(ruleKey) ?? 0) + row.total);
  }

  for (const row of rows) {
    const engineInfo = resolveFindingEngine({
      source: row.source,
      rule_id: row.rule_id,
      is_intake_report: row.is_intake_report,
      asset_kind: row.asset_kind,
    });
    const shared = sharedRemediationKeyOf({
      assetKey: row.asset_key,
      source: row.source,
      ruleId: row.rule_id,
      location: row.location,
      evidence: row.evidence,
    });
    const count =
      shared.packageName !== null
        ? (exactCounts.get(
            `${row.asset_id}|${row.source}|${row.rule_id}|${shared.packageName.toLowerCase()}`
          ) ?? 1)
        : (ruleCounts.get(`${row.asset_id}|${row.source}|${row.rule_id}`) ?? 1);

    const seenBranches = Object.keys(row.seen_on);
    const hasProd = seenBranches.some((b) => PRODUCTION_BRANCHES.has(b));
    let repositoryState: RepositoryVerificationState;
    if (engineInfo.targetKind === 'repo' && row.repo_enabled !== true) {
      repositoryState = 'unwatched';
    } else if (row.status === 'fixed' || row.verified_absent_at !== null) {
      repositoryState = 'clean_all_watched';
    } else if (row.status === 'awaiting_promotion') {
      repositoryState = 'awaiting_promotion';
    } else if (hasProd) {
      repositoryState = 'open_on_production';
    } else if (seenBranches.length > 0) {
      repositoryState = 'open_on_production';
    } else {
      repositoryState = 'stale_or_partial_coverage';
    }

    const rawPath = extractFindingPath(row.location, row.evidence, row.asset_key);
    result.set(
      row.id,
      findingVerificationSummarySchema.parse({
        relevant_engine: engineInfo.engine,
        closure_mode: engineInfo.closureMode,
        repository_state: repositoryState,
        reopened_at: row.reopened_at,
        verified_absent_at: row.verified_absent_at,
        fresh_review_required: row.fresh_review_required,
        fresh_review_reason: row.fresh_review_reason,
        shared_remediation_group_key: shared.groupKey,
        shared_remediation_count: Math.max(1, count),
        path: rawPath === row.asset_key ? null : untrusted(rawPath),
      })
    );
  }

  return result;
}

async function requireActiveAdmin(ctx: HandlerCtx): Promise<void> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
}

const queuedRecheckJobSchema = z.object({
  id: z.guid(),
  kind: z.enum(SCAN_KINDS),
  repo: repoNameSchema.nullable(),
  branch: z.string().nullable(),
  state: z.enum(JOB_STATES),
  deduplicated: z.boolean(),
});

function toQueuedRecheckJob(
  job: { id: string; kind: string; state: string; deduplicated: boolean },
  repo: string | null,
  branch: string | null
): z.infer<typeof queuedRecheckJobSchema> {
  return queuedRecheckJobSchema.parse({
    id: job.id,
    kind: job.kind,
    repo,
    branch,
    state: job.state,
    deduplicated: job.deduplicated,
  });
}

export const findingsRecheckOutputSchema = z.object({
  finding_id: z.guid(),
  queued_jobs: z.array(queuedRecheckJobSchema),
  progress_url: z.string(),
  manual_only_reason: z.string().nullable(),
});

export const findingsRecheck = defineCapability({
  name: 'findings.recheck',
  title: 'Recheck one finding',
  description:
    'Queues a scoped verification scan for the finding relevant engine across the requested branch or all watched branches of its watched repository (or watched domain). Returns manual_only_reason with zero queued jobs for manual-review-only findings such as git history, deep analysis, or imported CI reports. Requires an active administrator session.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    finding_id: z.guid(),
    commit: z.string().regex(COMMIT_SHA_RE, 'Commit must be a 7-64 character hex SHA').optional(),
    branch: branchSchema.optional(),
  }),
  output: findingsRecheckOutputSchema,
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const { db } = ctx;
    const call = { db, actor: ctx.actor, now: ctx.now() };

    const [row] = await db<
      {
        id: string;
        source: string;
        rule_id: string;
        asset_key: string;
        asset_kind: string;
        parent_key: string | null;
        is_intake: boolean;
      }[]
    >`
      select f.id, f.source, f.rule_id, a.key as asset_key, a.kind as asset_kind,
             parent.key as parent_key,
             exists(select 1 from intake_entries e where e.finding_id = f.id) as is_intake
      from findings f
      join assets a on a.id = f.asset_id
      left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'
      where f.id = ${input.finding_id}`;

    if (row === undefined) {
      throw new PanoptesError('not_found', 'No matching finding.');
    }

    const engineInfo = resolveFindingEngine({
      source: row.source,
      rule_id: row.rule_id,
      is_intake_report: row.is_intake,
      asset_kind: row.asset_kind,
    });

    if (engineInfo.closureMode === 'manual_review_only' || engineInfo.scanKind === null) {
      return {
        finding_id: row.id,
        queued_jobs: [],
        progress_url: '/jobs',
        manual_only_reason: engineInfo.closureModeReason,
      };
    }

    const queued: z.infer<typeof queuedRecheckJobSchema>[] = [];

    if (engineInfo.targetKind === 'domain') {
      const domain = row.asset_key.startsWith('domain:') ? row.asset_key.slice(7) : null;
      if (domain === null) {
        throw new PanoptesError('not_found', 'No watched domain corresponds to this finding.');
      }
      const [watchedDomain] = await db<{ name: string }[]>`
        select name from domains where name = ${domain}`;
      if (watchedDomain === undefined) {
        throw new PanoptesError('not_found', 'Domain is not watched; add it before rechecking.');
      }
      const descriptor =
        engineInfo.scanKind === PQC_TLS_PROBE
          ? pqcTlsProbeJob(watchedDomain.name)
          : engineInfo.scanKind === NUCLEI_PASSIVE_SCAN
            ? nucleiPassiveJob(watchedDomain.name)
            : surfaceCheckJob(watchedDomain.name);
      const job = await enqueueScanJob(call, descriptor);
      queued.push(toQueuedRecheckJob(job, null, null));
      return {
        finding_id: row.id,
        queued_jobs: queued,
        progress_url: '/jobs',
        manual_only_reason: null,
      };
    }

    if (engineInfo.targetKind === 'desk') {
      if (engineInfo.scanKind === HOSTED_DRIFT) {
        const job = await enqueueScanJob(call, hostedDriftJob());
        queued.push(toQueuedRecheckJob(job, null, null));
      }
      return {
        finding_id: row.id,
        queued_jobs: queued,
        progress_url: '/jobs',
        manual_only_reason: queued.length === 0 ? engineInfo.closureModeReason : null,
      };
    }

    // Repository-targeted finding: verify watched & enabled.
    const repoName = repoNameFromAssetKeys(row.asset_key, row.parent_key);
    if (repoName === null) {
      throw new PanoptesError('not_found', 'No watched repository corresponds to this finding.');
    }
    const [repo] = await db<{ name: string; url: string; branches: string[]; enabled: boolean }[]>`
      select name, url, branches, enabled from repos where name = ${repoName}`;
    if (repo === undefined) {
      throw new PanoptesError(
        'not_found',
        'Repository is not watched; add it in Repositories & scans before rechecking.'
      );
    }
    if (!repo.enabled) {
      throw new PanoptesError(
        'conflict',
        'This repository is paused; resume it before rechecking.'
      );
    }

    const watchable = repo.branches.filter(isWatchableBranch);
    if (watchable.length === 0) {
      throw new PanoptesError('conflict', 'This repository has no watchable branches configured.');
    }

    let targetBranches: string[];
    if (input.branch !== undefined) {
      if (!watchable.includes(input.branch)) {
        throw new PanoptesError(
          'invalid_input',
          'Requested branch is not watched on this repository.'
        );
      }
      targetBranches = [input.branch];
    } else {
      targetBranches = watchable;
    }

    if (engineInfo.scanKind === CODE_SCAN) {
      for (const branch of targetBranches) {
        const job = await enqueueScanJob(call, codeScanJob(repo.name, branch));
        queued.push(toQueuedRecheckJob(job, repo.name, branch));
      }
    } else if (engineInfo.scanKind === PQC_SCAN) {
      for (const branch of targetBranches) {
        const job = await enqueueScanJob(call, pqcScanJob(repo.name, branch));
        queued.push(toQueuedRecheckJob(job, repo.name, branch));
      }
    } else if (engineInfo.scanKind === INTEL_MATCH || engineInfo.scanKind === INVENTORY_SYNC) {
      for (const branch of targetBranches) {
        const job = await enqueueScanJob(call, syncJob(repo.name, branch));
        queued.push(toQueuedRecheckJob(job, repo.name, branch));
      }
      if (engineInfo.scanKind === INTEL_MATCH) {
        const match = await enqueueScanJob(call, matchJob(repo.name));
        queued.push(toQueuedRecheckJob(match, repo.name, null));
      }
    } else if (engineInfo.scanKind === DEPENDABOT_CHECK) {
      if (githubRepoOf(repo.url) === undefined) {
        throw new PanoptesError(
          'conflict',
          'Repository settings checks apply only to watched GitHub repositories.'
        );
      }
      const job = await enqueueScanJob(call, dependabotJob(repo.name));
      queued.push(toQueuedRecheckJob(job, repo.name, null));
    } else if (engineInfo.scanKind === SUPPLY_CHECK) {
      const job = await enqueueScanJob(call, supplyCheckJob(repo.name));
      queued.push(toQueuedRecheckJob(job, repo.name, null));
    } else if (engineInfo.scanKind === IMAGES_SCAN) {
      const job = await enqueueScanJob(call, imagesScanJob(repo.name));
      queued.push(toQueuedRecheckJob(job, repo.name, null));
    } else if (engineInfo.scanKind === CIEM_SCAN) {
      for (const branch of targetBranches) {
        const job = await enqueueScanJob(call, ciemJob(repo.name, branch));
        queued.push(toQueuedRecheckJob(job, repo.name, branch));
      }
    } else if (engineInfo.scanKind === DSPM_SCAN) {
      for (const branch of targetBranches) {
        const job = await enqueueScanJob(call, dspmJob(repo.name, branch));
        queued.push(toQueuedRecheckJob(job, repo.name, branch));
      }
    } else if (engineInfo.scanKind === PULLS_SCAN) {
      if (githubRepoOf(repo.url) === undefined) {
        throw new PanoptesError(
          'conflict',
          'Pull request scans apply only to watched GitHub repositories.'
        );
      }
      const job = await enqueueScanJob(call, pullsScanJob(repo.name));
      queued.push(toQueuedRecheckJob(job, repo.name, null));
    }

    return {
      finding_id: row.id,
      queued_jobs: queued,
      progress_url: '/jobs',
      manual_only_reason: null,
    };
  },
});
