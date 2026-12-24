// Remote CI gate policy constants, records, and deterministic trigger/verdict/diff-hash helpers.
import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
  DEEP_AUDIT_SKILL_VERSION,
  DEEP_AUDIT_TRIGGER_SOURCES,
  type DeepAuditRunState,
  type DeepAuditTriggerSource,
  type DeepAuditVerdict,
} from './deep-audit.js';
import type { Severity } from './enums.js';
import { isRepoName } from './scanner.js';

export { DEEP_AUDIT_TRIGGER_SOURCES, type DeepAuditTriggerSource };

export const CI_GATE_FAIL_ON_LEVELS = ['critical', 'high', 'medium', 'low', 'none'] as const;
export type CiGateFailOnLevel = (typeof CI_GATE_FAIL_ON_LEVELS)[number];

export const CI_LLM_AUDIT_MODES = [
  'off',
  'manual_label',
  'risk_triggered',
  'every_pr',
  'release_branch_only',
] as const;
export type CiLlmAuditMode = (typeof CI_LLM_AUDIT_MODES)[number];

export const CI_LLM_AUDIT_BLOCK_ON = [
  'advisory',
  'confirmed_critical',
  'confirmed_high_critical',
] as const;
export type CiLlmAuditBlockOn = (typeof CI_LLM_AUDIT_BLOCK_ON)[number];

export const CI_GATE_AUDIT_VERDICTS = [
  'pass',
  'fail',
  'advisory',
  'budget_capped',
  'pending',
  'failed',
] as const;
export type CiAuditGateVerdict = (typeof CI_GATE_AUDIT_VERDICTS)[number];

export const CI_GATE_ALLOWED_ENGINES = [
  'opengrep',
  'gitleaks',
  'kingfisher',
  'trivy',
  'osv-scanner',
  'zizmor',
  'actionlint',
  'pqc',
  'agent-guard',
  'auth-parity',
  'intent-drift',
  'attack-delta',
  'hndl-pqc',
] as const;
export type CiGateEngine = (typeof CI_GATE_ALLOWED_ENGINES)[number];

export const DEFAULT_CI_GATE_ENGINES: readonly string[] = Object.freeze([
  'opengrep',
  'gitleaks',
  'trivy',
  'zizmor',
  'actionlint',
  'pqc',
  'agent-guard',
  'auth-parity',
  'hndl-pqc',
]);

export const DEFAULT_SENSITIVE_PATHS: readonly string[] = Object.freeze([
  'auth',
  'middleware',
  'sql',
  'migrations',
  'billing',
  'webhook',
  'crypto',
  'iam',
  'rbac',
  'rls',
  'security',
  'session',
  'oidc',
  'token',
]);

export const DEFAULT_RELEASE_BRANCHES: readonly string[] = Object.freeze([
  'main',
  'master',
  'production',
  'release',
]);

export const CI_AUDIT_PER_PR_BUDGET_DEFAULT_MICROS = 500_000;
export const CI_AUDIT_PER_PR_BUDGET_MAX_MICROS = 25_000_000;
export const CI_AUDIT_MONTHLY_BUDGET_DEFAULT_MICROS = 15_000_000;
export const CI_AUDIT_MONTHLY_BUDGET_MAX_MICROS = 100_000_000;

export interface CiGatePolicyConfig {
  readonly enabled: boolean;
  readonly engines: readonly string[];
  readonly fail_on: CiGateFailOnLevel;
  readonly fail_on_partial_engine: boolean;
  readonly fail_on_new_attack_paths: boolean;
  readonly fail_on_toxic_combinations: boolean;
  readonly fail_on_reachable_only: boolean;
  readonly honor_risk_exceptions: boolean;
  readonly honor_vex_not_affected: boolean;
  readonly fail_on_license_violation: boolean;
  readonly post_pr_comment: boolean;
  readonly include_fix_hints: boolean;
  readonly llm_audit_mode: CiLlmAuditMode;
  readonly llm_audit_trigger_label: string;
  readonly llm_audit_sensitive_paths: readonly string[];
  readonly llm_audit_per_pr_budget_micros: number;
  readonly llm_audit_monthly_budget_micros: number;
  readonly llm_audit_block_on: CiLlmAuditBlockOn;
  readonly llm_audit_allow_forks: boolean;
  readonly llm_audit_release_branches: readonly string[];
}

export const DEFAULT_CI_GATE_POLICY: CiGatePolicyConfig = Object.freeze({
  enabled: true,
  engines: DEFAULT_CI_GATE_ENGINES,
  fail_on: 'high',
  fail_on_partial_engine: true,
  fail_on_new_attack_paths: false,
  fail_on_toxic_combinations: false,
  fail_on_reachable_only: false,
  honor_risk_exceptions: true,
  honor_vex_not_affected: false,
  fail_on_license_violation: false,
  post_pr_comment: true,
  include_fix_hints: true,
  llm_audit_mode: 'off',
  llm_audit_trigger_label: 'panoptes-audit',
  llm_audit_sensitive_paths: DEFAULT_SENSITIVE_PATHS,
  llm_audit_per_pr_budget_micros: CI_AUDIT_PER_PR_BUDGET_DEFAULT_MICROS,
  llm_audit_monthly_budget_micros: CI_AUDIT_MONTHLY_BUDGET_DEFAULT_MICROS,
  llm_audit_block_on: 'advisory',
  llm_audit_allow_forks: false,
  llm_audit_release_branches: DEFAULT_RELEASE_BRANCHES,
});

const policyRepoSchema = z.union([z.literal('*'), z.string().refine(isRepoName)]);

const ciGatePolicyRow = z.object({
  id: z.guid(),
  repo: policyRepoSchema,
  enabled: z.boolean(),
  engines: z.array(z.string()),
  fail_on: z.enum(CI_GATE_FAIL_ON_LEVELS),
  fail_on_partial_engine: z.boolean(),
  fail_on_new_attack_paths: z.boolean(),
  fail_on_toxic_combinations: z.boolean(),
  fail_on_reachable_only: z.boolean(),
  honor_risk_exceptions: z.boolean(),
  honor_vex_not_affected: z.boolean(),
  fail_on_license_violation: z.boolean(),
  post_pr_comment: z.boolean(),
  include_fix_hints: z.boolean(),
  llm_audit_mode: z.enum(CI_LLM_AUDIT_MODES),
  llm_audit_trigger_label: z.string().min(1).max(80),
  llm_audit_sensitive_paths: z.array(z.string()),
  llm_audit_per_pr_budget_micros: z.int().min(0).max(CI_AUDIT_PER_PR_BUDGET_MAX_MICROS),
  llm_audit_monthly_budget_micros: z.int().min(0).max(CI_AUDIT_MONTHLY_BUDGET_MAX_MICROS),
  llm_audit_block_on: z.enum(CI_LLM_AUDIT_BLOCK_ON),
  llm_audit_allow_forks: z.boolean(),
  llm_audit_release_branches: z.array(z.string()),
  updated_by_account_id: z.guid().nullable(),
  created_at: z.date(),
  updated_at: z.date(),
});

export const ciGatePolicySchema = ciGatePolicyRow;
export type CiGatePolicyRow = z.output<typeof ciGatePolicySchema>;
export const ciGatePolicyFromRow = (input: unknown): CiGatePolicyRow =>
  ciGatePolicyRow.parse(input);

export const ciGatePolicyRecords = {
  ci_gate_policies: {
    row: ciGatePolicyRow,
    schema: ciGatePolicySchema,
    fromRow: ciGatePolicyFromRow,
    untrusted: [],
  },
} as const;

export interface EvaluateLlmAuditTriggerInput {
  readonly policy: Pick<
    CiGatePolicyConfig,
    | 'llm_audit_mode'
    | 'llm_audit_trigger_label'
    | 'llm_audit_sensitive_paths'
    | 'llm_audit_allow_forks'
    | 'llm_audit_release_branches'
  > & { readonly enabled?: boolean };
  readonly is_fork: boolean;
  readonly pr_labels: readonly string[];
  readonly target_branch: string;
  readonly changed_files: readonly string[];
  readonly has_risk_signal: boolean;
}

export interface LlmAuditTriggerDecision {
  readonly should_run: boolean;
  readonly reason: string;
  readonly matched_paths: string[];
}

function findMatchedSensitivePaths(
  changedFiles: readonly string[],
  sensitivePaths: readonly string[]
): string[] {
  const keywords = sensitivePaths
    .map((item) => item.trim().replaceAll('\\', '/').toLowerCase())
    .filter((item) => item.length > 0);
  if (keywords.length === 0 || changedFiles.length === 0) return [];
  const matched: string[] = [];
  const seen = new Set<string>();
  for (const rawPath of changedFiles) {
    const normalized = rawPath.trim().replaceAll('\\', '/');
    if (normalized === '' || seen.has(normalized)) continue;
    const lowered = normalized.toLowerCase();
    if (keywords.some((kw) => lowered.includes(kw))) {
      seen.add(normalized);
      matched.push(normalized);
    }
  }
  return matched;
}

function normalizeBranchName(branch: string): string {
  const trimmed = branch.trim();
  const stripped = trimmed.startsWith('refs/heads/')
    ? trimmed.slice('refs/heads/'.length)
    : trimmed;
  return stripped.toLowerCase();
}

function matchesReleaseBranch(targetBranch: string, releaseBranches: readonly string[]): boolean {
  const target = normalizeBranchName(targetBranch);
  if (target === '') return false;
  for (const candidate of releaseBranches) {
    const normalized = normalizeBranchName(candidate);
    if (normalized === '') continue;
    if (target === normalized || target.startsWith(`${normalized}/`)) {
      return true;
    }
  }
  return false;
}

function hasTriggerLabel(prLabels: readonly string[], triggerLabel: string): boolean {
  const expected = triggerLabel.trim().toLowerCase();
  if (expected === '') return false;
  return prLabels.some((label) => label.trim().toLowerCase() === expected);
}

/**
 * Pure deterministic policy evaluator deciding whether a CI pull request should trigger
 * a budgeted cloudflare/security-audit-skill diff review.
 *
 * Security invariants:
 * - Policy disabled or `llm_audit_mode === 'off'` always returns `should_run: false`.
 * - Fork PRs are strictly rejected unless `policy.llm_audit_allow_forks === true`.
 */
export function evaluateLlmAuditTrigger(
  input: EvaluateLlmAuditTriggerInput
): LlmAuditTriggerDecision {
  const { policy } = input;
  const matchedPaths = findMatchedSensitivePaths(
    input.changed_files,
    policy.llm_audit_sensitive_paths
  );

  if (policy.enabled === false) {
    return { should_run: false, reason: 'policy_disabled', matched_paths: [] };
  }
  if (policy.llm_audit_mode === 'off') {
    return { should_run: false, reason: 'mode_off', matched_paths: [] };
  }
  if (input.is_fork && !policy.llm_audit_allow_forks) {
    return { should_run: false, reason: 'fork_pr_disallowed', matched_paths: [] };
  }

  switch (policy.llm_audit_mode) {
    case 'manual_label':
      if (hasTriggerLabel(input.pr_labels, policy.llm_audit_trigger_label)) {
        return { should_run: true, reason: 'manual_label_matched', matched_paths: matchedPaths };
      }
      return { should_run: false, reason: 'manual_label_missing', matched_paths: matchedPaths };

    case 'risk_triggered':
      if (hasTriggerLabel(input.pr_labels, policy.llm_audit_trigger_label)) {
        return { should_run: true, reason: 'risk_triggered_label', matched_paths: matchedPaths };
      }
      if (input.has_risk_signal) {
        return { should_run: true, reason: 'risk_triggered_signal', matched_paths: matchedPaths };
      }
      if (matchedPaths.length > 0) {
        return {
          should_run: true,
          reason: 'risk_triggered_sensitive_paths',
          matched_paths: matchedPaths,
        };
      }
      return { should_run: false, reason: 'risk_triggered_no_match', matched_paths: [] };

    case 'every_pr':
      return { should_run: true, reason: 'every_pr', matched_paths: matchedPaths };

    case 'release_branch_only':
      if (matchesReleaseBranch(input.target_branch, policy.llm_audit_release_branches)) {
        return {
          should_run: true,
          reason: 'release_branch_matched',
          matched_paths: matchedPaths,
        };
      }
      return {
        should_run: false,
        reason: 'target_branch_not_release',
        matched_paths: matchedPaths,
      };
  }
}

export interface EvaluateCiAuditGateVerdictInput {
  readonly block_on: CiLlmAuditBlockOn;
  readonly state: DeepAuditRunState;
  readonly findings: readonly {
    readonly verdict: DeepAuditVerdict;
    readonly severity: Severity;
  }[];
}

function isBlockingConfirmedFinding(
  blockOn: CiLlmAuditBlockOn,
  finding: { readonly verdict: DeepAuditVerdict; readonly severity: Severity }
): boolean {
  if (finding.verdict !== 'confirmed') return false;
  if (blockOn === 'confirmed_critical') return finding.severity === 'critical';
  if (blockOn === 'confirmed_high_critical') {
    return finding.severity === 'critical' || finding.severity === 'high';
  }
  return false;
}

/**
 * Pure deterministic CI gate verdict evaluator for deep audit runs.
 *
 * Strict invariant: ONLY two-pass verified `verdict === 'confirmed'` findings matching `block_on`
 * (`confirmed_critical` -> critical; `confirmed_high_critical` -> critical or high) can produce
 * `'fail'`. `primitive`, `refuted`, `not_security`, `unclear`, and `budget_capped` never trigger
 * `'fail'` unless a confirmed blocking finding was already verified before the cap.
 */
export function evaluateCiAuditGateVerdict(
  input: EvaluateCiAuditGateVerdictInput
): CiAuditGateVerdict {
  if (input.state === 'queued' || input.state === 'running') {
    return 'pending';
  }

  if (input.findings.some((finding) => isBlockingConfirmedFinding(input.block_on, finding))) {
    return 'fail';
  }

  if (input.state === 'failed') {
    return 'failed';
  }
  if (input.state === 'budget_capped') {
    return 'budget_capped';
  }

  const hasAnyConfirmed = input.findings.some((finding) => finding.verdict === 'confirmed');
  if (hasAnyConfirmed) {
    return 'advisory';
  }
  return 'pass';
}

export interface ComputeAuditDiffHashInput {
  readonly repo: string;
  readonly base_sha?: string | null | undefined;
  readonly head_sha?: string | null | undefined;
  readonly diff_text: string;
  readonly skill_version?: string | undefined;
}

/**
 * Computes a deterministic, length-delimited SHA-256 hex digest for diff-hash caching
 * across repeated CI runs on an unchanged PR diff and vendored skill revision.
 */
export function computeAuditDiffHash(input: ComputeAuditDiffHashInput): string {
  const normalizedDiff = input.diff_text.replace(/\r\n/g, '\n');
  const fields = [
    'panoptes-ci-audit-diff-v1',
    input.repo.trim(),
    (input.base_sha ?? '').trim().toLowerCase(),
    (input.head_sha ?? '').trim().toLowerCase(),
    (input.skill_version ?? DEEP_AUDIT_SKILL_VERSION).trim().toLowerCase(),
    normalizedDiff,
  ];
  const hash = createHash('sha256');
  for (const field of fields) {
    hash.update(String(Buffer.byteLength(field, 'utf8')));
    hash.update(':');
    hash.update(field);
    hash.update('\0');
  }
  return hash.digest('hex');
}
