export const DEFAULT_CI_GATE_ENGINES: readonly string[];
export const SUPPORTED_CI_GATE_ENGINES: readonly string[];
export const CI_GATE_FAIL_ON_LEVELS: readonly ('critical' | 'high' | 'medium' | 'low' | 'none')[];
export const CI_LLM_AUDIT_MODES: readonly (
  'off' | 'manual_label' | 'risk_triggered' | 'every_pr' | 'release_branch_only'
)[];
export const CI_LLM_AUDIT_BLOCK_ON: readonly (
  'advisory' | 'confirmed_critical' | 'confirmed_high_critical'
)[];
export const MAX_RESPONSE_BYTES: number;
export const DEFAULT_REQUEST_TIMEOUT_MS: number;
export const DEFAULT_POLL_INTERVAL_MS: number;
export const MAX_POLL_INTERVAL_MS: number;
export const DEFAULT_AUDIT_TIMEOUT_SECONDS: number;

export class CiGateUsageError extends Error {
  exitCode: 2;
  constructor(message: string);
}

export class CiGateHttpError extends Error {
  status: number;
  constructor(message: string, status: number);
}

export type CiGateFailOn = 'critical' | 'high' | 'medium' | 'low' | 'none';
export type CiLlmAuditMode =
  'off' | 'manual_label' | 'risk_triggered' | 'every_pr' | 'release_branch_only';
export type CiLlmAuditBlockOn = 'advisory' | 'confirmed_critical' | 'confirmed_high_critical';

export interface RemoteCiPolicyConfig {
  enabled: boolean;
  engines: string[];
  fail_on: CiGateFailOn;
  fail_on_partial_engine: boolean;
  fail_on_new_attack_paths: boolean;
  fail_on_toxic_combinations: boolean;
  fail_on_reachable_only: boolean;
  honor_risk_exceptions: boolean;
  honor_vex_not_affected: boolean;
  post_pr_comment: boolean;
  include_fix_hints: boolean;
  llm_audit_mode: CiLlmAuditMode;
  llm_audit_trigger_label: string;
  llm_audit_sensitive_paths: string[];
  llm_audit_per_pr_budget_micros: number;
  llm_audit_monthly_budget_micros: number;
  llm_audit_block_on: CiLlmAuditBlockOn;
  llm_audit_allow_forks: boolean;
  llm_audit_release_branches: string[];
  monthly_spent_micros: number;
  monthly_remaining_micros: number;
  ci_runs_this_month?: number;
}

export interface RemoteActiveRiskException {
  finding_id: string;
  rule_id: string;
  path: string;
  expires_at: string;
  reason: string;
}

export interface RemoteCiPolicyResult {
  repo: string;
  inherited_from_default: boolean;
  policy: RemoteCiPolicyConfig;
  active_exceptions: RemoteActiveRiskException[];
  vex_not_affected_ids: string[];
  model_ready: boolean;
  active_provider: string | null;
  skill_version: string;
  skill_commit: string;
}

export interface AdjustableFinding {
  engine?: string;
  ruleId?: string;
  rule_id?: string;
  severity: string;
  path: string;
  startLine?: number;
  title?: string;
  message?: string;
  remediation?: string;
  dedupKey?: string;
  category?: string;
  reachability?: string | { status?: string };
  kev?: boolean;
  isKev?: boolean;
  is_kev?: boolean;
  cisa_kev?: boolean;
  kev_added_at?: string | null;
  tags?: readonly string[];
  evidence?: Record<string, unknown>;
  properties?: Record<string, unknown>;
}

export interface AdjustedFinding extends AdjustableFinding {
  nonBlocking: boolean;
  status?: string;
  advisory?: boolean;
  advisoryReason?: string;
  policyAdjustment?: string;
  riskException?: RemoteActiveRiskException;
  vexAdvisory?: {
    status: 'not_affected';
    matchedIds: string[];
    downgraded: boolean;
    note: string;
  };
}

export interface RemotePolicyAdjustmentResult {
  findings: AdjustedFinding[];
  blockingFindings: AdjustedFinding[];
  blockingCount: number;
  totalCount: number;
  passed: boolean;
  failOn: CiGateFailOn;
  acceptedExceptions: Array<RemoteActiveRiskException & { severity: string; startLine?: number }>;
  vexAnnotatedCount: number;
  vexDowngradedCount: number;
  reachabilityDowngradedCount: number;
}

export interface LlmAuditFinding {
  id: string;
  verdict: string;
  severity: string;
  confidence: string;
  title: string;
  file_path: string;
  line: number | null;
  category: string | null;
  summary: string | null;
}

export interface BudgetedLlmAuditResult {
  status: string;
  verdict: string;
  reason: string | null;
  matched_paths: string[];
  run_id: string | null;
  block_on: string | null;
  spent_micros: number;
  spent_usd: string;
  budget_micros: number;
  monthly_spent_micros: number;
  monthly_budget_micros: number;
  confirmed_count: number;
  primitive_count: number;
  refuted_count: number;
  unclear_count: number;
  findings: LlmAuditFinding[];
  timed_out: boolean;
  warning?: string;
}

export interface DeterministicSummaryItem {
  engine: string;
  rule_id: string;
  severity: string;
  path: string;
  line?: number;
}

export interface GithubEventMetadata {
  prNumber: number | null;
  prLabels: string[];
  isFork: boolean;
  baseBranch: string;
  baseSha: string;
  headSha: string;
}

export interface CiGateDeps {
  fetch?: typeof fetch;
  now?: Date | string | number | (() => Date | number);
  nowMs?: () => number;
  sleep?: (ms: number) => Promise<void>;
  execGit?: (cwd: string, args: readonly string[]) => string;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  stdout?: { write(chunk: string): unknown };
  stderr?: { write(chunk: string): unknown };
}

export function scrubSecretText(value: unknown, token?: string, maxLen?: number): string;
export function validatePanoptesUrl(rawUrl: string, label?: string): string;
export function formatMicrosToUsd(micros: number): string;
export function fetchRemoteCiPolicy(
  params: {
    url: string;
    token: string;
    repo: string;
    requestTimeoutMs?: number;
  },
  deps?: CiGateDeps
): Promise<RemoteCiPolicyResult>;
export function applyRemotePolicyAdjustments(params?: {
  findings?: readonly AdjustableFinding[];
  policy?: Partial<RemoteCiPolicyConfig>;
  activeExceptions?: readonly RemoteActiveRiskException[];
  vexNotAffectedIds?: readonly string[];
  now?: Date | string | number;
}): RemotePolicyAdjustmentResult;
export function computeGitDiffHash(
  params: {
    cwd?: string;
    baseRef: string;
    headRef?: string;
    skillVersion?: string;
  },
  deps?: Pick<CiGateDeps, 'execGit'>
): string;
export function extractDeterministicSummary(
  findings?: readonly AdjustableFinding[],
  maxItems?: number
): DeterministicSummaryItem[];
export function detectRiskSignal(params?: {
  findings?: readonly AdjustableFinding[];
  attackDelta?: Record<string, unknown> | null;
}): boolean;
export function runBudgetedLlmAudit(
  params: {
    url: string;
    token: string;
    repo: string;
    branch: string;
    baseBranch: string;
    baseSha?: string;
    headSha?: string;
    prNumber?: number;
    isFork?: boolean;
    prLabels?: readonly string[];
    changedFiles?: readonly string[];
    diffHash?: string;
    hasRiskSignal?: boolean;
    forceMode?: 'policy' | 'request';
    deterministicSummary?: readonly DeterministicSummaryItem[];
    timeoutSeconds?: number;
    pollIntervalMs?: number;
    wait?: boolean;
    requestTimeoutMs?: number;
  },
  deps?: CiGateDeps
): Promise<BudgetedLlmAuditResult>;
export function readGithubEventMetadata(eventPath?: string): GithubEventMetadata;
export function formatPolicyReport(result: RemoteCiPolicyResult): string;
export function formatAuditReport(result: BudgetedLlmAuditResult): string;
export function usageText(): string;
export function runCiGateCli(argv?: readonly string[], deps?: CiGateDeps): Promise<number>;
