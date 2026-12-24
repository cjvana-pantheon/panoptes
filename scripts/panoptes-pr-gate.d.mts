export const PR_GATE_STICKY_MARKER: '<!-- panoptes-pr-gate -->';
export const PR_GATE_MAX_INLINE_FINDINGS: number;
export const PR_GATE_MAX_COLLAPSIBLE_FINDINGS: number;
export const LOCKFILE_BASENAMES: readonly string[];
export const MANIFEST_BASENAMES: readonly string[];

export class PrGateUsageError extends Error {
  exitCode: 2;
  constructor(message: string);
}

export interface GitChangedFilesResult {
  mode: 'diff' | 'staged';
  ref: string | null;
  baseCommit: string | null;
  changedFiles: string[];
  changedFilesScanned: number;
  hasLockfileChange: boolean;
}

export interface DiffFilterResult<T> {
  findings: T[];
  totalBeforeFilter: number;
  filteredOutCount: number;
  changedFilesScanned: number;
  hasLockfileChange: boolean;
}

export interface PrMarkdownFinding {
  severity: string;
  engine?: string;
  ruleId: string;
  path: string;
  startLine: number;
  title?: string;
  message?: string;
  remediation?: string;
  licenseAction?: 'deny' | 'warn';
  properties?: Record<string, unknown>;
}

export interface PrMarkdownEngineStatus {
  engine: string;
  status: string;
  findings?: number;
  durationMs?: number;
  exitCode?: number;
  error?: string;
  note?: string;
}

export interface PrMarkdownDiffScope {
  mode: 'diff' | 'staged';
  ref: string | null;
  baseCommit?: string | null;
  changedFiles?: string[];
  changedFilesScanned: number;
  hasLockfileChange?: boolean;
  totalUnfilteredFindings?: number;
  filteredOutFindings?: number;
  fastPathEmptyDiff?: boolean;
}

export interface PrMarkdownLlmAuditFinding {
  id?: string;
  verdict?: string;
  severity: string;
  confidence?: string;
  title: string;
  file_path?: string;
  path?: string;
  line?: number | null;
  category?: string | null;
  summary?: string | null;
}

export interface PrMarkdownLlmAudit {
  status?: string;
  action?: string;
  state?: string;
  verdict?: string;
  reason?: string | null;
  run_id?: string | null;
  block_on?: string | null;
  spent_micros?: number;
  budget_micros?: number;
  monthly_spent_micros?: number;
  monthly_budget_micros?: number;
  confirmed_count?: number;
  primitive_count?: number;
  refuted_count?: number;
  unclear_count?: number;
  findings?: readonly PrMarkdownLlmAuditFinding[];
  matched_paths?: readonly string[];
  warning?: string | null;
}

export interface PrMarkdownAcceptedException {
  finding_id?: string;
  rule_id?: string;
  ruleId?: string;
  path: string;
  expires_at: string;
  reason?: string | null;
  severity?: string;
}

export interface PrMarkdownReportInput {
  passed: boolean;
  failOn: string;
  failOnPartialEngine?: boolean;
  partialEngine?: boolean;
  partialEngineCount?: number;
  partialEngineBlocked?: boolean;
  totalFindings?: number;
  blockingFindings?: number;
  counts?: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  engineStatuses?: readonly PrMarkdownEngineStatus[];
  findings?: readonly PrMarkdownFinding[];
  sarifOutput?: string | null;
  diffScope?: PrMarkdownDiffScope | null;
  licenseGate?: PrMarkdownLicenseGate | null;
  llmAudit?: PrMarkdownLlmAudit | null;
  acceptedExceptions?: readonly PrMarkdownAcceptedException[];
}

export interface PrMarkdownLicenseGate {
  enabled: boolean;
  status?: string;
  reason?: string | null;
  passed?: boolean;
  denyCount?: number;
  warnCount?: number;
  /** How many of them the report lists; the scanner image cuts a long list. */
  warnListed?: number;
  ignoredCount?: number;
  packages?: number;
  withoutLicense?: number;
  ecosystemsWithoutLicenses?: readonly string[];
  policySource?: string;
  distributionContext?: string;
}

export interface FormatPrMarkdownOptions {
  includeFixHints?: boolean;
  maxInlineFindings?: number;
  maxCollapsibleFindings?: number;
  attackDeltaMarkdown?: string;
  llmAudit?: PrMarkdownLlmAudit | null;
  acceptedExceptions?: readonly PrMarkdownAcceptedException[];
}

export function describeLicenseGate(licenseGate?: PrMarkdownLicenseGate | null): string;
export function redactPrGateSecrets(value: string): string;
export function sanitizePrMarkdownText(value: unknown, maxLen?: number): string;
export function sanitizePrMarkdownCodeSpan(value: unknown, maxLen?: number): string;
export function validateGitDiffRef(rawRef: string, flagLabel?: string): string;
export function normalizeGitDiffPath(rawPath: string): string;
export function isLockfilePath(filePath: string): boolean;
export function isManifestPath(filePath: string): boolean;
export function isLockfileOrManifestPath(filePath: string): boolean;
export function resolveGitChangedFiles(
  rootDir: string,
  options?: {
    mode?: 'diff' | 'staged';
    ref?: string;
    flagLabel?: string;
    execGit?: (rootDir: string, args: readonly string[]) => string;
  }
): GitChangedFilesResult;
export function filterFindingsByChangedFiles<T>(
  findings: readonly T[],
  changedFiles: readonly string[],
  options?: {
    hasLockfileChange?: boolean;
    getPath?: (item: T) => unknown;
  }
): DiffFilterResult<T>;
export function resolveDeterministicFixHint(finding: Partial<PrMarkdownFinding>): string;
export function formatPrMarkdownReport(
  report: PrMarkdownReportInput,
  options?: FormatPrMarkdownOptions
): string;
