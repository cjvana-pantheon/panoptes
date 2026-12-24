export const SARIF_SCHEMA_URI: string;
export const SARIF_VERSION: '2.1.0';
export const TOOL_NAME: string;
export const TOOL_VERSION: string;
export const TOOL_INFO_URI: string;
export const SUPPORTED_ENGINES: readonly string[];
export const SEVERITY_ORDER: readonly ('critical' | 'high' | 'medium' | 'low' | 'info')[];
export const SEVERITY_RANK: Readonly<
  Record<'critical' | 'high' | 'medium' | 'low' | 'info', number>
>;
export const FAIL_ON_LEVELS: readonly ('critical' | 'high' | 'medium' | 'low' | 'none')[];

export type GateSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FailOnLevel = 'critical' | 'high' | 'medium' | 'low' | 'none';

export interface NormalizedGateFinding {
  engine: string;
  ruleId: string;
  severity: GateSeverity;
  path: string;
  startLine: number;
  endLine: number;
  startColumn?: number;
  title: string;
  message: string;
  remediation?: string;
  dedupKey?: string;
  /** What the license policy says of a license finding. */
  licenseAction?: 'deny' | 'warn';
  codeFlows?: Array<{
    threadFlows: Array<{
      locations: Array<{
        location: {
          message: { text: string };
          physicalLocation: {
            artifactLocation: { uri: string };
            region: { startLine: number };
          };
        };
      }>;
    }>;
  }>;
}

export interface RedactedSecretSummary {
  prefix: string;
  length: number;
  digest12: string;
  sha256: string;
  label: string;
}

export interface SarifDocument {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help?: { text: string };
          defaultConfiguration: { level: 'error' | 'warning' | 'note' };
          properties: {
            'security-severity': string;
            tags: string[];
          };
        }>;
      };
    };
    invocations: Array<{
      executionSuccessful: boolean;
      properties: {
        enginesRequested: string[];
        enginesExecuted: string[];
        enginesFailed: string[];
        enginesNotRun: string[];
      };
    }>;
    results: Array<{
      ruleId: string;
      ruleIndex: number;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: {
            startLine: number;
            endLine?: number;
            startColumn?: number;
          };
        };
      }>;
      partialFingerprints: {
        primaryLocationLineHash: string;
      };
      codeFlows?: Array<{
        threadFlows: Array<{
          locations: Array<{
            location: {
              message: { text: string };
              physicalLocation: {
                artifactLocation: { uri: string };
                region: { startLine: number };
              };
            };
          }>;
        }>;
      }>;
      properties: {
        engine: string;
        severity: GateSeverity;
        'security-severity': string;
        licenseAction?: 'deny' | 'warn';
      };
    }>;
  }>;
}

export interface LicenseGateState {
  enabled: boolean;
  status: 'evaluated' | 'incomplete' | 'not_run';
  reason: string | null;
  passed: boolean;
  denyCount: number;
  warnCount: number;
  /** How many of them the report lists; the scanner image cuts a long list. */
  warnListed?: number;
  ignoredCount?: number;
  packages?: number;
  withoutLicense?: number;
  ecosystemsWithoutLicenses?: string[];
  policySource?: string;
  distributionContext?: string;
}

export interface ParsedLicenseReport {
  status: 'evaluated' | 'incomplete' | 'not_run';
  reason: string | null;
  policySource: string;
  distributionContext: string;
  packages: number;
  withoutLicense: number;
  ecosystemsWithoutLicenses: string[];
  /** Every package the policy asks to review, listed in `findings` or not. */
  warnCount: number;
  warningsCut: boolean;
  ignoredCount: number;
  findings: NormalizedGateFinding[];
}

export interface GateEvaluation {
  passed: boolean;
  exitCode: 0 | 1;
  failOn: FailOnLevel;
  failOnPartialEngine?: boolean;
  partialEngine?: boolean;
  partialEngineCount?: number;
  partialEngineBlocked?: boolean;
  partialEngineReasons?: string[];
  totalCount: number;
  blockingCount: number;
  counts: Record<GateSeverity, number>;
  blockingFindings: NormalizedGateFinding[];
  duplicatesRemoved?: number;
  licenseGate?: LicenseGateState;
  attackDeltaPassed?: boolean;
  attackDeltaBlockingReasons?: string[];
}

export interface AttackDeltaGateSummary {
  status: 'executed' | 'not_run';
  verdict: 'block' | 'warn' | 'pass' | 'improved' | 'not_run';
  passed: boolean;
  newPathCount: number;
  shortenedPathCount: number;
  blockingShortenedPathCount?: number;
  elevatedPathCount: number;
  removedPathCount: number;
  hardenedPathCount: number;
  newToxicCombinationCount: number;
  resolvedToxicCombinationCount: number;
  newlyReachableCrownJewelCount: number;
  netRiskDelta: number;
  blockingReasons: string[];
  newChains?: Array<{
    severity: GateSeverity;
    riskScore: number;
    asciiChain: string;
    pathId: string;
  }>;
  toxicCombinations?: Array<{
    ruleId: string;
    severity: GateSeverity;
    title: string;
    asciiChain: string;
    findingId: string;
  }>;
}

export interface AttackDeltaGateEvaluation {
  evaluated: boolean;
  passed: boolean;
  blockingCount: number;
  blockingReasons: string[];
}

export interface EngineStatusRow {
  engine: string;
  status: 'executed' | 'failed' | 'not_run';
  findings: number;
  exitCode?: number;
  error?: string;
}

export interface EngineFailureSpec {
  engine: string;
  exitCode?: number;
  error?: string;
}

export interface CliOptions {
  help: boolean;
  inputs: Array<{ engine: string; file: string }>;
  inputDir: string;
  engines: string[];
  engineStatusFile?: string;
  failedEngines?: Array<string | EngineFailureSpec>;
  rootDir: string;
  gitRoot?: string;
  diffBase?: string;
  failOn: string;
  failOnPartialEngine?: boolean;
  attackDelta?: string;
  failOnNewAttackPaths?: boolean;
  failOnToxicCombinations?: boolean;
  licenseReport?: string;
  failOnLicenseViolation?: boolean;
  includeFixHints?: boolean;
  format?: 'table' | 'pr-markdown';
  summaryMarkdown?: string;
  prCommentOut?: string;
  output: string;
  summaryJson: string;
  githubStepSummary: boolean;
  panoptesUrl: string;
  repo: string;
  branch: string;
  commit: string;
  workspace: string;
  channel: string;
  noExitOnFail: boolean;
}

export interface SarifGateResult {
  sarif: SarifDocument;
  gate: GateEvaluation;
  summary: {
    passed: boolean;
    gateResult: 'pass' | 'fail';
    exitCode: 0 | 1;
    failOn: FailOnLevel;
    failOnPartialEngine: boolean;
    partialEngine: boolean;
    partialEngineCount: number;
    partialEngineBlocked: boolean;
    partialEngineReasons: string[];
    failedEngines: string[];
    notRunEngines: string[];
    totalCount: number;
    blockingCount: number;
    duplicatesRemoved: number;
    counts: Record<GateSeverity, number>;
    sarifOutput: string;
    summaryMarkdownOutput: string | null;
    diffBase?: string;
    changedFilesScanned: number;
    changed_files_scanned: number;
    totalUnfilteredFindings?: number;
    filteredOutFindings?: number;
    engineStatuses: EngineStatusRow[];
    attackDelta: AttackDeltaGateSummary;
    licenseGate: LicenseGateState;
    receiptId: string | null;
  };
  markdownSummary: string;
  prCommentMarkdown: string;
  table: string;
}

export function redactSecretsInText(value: string): string;
export function sanitizeMarkdownText(value: unknown, maxLen?: number): string;
export function sanitizeMarkdownCodeSpan(value: unknown, maxLen?: number): string;
export function parseEngineStatusRecords(rawText: string): Array<{
  engine: string;
  status: 'executed' | 'failed' | 'not_run';
  exitCode?: number;
  error?: string;
}>;
export function redactSecretValue(secret: string): RedactedSecretSummary;
export function normalizeEngineName(name: string): string | null;
export function normalizeSeverity(raw: unknown, fallback?: GateSeverity): GateSeverity;
export function normalizeRelativePath(rawPath: string, rootDir?: string): string;
export function normalizeEngineFindings(
  engineName: string,
  rawDocument: unknown,
  options?: { rootDir?: string }
): NormalizedGateFinding[];
export function parseLicenseReport(
  rawText: string | undefined,
  rootDir?: string
): ParsedLicenseReport;
export function deduplicateFindings(findings: readonly NormalizedGateFinding[]): {
  findings: NormalizedGateFinding[];
  duplicatesRemoved: number;
};
export function buildSarifDocument(
  findings: readonly NormalizedGateFinding[],
  metadata?: {
    toolName?: string;
    enginesRequested?: string[];
    enginesExecuted?: string[];
    enginesFailed?: string[];
    enginesNotRun?: string[];
  }
): SarifDocument;
export function evaluateGate(
  findings: readonly NormalizedGateFinding[],
  failOn?: string
): GateEvaluation;
export function formatSummaryTable(
  gate: GateEvaluation,
  engineStatuses?: readonly EngineStatusRow[],
  attackDelta?: AttackDeltaGateSummary | null,
  findings?: readonly NormalizedGateFinding[]
): string;
export function formatAttackDeltaMarkdownSection(
  attackDelta?: AttackDeltaGateSummary | null
): string;
export function formatMarkdownSummary(
  gate: GateEvaluation,
  engineStatuses?: readonly EngineStatusRow[],
  sarifPath?: string,
  attackDelta?: AttackDeltaGateSummary | null,
  findings?: readonly NormalizedGateFinding[],
  options?: {
    includeFixHints?: boolean;
    diffScope?: {
      mode?: string;
      ref?: string | null;
      changedFilesScanned?: number;
      filteredOutFindings?: number;
      hasLockfileChange?: boolean;
    } | null;
  }
): string;
export function formatPrCommentMarkdown(
  gate: GateEvaluation,
  engineStatuses?: readonly EngineStatusRow[],
  sarifPath?: string,
  attackDelta?: AttackDeltaGateSummary | null,
  findings?: readonly NormalizedGateFinding[],
  options?: {
    includeFixHints?: boolean;
    diffScope?: {
      mode?: 'diff' | 'staged';
      ref?: string | null;
      baseCommit?: string | null;
      changedFiles?: string[];
      changedFilesScanned: number;
      hasLockfileChange?: boolean;
      totalUnfilteredFindings?: number;
      filteredOutFindings?: number;
      fastPathEmptyDiff?: boolean;
    } | null;
  }
): string;
export function parseAttackDeltaReport(
  rawDocument: unknown,
  rootDir?: string
): {
  summary: Omit<AttackDeltaGateSummary, 'passed' | 'blockingReasons'>;
  findings: NormalizedGateFinding[];
};
export function evaluateAttackDeltaGate(
  attackDeltaSummary: Pick<
    AttackDeltaGateSummary,
    | 'status'
    | 'newPathCount'
    | 'blockingShortenedPathCount'
    | 'newlyReachableCrownJewelCount'
    | 'newToxicCombinationCount'
  > | null,
  options?: {
    failOnNewAttackPaths?: boolean;
    failOnToxicCombinations?: boolean;
  }
): AttackDeltaGateEvaluation;
export function usageText(): string;
export function parseCliArgs(argv: readonly string[]): CliOptions;
export function runSarifGate(
  options: CliOptions,
  env?: NodeJS.ProcessEnv
): Promise<SarifGateResult>;
