import type {
  ALL_NOVEL_ENGINES,
  FailOnThreshold,
  NovelEngineName,
  ScanCliOptions,
  UnifiedScanResult as BaseUnifiedScanResult,
} from '../apps/scanner/src/bin/scan.js';
import type { PrMarkdownDiffScope } from './panoptes-pr-gate.mjs';

export const CLI_VERSION: string;
export const SUPPORTED_SCAN_FORMATS: readonly (
  'table' | 'json' | 'markdown' | 'pr-markdown' | 'sarif'
)[];

export type ScanOutputFormat = 'table' | 'json' | 'markdown' | 'pr-markdown' | 'sarif';

export class ScanWrapperUsageError extends Error {
  exitCode: 2;
  constructor(message: string);
}

export interface PartialEngineEvaluation {
  partialEngine: boolean;
  partialEngineCount: number;
  failedEngines: string[];
  notRunEngines: string[];
  partialEngineBlocked: boolean;
  partialEngineReasons: string[];
}

export interface ScanWrapperArgs {
  coreArgv: string[];
  format: ScanOutputFormat;
  diffRef: string;
  staged: boolean;
  includeFixHints: boolean;
  summaryMarkdown: string;
  githubStepSummary: boolean;
  failOnPartialEngine: boolean;
  help: boolean;
  version: boolean;
}

export interface UnifiedScanResult extends Omit<BaseUnifiedScanResult, 'engineStatuses'> {
  engineStatuses: Array<{
    engine: NovelEngineName;
    status: 'executed' | 'not_run' | 'skipped' | 'failed';
    findings: number;
    durationMs: number;
    note?: string;
    error?: string;
    exitCode?: number;
  }>;
  failOnPartialEngine: boolean;
  partialEngine: boolean;
  partialEngineCount: number;
  failedEngines: string[];
  notRunEngines: string[];
  partialEngineBlocked: boolean;
  partialEngineReasons: string[];
  summaryMarkdownOutput: string | null;
  diffScope: PrMarkdownDiffScope | null;
  diffMode?: 'diff' | 'staged';
  diffRef?: string | null;
  changedFiles?: string[];
  changedFilesScanned?: number;
  changed_files_scanned?: number;
  totalUnfilteredFindings?: number;
  filteredOutFindings?: number;
  fastPathEmptyDiff?: boolean;
}

export interface ScanTopFinding {
  severity: string;
  engine: string;
  ruleId: string;
  path: string;
  startLine: number;
  message: string;
}

export interface ScanExtractedFinding extends ScanTopFinding {
  title?: string;
  remediation?: string;
  properties: Record<string, unknown>;
}

export interface ScanRunnerModule {
  PANOPTES_SCAN_VERSION: string;
  ALL_NOVEL_ENGINES: typeof ALL_NOVEL_ENGINES;
  parseScanArgs(argv: readonly string[]): ScanCliOptions;
  usageText(): string;
  runUnifiedScan(
    options: Omit<ScanCliOptions, 'help' | 'version' | 'json'>
  ): Promise<BaseUnifiedScanResult>;
  runScanCli(
    argv?: readonly string[],
    io?: {
      stdout?: { write(chunk: string): unknown };
      stderr?: { write(chunk: string): unknown };
    }
  ): Promise<number>;
}

export type { FailOnThreshold, NovelEngineName, ScanCliOptions };

export function loadScanRunner(): Promise<ScanRunnerModule>;
export function parseScanWrapperArgs(argv?: readonly string[]): ScanWrapperArgs;
export function evaluateScanPartialEngines(
  engineStatuses?: ReadonlyArray<{
    engine: string;
    status: string;
    note?: string;
    error?: string;
    exitCode?: number;
  }>,
  failOnPartialEngine?: boolean
): PartialEngineEvaluation;
export function extractScanFindings(
  sarif: BaseUnifiedScanResult['sarif'] | null | undefined,
  maxItems?: number
): ScanExtractedFinding[];
export function extractScanTopFindings(
  sarif: BaseUnifiedScanResult['sarif'] | null | undefined,
  maxItems?: number
): ScanTopFinding[];
export function formatScanMarkdownSummary(
  result: Partial<UnifiedScanResult> &
    Pick<
      UnifiedScanResult,
      'passed' | 'totalFindings' | 'blockingFindings' | 'counts' | 'engineStatuses' | 'sarif'
    >,
  options?: { failOnPartialEngine?: boolean; maxFindings?: number }
): string;
export function formatScanPrMarkdown(
  result: Partial<UnifiedScanResult> &
    Pick<
      UnifiedScanResult,
      'passed' | 'totalFindings' | 'blockingFindings' | 'counts' | 'engineStatuses' | 'sarif'
    >,
  options?: {
    failOnPartialEngine?: boolean;
    includeFixHints?: boolean;
    maxFindings?: number;
  }
): string;
export function formatScanTableSummary(result: UnifiedScanResult): string;
export function runUnifiedScan(
  options: Omit<ScanCliOptions, 'help' | 'version' | 'json'> & {
    failOnPartialEngine?: boolean;
    diffRef?: string;
    staged?: boolean;
    execGit?: (rootDir: string, args: readonly string[]) => string;
  }
): Promise<UnifiedScanResult>;
export function runScanCli(
  argv?: readonly string[],
  io?: {
    stdout?: { write(chunk: string): unknown };
    stderr?: { write(chunk: string): unknown };
    env?: NodeJS.ProcessEnv;
  }
): Promise<number>;
