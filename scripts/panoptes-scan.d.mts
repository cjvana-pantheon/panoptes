import type {
  ALL_NOVEL_ENGINES,
  FailOnThreshold,
  NovelEngineName,
  ScanCliOptions,
  UnifiedScanResult as BaseUnifiedScanResult,
} from '../apps/scanner/src/bin/scan.js';

export const CLI_VERSION: string;
export const SUPPORTED_SCAN_FORMATS: readonly ('table' | 'json' | 'markdown' | 'sarif')[];

export type ScanOutputFormat = 'table' | 'json' | 'markdown' | 'sarif';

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
  summaryMarkdown: string;
  githubStepSummary: boolean;
  failOnPartialEngine: boolean;
  help: boolean;
  version: boolean;
}

export interface UnifiedScanResult extends BaseUnifiedScanResult {
  failOnPartialEngine: boolean;
  partialEngine: boolean;
  partialEngineCount: number;
  failedEngines: string[];
  notRunEngines: string[];
  partialEngineBlocked: boolean;
  partialEngineReasons: string[];
  summaryMarkdownOutput: string | null;
}

export interface ScanTopFinding {
  severity: string;
  engine: string;
  ruleId: string;
  path: string;
  startLine: number;
  message: string;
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
export function extractScanTopFindings(
  sarif: BaseUnifiedScanResult['sarif'] | null | undefined,
  maxItems?: number
): ScanTopFinding[];
export function formatScanMarkdownSummary(
  result: Partial<UnifiedScanResult> &
    Pick<
      BaseUnifiedScanResult,
      'passed' | 'totalFindings' | 'blockingFindings' | 'counts' | 'engineStatuses' | 'sarif'
    >,
  options?: { failOnPartialEngine?: boolean; maxFindings?: number }
): string;
export function formatScanTableSummary(result: UnifiedScanResult): string;
export function runUnifiedScan(
  options: Omit<ScanCliOptions, 'help' | 'version' | 'json'> & {
    failOnPartialEngine?: boolean;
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
