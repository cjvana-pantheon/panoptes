import type {
  ALL_NOVEL_ENGINES,
  FailOnThreshold,
  NovelEngineName,
  ScanCliOptions,
  UnifiedScanResult,
} from '../apps/scanner/src/bin/scan.js';

export const CLI_VERSION: string;

export interface ScanRunnerModule {
  PANOPTES_SCAN_VERSION: string;
  ALL_NOVEL_ENGINES: typeof ALL_NOVEL_ENGINES;
  parseScanArgs(argv: readonly string[]): ScanCliOptions;
  usageText(): string;
  runUnifiedScan(
    options: Omit<ScanCliOptions, 'help' | 'version' | 'json'>
  ): Promise<UnifiedScanResult>;
  runScanCli(
    argv?: readonly string[],
    io?: {
      stdout?: { write(chunk: string): unknown };
      stderr?: { write(chunk: string): unknown };
    }
  ): Promise<number>;
}

export type { FailOnThreshold, NovelEngineName, ScanCliOptions, UnifiedScanResult };

export function loadScanRunner(): Promise<ScanRunnerModule>;
export function runUnifiedScan(
  options: Omit<ScanCliOptions, 'help' | 'version' | 'json'>
): Promise<UnifiedScanResult>;
export function runScanCli(
  argv?: readonly string[],
  io?: {
    stdout?: { write(chunk: string): unknown };
    stderr?: { write(chunk: string): unknown };
  }
): Promise<number>;
