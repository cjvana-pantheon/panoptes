import type { Dirent, Stats, StatsFs } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';

export const DEFAULT_HEALTH_PORT: number;
export const DEFAULT_DISK_MIN_GB: number;
export const DEFAULT_DISK_MIN_PCT: number;
export const DEFAULT_DISK_FAIL_MB: number;
export const DEFAULT_DISK_FAIL_PCT: number;
export const DEFAULT_BACKUP_WARN_HOURS: number;
export const DEFAULT_BACKUP_STALE_DAYS: number;

export const SUPPORTED_TRUSTED_PROXY_PRESETS: readonly string[];
export const SUPPORTED_ACCESS_MODES: readonly string[];

export type DoctorStatus = 'pass' | 'warn' | 'fail' | 'not_run';

export class DoctorError extends Error {
  code: string;
  constructor(code: string, message: string);
}

export interface DoctorExecResult {
  status: number;
  stdout: string;
  stderr: string;
}

export type DoctorExecFn = (
  file: string,
  args: string[],
  options?: { cwd?: string; timeoutMs?: number }
) => DoctorExecResult;

export interface DoctorOptions {
  help: boolean;
  json: boolean;
  strict: boolean;
  skipHealth: boolean;
  installDir: string;
  envFile: string;
  backupDir: string;
  healthUrl: string;
  clientHealthUrl: string;
  diskMinGb: number;
  diskMinPct: number;
  backupWarnHours: number;
  backupStaleDays: number;
}

export interface DoctorCheck {
  id: string;
  title: string;
  status: DoctorStatus;
  summary: string;
  detail: string;
  remediation: string[];
  meta: Record<string, unknown>;
}

export interface DoctorSummary {
  pass: number;
  warn: number;
  fail: number;
  not_run: number;
}

export interface DoctorReport {
  schemaVersion: number;
  ok: boolean;
  exitCode: number;
  checkedAt: string;
  installDir: string;
  summary: DoctorSummary;
  checks: DoctorCheck[];
}

export interface DoctorDeps {
  exec?: DoctorExecFn;
  fetch?: typeof fetch;
  statfs?: (path: string) => Promise<Pick<StatsFs, 'bsize' | 'blocks' | 'bavail'>>;
  stat?: (path: string) => Promise<Stats>;
  lstat?: (path: string) => Promise<Stats>;
  readFile?: (path: string, encoding?: BufferEncoding) => Promise<string | Buffer>;
  readdir?: (path: string, options: { withFileTypes: true }) => Promise<Dirent[]>;
  open?: (path: string, flags: string | number) => Promise<FileHandle>;
  now?: () => Date;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  parsedEnv?: Record<string, string> | null;
  /** Result of checkRuntime. Probed again when absent. */
  runtime?: DoctorCheck;
}

export interface ComposeServiceState {
  name: string;
  state: string;
  health: string;
  exitCode: number | null;
}

export interface ComposeServicesOutcome {
  status: 'pass' | 'warn' | 'fail';
  reason: 'query-failed' | 'unreadable' | 'empty' | 'no-app-service' | 'judged';
  problems: string[];
  commands: string[];
  services: ComposeServiceState[];
  listing?: string;
}

export function redactDoctorText(input: string): string;
export function usageText(): string;
export function parseDoctorArgs(
  argv: string[],
  env?: NodeJS.ProcessEnv,
  cwd?: string
): DoctorOptions;
export function parseDotEnvText(rawText: string): Record<string, string>;
export function checkRuntime(deps?: DoctorDeps): DoctorCheck;
export function checkEnvFile(
  options: DoctorOptions,
  deps?: DoctorDeps
): Promise<{ checks: DoctorCheck[]; parsedEnv: Record<string, string> | null }>;
export function checkHealthEndpoint(
  options: DoctorOptions,
  deps?: DoctorDeps
): Promise<DoctorCheck[]>;
export function inspectComposeServices(input: {
  exec: DoctorExecFn;
  binary: string;
  composeArgs: string[];
  queryArgs?: string[];
  cwd: string;
  profiles?: string;
  composeFiles: string[];
  configured: boolean;
}): ComposeServicesOutcome;
export function summarizeComposeServices(outcome: ComposeServicesOutcome): string;
export function checkComposeServices(options: DoctorOptions, deps?: DoctorDeps): DoctorCheck;
export function checkBackupFreshness(
  options: DoctorOptions,
  deps?: DoctorDeps
): Promise<DoctorCheck>;
export function checkDiskSpace(options: DoctorOptions, deps?: DoctorDeps): Promise<DoctorCheck>;
export function formatDoctorReport(report: DoctorReport): string;
export function runDoctor(options?: DoctorOptions, deps?: DoctorDeps): Promise<DoctorReport>;
