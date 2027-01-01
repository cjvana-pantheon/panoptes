import type { StatsFs } from 'node:fs';

export const DEFAULT_DESK_IMAGE: string;
export const DEFAULT_SCANNER_IMAGE: string;
export const DEFAULT_CHANNEL: string;
export const DEFAULT_HEALTH_TIMEOUT_SEC: number;
export const DEFAULT_RETAIN_BACKUPS: number;
export const DEFAULT_MIN_DISK_FREE_MB: number;
export const DEFAULT_MIN_DISK_FREE_PCT: number;
export const BACKUP_MAX_AGE_MS: number;
export const OVERRIDE_FILENAME: string;
export const ROLLBACK_STATE_FILENAME: string;
export const PROTECTED_HOST_FILES: ReadonlySet<string>;
export const HOST_OVERLAY_CANDIDATES: readonly string[];

export class AutoupdateError extends Error {
  code: string;
  details: Record<string, unknown>;
  constructor(code: string, message: string, details?: Record<string, unknown>);
}

export interface AutoupdateOptions {
  help: boolean;
  dryRun: boolean;
  checkOnly: boolean;
  json: boolean;
  channel: string;
  composeDir: string;
  composeFiles: string[];
  backupDir: string;
  stateDir: string;
  lockFile: string;
  healthUrl: string;
  healthUrlIsDefault?: boolean;
  healthTimeoutSec: number;
  deskImage: string;
  scannerImage: string;
  requireAttestation: boolean;
  retainBackups: number;
  minDiskFreeMb?: number;
  minDiskFreePct?: number;
  webhookUrl?: string;
  webhookUrlFromCli?: boolean;
  dbName: string;
  dbNameFromEnv?: boolean;
  channelFromCli?: boolean;
  retryFailed?: boolean;
  envComposeFile: string;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
}

export interface ExecOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
}

export interface AutoupdateEvent {
  at: string;
  level: string;
  event: string;
  [key: string]: unknown;
}

export interface AutoupdateSummary {
  schemaVersion: number;
  event: 'panoptes.autoupdate';
  status: string;
  ok: boolean;
  channel: string;
  services: string[];
  previousDigests: { desk: string | null; scanner: string | null };
  targetDigests: { desk: string; scanner: string | null };
  migrationsAdvanced: boolean;
  dbRestored: boolean;
  backupVerified: boolean;
  backupSha256: string | null;
  reason: string | null;
  rollbackError: string | null;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
}

export interface AutoupdateDiskCheck {
  ok: boolean;
  skipped?: boolean;
  path: string;
  availableBytes?: number;
  totalBytes?: number;
  availablePercent?: number;
  minBytes?: number;
  minPercent?: number;
}

export interface AutoupdateWebhookResult {
  sent: boolean;
  skipped?: boolean;
  status?: number;
  origin?: string;
  error?: string;
}

export interface AutoupdateDeps {
  exec?: (file: string, args: string[], options?: ExecOptions) => Promise<ExecResult>;
  fetch?: typeof fetch;
  lookup?: (hostname: string) => Promise<Array<{ address: string; family?: number } | string>>;
  statfs?: (path: string) => Promise<Pick<StatsFs, 'bsize' | 'blocks' | 'bavail'>>;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  pollIntervalMs?: number;
  isProcessAlive?: (pid: number) => boolean;
  pid?: number;
  backupScript?: string;
  restoreScript?: string;
  onEvent?: (entry: AutoupdateEvent) => void;
}

export interface AutoupdateHold {
  failedStatus: string;
  failedAt: string | null;
  failureCount: number;
  nextRetryAt: string;
  reason: string;
  rollbackError: string | null;
  backupPath: string | null;
}

export interface AutoupdateResult {
  exitCode: number;
  status: string;
  events: AutoupdateEvent[];
  summary?: AutoupdateSummary;
  disk?: AutoupdateDiskCheck;
  webhook?: AutoupdateWebhookResult;
  backupPath?: string;
  backupSha256?: string;
  reason?: string;
  rollbackError?: string;
  dbRestored?: boolean;
  channel?: string;
  composeFiles?: string[];
  services?: string[];
  currentDigests?: {
    desk: string;
    api: string;
    worker: string;
    scanner: string;
  };
  targetDigests?: {
    desk: string;
    scanner: string | null;
  };
  healthUrl?: string;
  hold?: AutoupdateHold;
}

export interface LockResult {
  acquired: boolean;
  staleReclaimed?: boolean;
  holder?: { pid?: number; token?: string; hostname?: string; startedAt?: string } | null;
  release?: () => Promise<void>;
}

export interface VerifiedBackup {
  sha256: string;
  bytes: number;
  header: string;
  checksumPath: string;
}

export function isProtectedConfigFile(filePath: string): boolean;
export function sanitizeAutoupdateText(input: string): string;
export function isBlockedIpAddress(rawIp: string): boolean;
export function validateWebhookUrlSyntax(rawUrl: string): string;
export function validateAndResolveWebhookUrl(
  rawUrl: string,
  deps?: { lookup?: AutoupdateDeps['lookup'] }
): Promise<{ url: string; origin: string } | null>;
export function sendWebhookNotification(
  rawWebhookUrl: string,
  summary: AutoupdateSummary,
  deps?: { fetch?: typeof fetch; lookup?: AutoupdateDeps['lookup'] }
): Promise<AutoupdateWebhookResult>;
export function checkAutoupdateDiskSpace(
  targetPath: string,
  thresholds?: { minBytes?: number; minPercent?: number },
  deps?: { statfs?: AutoupdateDeps['statfs'] }
): Promise<AutoupdateDiskCheck>;
export function usageText(): string;
export function parseArgs(argv: string[], env?: NodeJS.ProcessEnv): AutoupdateOptions;
export function acquireLock(
  lockPath: string,
  deps?: { isProcessAlive?: (pid: number) => boolean; pid?: number; now?: () => Date }
): Promise<LockResult>;
export function discoverComposeFiles(
  composeDir: string,
  explicitFiles?: string[],
  envComposeFile?: string
): Promise<string[]>;
export function renderOverrideYaml(input: {
  deskRef: string;
  scannerRef?: string;
  includeScanner: boolean;
}): string;
export function verifyBackupArchive(archivePath: string): Promise<VerifiedBackup>;
export function pruneBackups(
  backupDir: string,
  retainCount?: number,
  maxAgeMs?: number,
  nowMs?: number
): Promise<string[]>;
export function runAutoupdate(
  options: AutoupdateOptions,
  deps?: AutoupdateDeps
): Promise<AutoupdateResult>;
