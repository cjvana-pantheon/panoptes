export const DEFAULT_DESK_IMAGE: string;
export const DEFAULT_SCANNER_IMAGE: string;
export const DEFAULT_CHANNEL: string;
export const DEFAULT_HEALTH_TIMEOUT_SEC: number;
export const DEFAULT_RETAIN_BACKUPS: number;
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
  healthTimeoutSec: number;
  deskImage: string;
  scannerImage: string;
  requireAttestation: boolean;
  retainBackups: number;
  dbName: string;
  dbNameFromEnv?: boolean;
  channelFromCli?: boolean;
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

export interface AutoupdateDeps {
  exec?: (file: string, args: string[], options?: ExecOptions) => Promise<ExecResult>;
  fetch?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  pollIntervalMs?: number;
  isProcessAlive?: (pid: number) => boolean;
  pid?: number;
  backupScript?: string;
  restoreScript?: string;
  onEvent?: (entry: AutoupdateEvent) => void;
}

export interface AutoupdateResult {
  exitCode: number;
  status: string;
  events: AutoupdateEvent[];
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
