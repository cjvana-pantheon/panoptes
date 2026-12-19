import type { Readable, Writable } from 'node:stream';

export const REPO_URL: string;
export const DESK_IMAGE_REPO: string;
export const SCANNER_IMAGE_REPO: string;
export const DEFAULT_INSTALL_DIR: string;
export const DEFAULT_PORT: number;
export const DEFAULT_CLIENT_PORT: number;
export const DEFAULT_DB_PORT: number;
export const DEFAULT_PROJECT_NAME: string;
export const DEFAULT_DB_NAME: string;
export const DEFAULT_CHANNEL: string;
export const DEFAULT_DAILY_CAP_USD: number;
export const DEFAULT_MONTHLY_CAP_USD: number;
export const DEFAULT_BACKUP_RETAIN_DAYS: number;
export const DEFAULT_OLLAMA_URL: string;

export type RuntimeMode = 'docker' | 'podman' | 'nerdctl' | 'bare-metal';
export type AiProviderChoice = 'none' | 'openrouter' | 'anthropic' | 'openai' | 'gemini' | 'ollama';
export type AccessMode = 'localhost' | 'cloudflare-access' | 'oidc' | 'reverse-proxy';
export type ProxyType = 'caddy' | 'nginx' | 'traefik';

export const SUPPORTED_MODES: readonly RuntimeMode[];
export const SUPPORTED_CHANNELS: readonly string[];
export const SUPPORTED_AI_PROVIDERS: readonly AiProviderChoice[];
export const SUPPORTED_ACCESS_MODES: readonly AccessMode[];
export const SUPPORTED_PROXY_TYPES: readonly ProxyType[];
export const PROVIDER_KEY_FILE_ENV: Readonly<Record<Exclude<AiProviderChoice, 'none'>, string>>;
export const PROVIDER_KEY_SHAPES: Readonly<Record<Exclude<AiProviderChoice, 'none'>, RegExp>>;

export class WizardError extends Error {
  code: string;
  constructor(code: string, message: string);
}

export interface ExecSyncResult {
  status: number;
  stdout: string;
  stderr: string;
  error?: Error | undefined;
}

export interface ExecSyncOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
  inheritStdio?: boolean;
}

export type ExecSyncFn = (
  file: string,
  args: string[],
  options?: ExecSyncOptions
) => ExecSyncResult;

export interface BareMetalCheck {
  ok: boolean;
  version: string | null;
}

export interface BareMetalPrerequisites {
  checks: {
    node24: BareMetalCheck;
    pnpm: BareMetalCheck;
    git: BareMetalCheck;
    postgres: BareMetalCheck;
  };
  missing: string[];
  installHint: {
    os: string;
    command: string;
  };
}

export interface RuntimeDiagnostic {
  runtime: string;
  status: 'warn' | 'fail';
  detail: string;
}

export interface DetectedRuntime {
  mode: RuntimeMode;
  binary: string | null;
  composeBinary: string | null;
  composeArgs: string[];
  rootless: boolean;
  version: string;
  composeVersion: string;
  diagnostics: RuntimeDiagnostic[];
  bareMetal?: BareMetalPrerequisites;
}

export interface WizardOptions {
  help: boolean;
  nonInteractive: boolean;
  yes: boolean;
  dryRun: boolean;
  noLaunch: boolean;
  noServiceEnable: boolean;
  demo: boolean;
  json: boolean;
  runDailyBackup: boolean;
  retainDays: number;
  mode: RuntimeMode | '';
  installDir: string;
  hostDir: string;
  port: number;
  clientPort: number;
  dbPort: number;
  publicUrl: string;
  projectName: string;
  dbName: string;
  channel: string;
  enableScanner: boolean;
  enableNucleiPassive: boolean;
  nucleiHosts: string[];
  accessMode: AccessMode;
  proxyType: ProxyType;
  cfTeam: string;
  cfAud: string;
  cfEmails: string;
  oidcIssuer: string;
  oidcClientId: string;
  oidcSecretFile: string;
  oidcAllowedDomains: string;
  oidcAllowedEmails: string;
  oidcLabel: string;
  aiProvider: AiProviderChoice;
  aiKeyFile: string;
  ollamaUrl: string;
  dailyCapUsd: number;
  monthlyCapUsd: number;
  zdr: boolean;
  autoupdate: string;
  dailyBackup: boolean | null;
  mcpConfig: boolean | null;
  explicitFlags: Set<string>;
}

export interface WizardDeps {
  input?: Readable & { isTTY?: boolean; setRawMode?: (mode: boolean) => void };
  output?: Writable & { isTTY?: boolean };
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  homeDir?: string;
  exec?: ExecSyncFn;
  fetch?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  nowMs?: () => number;
  nodePath?: string;
  osReleaseText?: string;
  backupScript?: string;
}

export interface WizardResult {
  exitCode: number;
  help?: boolean;
  archivePath?: string;
  pruned?: string[];
  mode?: RuntimeMode;
  demo?: boolean;
  dryRun?: boolean;
  noLaunch?: boolean;
  installDir?: string;
  hostDir?: string;
  composeBinary?: string | null;
  port?: number;
  clientPort?: number;
  dbPort?: number;
  dbName?: string;
  publicUrl?: string;
  mcpUrl?: string;
  channel?: string;
  accessMode?: AccessMode;
  scannerEnabled?: boolean;
  nucleiPassive?: boolean;
  nucleiHosts?: string[];
  aiProvider?: AiProviderChoice;
  dailyCapUsd?: number;
  monthlyCapUsd?: number;
  zdr?: boolean;
  providersConfigured?: string[];
  autoupdate?: string;
  dailyBackup?: boolean;
  autoupdateUnits?: string[];
  backupUnits?: string[];
  serviceCommands?: string[];
  mcpQuickstartPath?: string;
  reverseProxySnippet?: string;
  files?: Record<string, 'created' | 'preserved'>;
  doctor?: {
    composeConfig: string;
    health: string;
    healthDetail: string;
    autoupdate: string;
    dailyBackup: string;
  };
}

export function generateUrlSafePassword(bytes?: number): string;
export function generateVaultKeyHex(): string;
export function validatePort(raw: string | number, label: string): number;
export function validatePublicUrl(raw: string, label?: string): string;
export function validateHttpsOrigin(raw: string, label: string): string;
export function validateNucleiHosts(raw: string): string[];
export function validateProviderKey(provider: string, value: string): boolean;
export function maskSecretValue(value: string, provider?: string): string;
export function usageText(): string;
export function parseWizardArgs(argv: string[], env?: NodeJS.ProcessEnv): WizardOptions;
export function bareMetalInstallHints(
  platform?: NodeJS.Platform,
  osReleaseText?: string
): { os: string; command: string };
export function detectBareMetalPrerequisites(deps?: {
  exec?: ExecSyncFn;
  platform?: NodeJS.Platform;
  osReleaseText?: string;
}): BareMetalPrerequisites;
export function detectRuntime(deps?: {
  exec?: ExecSyncFn;
  platform?: NodeJS.Platform;
  osReleaseText?: string;
}): DetectedRuntime;
export function runtimeSpecForMode(
  mode: RuntimeMode,
  detected: DetectedRuntime,
  deps?: { exec?: ExecSyncFn; platform?: NodeJS.Platform }
): DetectedRuntime;
export function createPrompter(
  input: (Readable & { isTTY?: boolean; setRawMode?: (mode: boolean) => void }) | null,
  output: Writable
): {
  ask: (question: string, defaultValue?: string) => Promise<string>;
  confirm: (question: string, defaultYes?: boolean) => Promise<boolean>;
  askSecret: (question: string) => Promise<string>;
  close: () => void;
};
export function writeProtectedFileOnce(
  filePath: string,
  content: string,
  mode: number
): 'created' | 'preserved';
export function writeFileAtomic(filePath: string, content: string, mode?: number): void;
export function normalizeCloudflareTeamIssuer(raw: string): string;
export function renderDotEnv(plan: Record<string, unknown>): string;
export function renderScannerEnv(plan: Record<string, unknown>): string;
export function renderWorkerEnv(plan: Record<string, unknown>): string;
export function renderComposeLocalYaml(plan: Record<string, unknown>): string;
export function renderLinuxAutoupdateUnits(input: {
  installDir: string;
  channel: string;
  port: number;
  nodePath?: string;
}): { service: string; timer: string };
export function renderLinuxBackupUnits(input: {
  installDir: string;
  retainDays?: number;
  nodePath?: string;
}): { service: string; timer: string };
export function renderMacLaunchAgentAutoupdate(input: {
  installDir: string;
  channel: string;
  port: number;
  nodePath?: string;
}): string;
export function renderMacLaunchAgentBackup(input: {
  installDir: string;
  retainDays?: number;
  nodePath?: string;
}): string;
export function renderBareMetalServiceTemplates(input: {
  installDir: string;
  platform?: NodeJS.Platform;
  nodePath?: string;
  includeScanner?: boolean;
}): Record<string, string>;
export function renderReverseProxySnippet(input: {
  proxyType: ProxyType;
  publicUrl: string;
  port: number;
}): string;
export function renderMcpQuickstartConfig(input: { mcpUrl: string }): string;
export function runDailyBackup(
  input: { installDir: string; retainDays?: number },
  deps?: { exec?: ExecSyncFn; now?: () => Date; backupScript?: string }
): { archivePath: string; pruned: string[] };
export function runWizard(options?: WizardOptions, deps?: WizardDeps): Promise<WizardResult>;
