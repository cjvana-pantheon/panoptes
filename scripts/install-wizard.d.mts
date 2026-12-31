import type { Readable, Writable } from 'node:stream';

export const REPO_URL: string;
export const DESK_IMAGE_REPO: string;
export const SCANNER_IMAGE_REPO: string;
export const CHART_OCI_REF: string;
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
export const DEFAULT_LLAMACPP_URL: string;
export const DEFAULT_K8S_NAMESPACE: string;
export const DEFAULT_K8S_RELEASE: string;
export const DEFAULT_K8S_STORAGE_SIZE: string;

export type RuntimeMode = 'docker' | 'podman' | 'nerdctl' | 'bare-metal' | 'kubernetes';
export type K8sDbMode = 'bundled' | 'cnpg' | 'external';
export type OidcPresetChoice =
  'authentik' | 'authelia' | 'keycloak' | 'okta' | 'google' | 'entra' | 'generic';
export type AiProviderChoice =
  'none' | 'openrouter' | 'anthropic' | 'openai' | 'gemini' | 'ollama' | 'llamacpp' | 'litellm';
export type AccessMode =
  | 'localhost'
  | 'tailscale'
  | 'cloudflare-access'
  | 'reverse-proxy'
  | 'oidc'
  | 'gateway-jwt'
  | 'vpn-lan';
export type ProxyType = 'caddy' | 'nginx' | 'traefik' | 'pangolin' | 'haproxy';
export type ProxyAuthMode =
  'builtin' | 'authelia' | 'authentik' | 'oauth2-proxy' | 'pangolin' | 'custom';
export type TailscaleAuthMode = 'tailscale-identity' | 'builtin';
export type GatewayJwtProviderChoice = 'pomerium' | 'google-iap' | 'aws-alb' | 'custom-jwt';
export type VpnTlsTemplate = 'none' | 'caddy' | 'nginx';

export const SUPPORTED_MODES: readonly RuntimeMode[];
export const SUPPORTED_K8S_DB_MODES: readonly K8sDbMode[];
export const SUPPORTED_OIDC_PRESETS: readonly OidcPresetChoice[];
export const OIDC_PROVIDER_PRESETS: Readonly<
  Record<
    OidcPresetChoice,
    {
      readonly id: OidcPresetChoice;
      readonly displayName: string;
      readonly defaultLabel: string;
      readonly issuerPlaceholder: string;
      readonly defaultScopes: string;
      readonly requiresEmailVerifiedHint: boolean;
      readonly notes: readonly string[];
    }
  >
>;
export const SUPPORTED_CHANNELS: readonly string[];
export const SUPPORTED_AI_PROVIDERS: readonly AiProviderChoice[];
export const SUPPORTED_ACCESS_MODES: readonly AccessMode[];
export const SUPPORTED_PROXY_TYPES: readonly ProxyType[];
export const SUPPORTED_PROXY_AUTH_MODES: readonly ProxyAuthMode[];
export const SUPPORTED_TAILSCALE_AUTH_MODES: readonly TailscaleAuthMode[];
export const SUPPORTED_GATEWAY_JWT_PROVIDERS: readonly GatewayJwtProviderChoice[];
export const SUPPORTED_VPN_TLS_TEMPLATES: readonly VpnTlsTemplate[];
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
  input?: string;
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
  allowedHosts: string;
  bindAddress: string;
  vpnTlsTemplate: VpnTlsTemplate;
  tailscaleAuth: TailscaleAuthMode;
  proxyType: ProxyType;
  proxyAuth: ProxyAuthMode;
  trustedProxyIps: string;
  trustedProxyEmails: string;
  trustedProxyDomains: string;
  trustedProxyRequiredGroup: string;
  trustedProxyEmailHeader: string;
  trustedProxyNameHeader: string;
  trustedProxyGroupsHeader: string;
  cfTeam: string;
  cfAud: string;
  cfEmails: string;
  oidcPreset: OidcPresetChoice;
  oidcIssuer: string;
  oidcClientId: string;
  oidcSecretFile: string;
  oidcAllowedDomains: string;
  oidcAllowedEmails: string;
  oidcAdminGroups: string;
  oidcScopes: string;
  oidcLabel: string;
  bootstrapAdmin: boolean;
  adminEmail: string;
  adminName: string;
  adminPasswordFile: string;
  k8sNamespace: string;
  k8sRelease: string;
  k8sDbMode: K8sDbMode;
  k8sCnpgCluster: string;
  k8sCnpgNamespace: string;
  k8sDbHost: string;
  k8sDbCidrs: string[];
  k8sIngressClass: string;
  k8sIngressNs: string;
  k8sExternalTls: boolean;
  k8sEgressCidrs: string[];
  k8sIpv6Egress: boolean;
  k8sStorageSize: string;
  k8sValuesOut: string;
  gatewayJwtProvider: GatewayJwtProviderChoice;
  gatewayJwtHeader: string;
  gatewayJwtJwksUrl: string;
  gatewayJwtIssuer: string;
  gatewayJwtAudience: string;
  gatewayJwtAwsRegion: string;
  gatewayJwtAwsSigner: string;
  gatewayJwtEmails: string;
  gatewayJwtDomains: string;
  aiProvider: AiProviderChoice;
  aiKeyFile: string;
  ollamaUrl: string;
  llamacppUrl: string;
  litellmUrl: string;
  litellmPrivateNetwork: boolean;
  litellmInsecureHttp: boolean;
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
  /** True when an existing .env decided the access mode, so setup did not ask for it. */
  accessKept?: boolean;
  oidcPreset?: OidcPresetChoice | undefined;
  oidcCallbackUrl?: string | undefined;
  oidcNotes?: string[] | undefined;
  adminBootstrapCommand?: string;
  adminBootstrap?: {
    ok: boolean;
    email: string;
    detail: string;
  };
  kubernetesValuesPath?: string;
  kubernetesSecretsScriptPath?: string;
  kubernetes?: {
    namespace: string;
    releaseName: string;
    dbMode: K8sDbMode;
    cnpgCluster: string;
    cnpgNamespace: string;
    externalTls: boolean;
    egressCidrs: string[];
    valuesYaml: string;
    secretsScript: string;
  };
  scannerEnabled?: boolean;
  nucleiPassive?: boolean;
  nucleiHosts?: string[];
  aiProvider?: AiProviderChoice;
  hasAiKeyFile?: boolean;
  litellmUrl?: string;
  dailyCapUsd?: number;
  monthlyCapUsd?: number;
  zdr?: boolean;
  providersConfigured?: string[];
  autoupdate?: string;
  dailyBackup?: boolean;
  autoupdateUnits?: string[];
  backupUnits?: string[];
  serviceCommands?: string[];
  timerNote?: string;
  mcpQuickstartPath?: string;
  reverseProxySnippet?: string;
  proxyConfigPath?: string;
  tailscaleScriptPath?: string;
  trustedProxySecretPath?: string;
  files?: Record<string, 'created' | 'preserved'>;
  doctor?: {
    composeConfig: string;
    health: string;
    healthDetail: string;
    /** Why the Compose check did not run, when it did not. */
    composeConfigDetail?: string;
    autoupdate: string;
    dailyBackup: string;
  };
}

export function generateUrlSafePassword(bytes?: number): string;
export function generateVaultKeyHex(): string;
export function validatePort(raw: string | number, label: string): number;
export function validatePublicUrl(raw: string, label?: string): string;
export function validateGatewayUrl(raw: string, label?: string): string;
export function isPrivateGatewayUrl(url: string): boolean;
export function validateHttpsOrigin(raw: string, label: string): string;
export function validateHttpsOriginOrPath(raw: string, label: string): string;
export function validateNucleiHosts(raw: string): string[];
export function validateTrustedProxyCidrs(raw: string, label?: string): string;
export function validateAllowedHosts(raw: string, label?: string): string;
export function validateBindAddress(raw: string, label?: string): string;
export function validateProxyHeaderName(raw: string, label: string): string;
export function normalizeTailscaleOrigin(raw: string): string;
export function validateOidcPreset(raw: string): OidcPresetChoice;
export function validateOidcScopes(raw: string): string;
export function validateK8sName(raw: string, label: string): string;
export function validateK8sStorageSize(raw: string, label?: string): string;
export function validateEgressCidrs(raw: string, label?: string): string[];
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
  bindAddress?: string;
}): Record<string, string>;
export function proxyConfigFilename(proxyType: ProxyType): string;
export function renderTailscaleServeScript(input: {
  publicUrl: string;
  port: number;
  tailscaleAuth?: TailscaleAuthMode;
}): string;
export function renderReverseProxySnippet(input: {
  proxyType: ProxyType;
  publicUrl: string;
  port: number;
  proxyAuth?: ProxyAuthMode;
  trustedProxyIps?: string;
  emailHeader?: string;
  nameHeader?: string;
  groupsHeader?: string;
  secretFileRel?: string;
  internalTls?: boolean;
}): string;
export interface OidcPresetTemplate {
  preset: OidcPresetChoice;
  displayName: string;
  label: string;
  callbackUrl: string;
  issuerExample: string;
  scopes: string;
  requiresEmailVerifiedHint: boolean;
  notes: string[];
  envTemplate: string;
}

export function renderOidcPresetTemplate(input?: {
  preset?: OidcPresetChoice;
  publicUrl?: string;
  issuer?: string;
  clientId?: string;
  secretFilePath?: string;
  allowedDomains?: string;
  allowedEmails?: string;
  adminGroups?: string;
  scopes?: string;
  label?: string;
}): OidcPresetTemplate;

export function renderAdminBootstrapCommand(input?: {
  mode?: RuntimeMode;
  composeBinary?: string;
  namespace?: string;
  releaseName?: string;
  email?: string;
  name?: string;
}): string;

export function bootstrapLocalAdmin(
  input: {
    mode?: RuntimeMode;
    runtime?: DetectedRuntime;
    composeArgs?: string[];
    installDir?: string;
    email: string;
    name: string;
    password: string;
  },
  deps?: { exec?: ExecSyncFn }
): { ok: boolean; email: string; detail: string };

export function renderKubernetesValuesYaml(plan: Record<string, unknown>): string;
export function renderKubernetesSecretsScript(plan: Record<string, unknown>): string;

export function renderMcpQuickstartConfig(input: { mcpUrl: string }): string;
export function runDailyBackup(
  input: { installDir: string; retainDays?: number },
  deps?: { exec?: ExecSyncFn; now?: () => Date; backupScript?: string }
): { archivePath: string; pruned: string[] };
export function runWizard(options?: WizardOptions, deps?: WizardDeps): Promise<WizardResult>;
