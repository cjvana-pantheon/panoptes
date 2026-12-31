import type {
  BatchRemediationPlan,
  NativeWafProvider,
  RemediationTicketTracker,
  WafConsolidationResult,
  WafMitigationSuggestion,
  WafRuleSimulationResult,
} from '@panoptes/core';
import type { DetectionReplayReport } from '../packages/core/src/detection-replay.js';
import type { ComposeServiceState } from './doctor.mjs';

export const DEFAULT_PORT: number;
export const DEFAULT_MCP_PORT: number;
export const DEFAULT_HEALTH_URL: string;
export const DEFAULT_INSTALL_DIR: string;
export const MCP_TOKEN_PLACEHOLDER: '<PASTE_TOKEN_FROM_/tokens>';
export const MCP_PROTOCOL_VERSION: '2025-11-25';
export const DEFAULT_PUBLIC_URL: string;
export const SUPPORTED_MCP_FORMATS: readonly ('claude' | 'codex' | 'cursor' | 'json')[];
export const SUPPORTED_MCP_TOPOLOGIES: readonly ('local' | 'tailscale' | 'kubernetes' | 'ssh')[];
export const SUPPORTED_FIX_PREVIEW_FORMATS: readonly ('markdown' | 'json')[];
export const SUPPORTED_WAF_SUGGEST_FORMATS: readonly ('markdown' | 'json')[];
export const SUPPORTED_WAF_SUGGEST_PROVIDERS: readonly ('all' | NativeWafProvider)[];
export const SUPPORTED_WAF_SIMULATE_FORMATS: readonly ('markdown' | 'json')[];
export const SUPPORTED_WAF_SIMULATE_PROVIDERS: readonly NativeWafProvider[];
export const SUPPORTED_WAF_TICKET_TRACKERS: readonly RemediationTicketTracker[];
export const SUPPORTED_REPLAY_FORMATS: readonly ('markdown' | 'json')[];
export const SUPPORTED_VEX_STATUSES: readonly (
  'not_affected' | 'affected' | 'fixed' | 'under_investigation'
)[];
export const MCP_SECRET_STORE_GUIDANCE: ReadonlyArray<{
  readonly id: string;
  readonly label: string;
  readonly commands: readonly string[];
}>;
export const FORBIDDEN_ENV_SECRET_KEYS: readonly string[];
export const SUBCOMMAND_SCRIPTS: Readonly<
  Record<
    | 'install'
    | 'autoupdate'
    | 'backup'
    | 'restore'
    | 'demo'
    | 'sarif'
    | 'scan'
    | 'dogfood'
    | 'ci-gate',
    string
  >
>;
export const CLI_VERSION: string;

export type CheckStatus = 'pass' | 'warn' | 'fail' | 'not_run';
export type RuntimeMode = 'docker' | 'podman' | 'nerdctl' | 'bare-metal';
export type McpConfigFormat = 'claude' | 'codex' | 'cursor' | 'json';
export type McpTopology = 'local' | 'tailscale' | 'kubernetes' | 'ssh';
export type McpTokenSource = 'token-file' | 'PANOPTES_MCP_TOKEN' | 'PANOPTES_TOKEN';
export type FixPreviewFormat = 'markdown' | 'json';
export type WafSuggestFormat = 'markdown' | 'json';
export type WafSuggestProvider = 'all' | NativeWafProvider;
export type WafSimulateFormat = 'markdown' | 'json';
export type WafSimulateProvider = NativeWafProvider;
export type ReplayFormat = 'markdown' | 'json';

export interface FixPreviewOptions {
  sarif?: string;
  jsonInput?: string;
  format?: FixPreviewFormat;
}

export interface FixPreviewReport {
  command: 'fix-preview';
  version: string;
  advisoryOnly: true;
  inputFormat: 'sarif' | 'json';
  sourceFile: string;
  plan: BatchRemediationPlan;
}

export interface WafSuggestOptions {
  sarif?: string;
  jsonInput?: string;
  format?: WafSuggestFormat;
  provider?: WafSuggestProvider;
  ticket?: boolean;
  tracker?: RemediationTicketTracker;
}

export interface WafSuggestFindingSummary {
  id: string | null;
  rule_id: string;
  title: string;
  severity: string;
  source: string | null;
  path: string | null;
}

export interface WafSuggestNotApplicableReason {
  rule_id: string;
  title: string;
  severity: string;
  reason: string;
}

export interface WafSuggestItem {
  finding: WafSuggestFindingSummary;
  suggestion: WafMitigationSuggestion;
  ticket_markdown?: string;
}

export interface WafSuggestReport {
  command: 'waf-suggest';
  version: string;
  classification: 'temporary_mitigation';
  is_remediation: false;
  remediation_required: true;
  advisoryOnly: true;
  mitigation_disclaimer: string;
  inputFormat: 'sarif' | 'json';
  sourceFile: string;
  provider: WafSuggestProvider;
  includeTicket: boolean;
  tracker: RemediationTicketTracker;
  summary: {
    total_findings: number;
    waf_applicable_count: number;
    not_applicable_count: number;
    total_rules: number;
    followup_count: number;
  };
  not_applicable_reasons: WafSuggestNotApplicableReason[];
  items: WafSuggestItem[];
}

export interface WafSimulateOptions {
  input?: string;
  sarif?: string;
  jsonInput?: string;
  provider?: WafSimulateProvider;
  format?: WafSimulateFormat;
}

export interface WafSimulateItem {
  finding: WafSuggestFindingSummary;
  suggestion: WafMitigationSuggestion;
  simulation: WafRuleSimulationResult;
}

export interface WafSimulateReport {
  command: 'waf-simulate';
  version: string;
  classification: 'temporary_mitigation';
  is_remediation: false;
  remediation_required: true;
  advisoryOnly: true;
  mitigation_disclaimer: string;
  inputFormat: 'sarif' | 'json';
  sourceFile: string;
  provider: WafSimulateProvider;
  summary: {
    total_findings: number;
    waf_applicable_count: number;
    not_applicable_count: number;
    consolidated_groups_count: number;
    rules_saved_count: number;
    estimated_wcu_before: number;
    estimated_wcu_after: number;
    estimated_wcu_saved: number;
    average_attack_coverage_pct: number;
    total_benign_false_positives: number;
    total_benign_samples: number;
    total_bypass_risks: number;
  };
  consolidation: WafConsolidationResult;
  items: WafSimulateItem[];
}

export interface ReplayOptions {
  scenario?: string;
  scenarioIds?: readonly string[];
  format?: ReplayFormat;
}

export interface ReplayCliReport {
  command: 'replay';
  version: string;
  advisoryOnly: true;
  exitCode: 0 | 1;
  report: DetectionReplayReport;
}

export interface VexImportOptions {
  file?: string;
  dryRun?: boolean;
  url?: string;
  tokenFile?: string;
  origin?: string;
  timeoutMs?: number | null;
}

export interface VexImportReport {
  command: 'vex import';
  version: string;
  mode: 'dry-run' | 'remote';
  ok: true;
  exitCode: 0;
  endpoint?: string;
  tokenSource?: McpTokenSource;
  sourceFile: string;
  format: 'openvex' | 'cyclonedx';
  document_id: string;
  author: string;
  issued_at: string;
  statement_count: number;
  status_counts: {
    not_affected: number;
    affected: number;
    fixed: number;
    under_investigation: number;
  };
  imported?: number;
  skipped_duplicates?: number;
  matched_findings_count?: number;
  matched_finding_ids?: string[];
  advisory_note: string;
}

export interface VexListOptions {
  url?: string;
  tokenFile?: string;
  origin?: string;
  vulnId?: string;
  status?: 'not_affected' | 'affected' | 'fixed' | 'under_investigation' | '';
  includeRevoked?: boolean;
  limit?: number | null;
  timeoutMs?: number | null;
}

export interface VexListReport {
  command: 'vex list';
  version: string;
  ok: true;
  exitCode: 0;
  endpoint: string;
  tokenSource: McpTokenSource;
  count: number;
  next_cursor: string | null;
  items: Array<Record<string, unknown>>;
  advisory_note: string;
}

export interface McpTestOptions {
  url?: string;
  port?: number | null;
  tokenFile?: string;
  origin?: string;
  timeoutMs?: number;
}

export interface McpTestStepResult {
  ok: boolean;
  httpStatus: number | null;
  latencyMs: number;
}

export interface McpTestReport {
  command: 'mcp test';
  version: string;
  checkedAt: string;
  endpoint: string;
  tokenSource: McpTokenSource;
  originSent: string | null;
  ok: boolean;
  status: 'pass' | 'fail';
  exitCode: 0 | 1;
  httpStatus: number | null;
  errorKind: string | null;
  server: { name: string; version: string } | null;
  protocolVersion: string | null;
  tools: {
    total: number;
    readOnly: number;
    write: number;
    unspecified: number;
    readOnlyNames: string[];
    writeNames: string[];
    unspecifiedNames: string[];
  } | null;
  latencyMs: number;
  steps: {
    initialize: McpTestStepResult;
    toolsList: McpTestStepResult;
  };
  summary: string;
  troubleshooting: string[];
}

export class CliUsageError extends Error {
  exitCode: number;
  constructor(message: string);
}

export interface ExecResult {
  status: number;
  stdout: string;
  stderr: string;
  errorCode?: string | null;
}

export interface ExecOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
}

export type ExecFn = (binary: string, args: string[], options?: ExecOptions) => ExecResult;

export interface DispatchSpawnResult {
  status: number;
  errorCode?: string | null;
}

export type DispatchSpawnFn = (
  nodeExecPath: string,
  args: string[],
  options?: { cwd?: string; env?: NodeJS.ProcessEnv }
) => DispatchSpawnResult;

export interface ContainerRuntimeInfo {
  mode: RuntimeMode;
  binary: string | null;
  composeBinary: string | null;
  composeArgs: string[];
  rootless: boolean;
  version: string;
  composeVersion: string;
  diagnostics: string[];
}

export interface DoctorCheck {
  id: string;
  label: string;
  status: CheckStatus;
  summary: string;
  remediation?: string;
  details: Record<string, unknown>;
}

export interface DoctorCounts {
  pass: number;
  warn: number;
  fail: number;
  not_run: number;
}

export interface DoctorReport {
  command: 'doctor';
  version: string;
  checkedAt: string;
  installDir: string;
  healthUrl: string;
  ok: boolean;
  status: CheckStatus;
  exitCode: 0 | 1;
  counts: DoctorCounts;
  runtime: {
    nodeVersion: string;
    mode: RuntimeMode;
    composeBinary: string | null;
    composeArgs: string[];
    rootless: boolean;
  };
  checks: DoctorCheck[];
}

export interface ContainerInventory {
  status: CheckStatus;
  summary: string;
  remediation?: string;
  services: ComposeServiceState[];
}

export interface StatusReport {
  command: 'status';
  version: string;
  checkedAt: string;
  installDir: string;
  healthUrl: string;
  ok: boolean;
  status: CheckStatus;
  exitCode: 0 | 1;
  runtime: {
    nodeVersion: string;
    nodeStatus: CheckStatus;
    mode: RuntimeMode;
    version: string;
    composeVersion: string;
    rootless: boolean;
  };
  containers: ContainerInventory;
  health: DoctorCheck;
}

export interface DoctorOptions {
  dir?: string;
  healthUrl?: string;
}

export interface CliWritable {
  write(chunk: string): unknown;
}

export interface CliDeps {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  homeDir?: string;
  defaultInstallDir?: string;
  nodeVersion?: string;
  version?: string;
  scriptsDir?: string;
  nodeExecPath?: string;
  exec?: ExecFn;
  spawn?: DispatchSpawnFn;
  fetch?: typeof fetch;
  now?: () => Date;
  nowMs?: () => number;
  stdout?: CliWritable;
  stderr?: CliWritable;
}

export function resolveCliVersion(rootDir?: string): string;
export function usageText(): string;
export function validatePort(raw: string | number, label?: string): number;
export function validateHealthUrl(raw: string, label?: string): string;
export function validateMcpUrl(raw: string, label?: string): string;
export function validateOriginHeader(raw: string, label?: string): string;
export function extractEnvKeyNames(content: string): string[];
export function extractSafePortFromEnv(content: string): number | null;
export function extractSafeBindHostFromEnv(content: string): string | null;
export function resolveDefaultInstallDir(deps?: {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  defaultInstallDir?: string;
}): string;
export function checkNodeRuntime(nodeVersion?: string): DoctorCheck;
export function detectContainerRuntime(deps?: { exec?: ExecFn }): ContainerRuntimeInfo;
export function probeHealthEndpoint(
  healthUrl: string,
  deps?: { fetch?: typeof fetch; nowMs?: () => number }
): Promise<DoctorCheck>;
export function runDoctor(options?: DoctorOptions, deps?: CliDeps): Promise<DoctorReport>;
export function formatDoctorReport(report: DoctorReport): string;
export function runStatus(options?: DoctorOptions, deps?: CliDeps): Promise<StatusReport>;
export function formatStatusReport(report: StatusReport): string;
export function runMcpTest(options?: McpTestOptions, deps?: CliDeps): Promise<McpTestReport>;
export function formatMcpTestReport(report: McpTestReport): string;
export function runFixPreview(
  options?: FixPreviewOptions,
  deps?: CliDeps
): Promise<FixPreviewReport>;
export function formatFixPreviewReport(report: FixPreviewReport): Promise<string>;
export function runWafSuggest(
  options?: WafSuggestOptions,
  deps?: CliDeps
): Promise<WafSuggestReport>;
export function formatWafSuggestReport(report: WafSuggestReport): string;
export function runWafSimulate(
  options?: WafSimulateOptions,
  deps?: CliDeps
): Promise<WafSimulateReport>;
export function formatWafSimulateReport(report: WafSimulateReport): string;
export function runReplay(options?: ReplayOptions, deps?: CliDeps): Promise<ReplayCliReport>;
export function formatReplayReport(report: ReplayCliReport): Promise<string>;
export function runVexImport(options?: VexImportOptions, deps?: CliDeps): Promise<VexImportReport>;
export function formatVexImportReport(report: VexImportReport): string;
export function runVexList(options?: VexListOptions, deps?: CliDeps): Promise<VexListReport>;
export function formatVexListReport(report: VexListReport): string;
export function renderMcpConfig(options?: {
  port?: number;
  format?: string;
  topology?: string;
  publicUrl?: string;
}): string;
export function dispatchSubcommand(
  subcommand: string,
  forwardedArgs?: string[],
  deps?: {
    scriptsDir?: string;
    nodeExecPath?: string;
    spawn?: DispatchSpawnFn;
    cwd?: string;
    env?: NodeJS.ProcessEnv;
  }
): { exitCode: number; scriptPath: string; argv: string[] };
export function runCli(argv?: string[], deps?: CliDeps): Promise<number>;
