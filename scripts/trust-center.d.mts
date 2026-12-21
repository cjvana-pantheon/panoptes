export const TRUST_CENTER_FORMAT: 'panoptes-trust-center-v1';
export const TRUST_CENTER_SCHEMA_VERSION: 1;
export const DEFAULT_HTML_FILENAME: 'trust-center.html';
export const DEFAULT_JSON_FILENAME: 'trust-summary.json';
export const NON_AUDIT_ATTESTATION_NOTICE: string;

export type TrustCenterStatus = 'pass' | 'warn' | 'fail' | 'not_run';

export interface SupportedFrameworkMeta {
  readonly id: string;
  readonly name: string;
  readonly version: string;
  readonly order: number;
}

export const SUPPORTED_FRAMEWORKS: Readonly<Record<string, SupportedFrameworkMeta>>;

export class TrustCenterError extends Error {
  code: string;
  readonly violations: readonly string[];
  constructor(code: string, message: string, violations?: readonly string[]);
}

export interface TrustCenterFrameworkSummary {
  readonly id: string;
  readonly name: string;
  readonly version: string | null;
  readonly status: TrustCenterStatus;
  readonly total_controls: number;
  readonly pass_controls: number;
  readonly warn_controls: number;
  readonly fail_controls: number;
  readonly not_run_controls: number;
  readonly coverage_pct: number;
}

export interface TrustCenterPublicEndpoint {
  readonly hostname: string;
  readonly tls_version: string;
  readonly hybrid_pqc: boolean;
  readonly key_exchange: string;
  readonly status: TrustCenterStatus;
}

export interface TrustCenterPqcSummary {
  readonly status: TrustCenterStatus;
  readonly readiness_pct: number | null;
  readonly tls_hybrid_ready_pct: number | null;
  readonly summary: {
    readonly assessed_assets: number;
    readonly quantum_safe: number;
    readonly transition_planned: number;
    readonly action_required: number;
    readonly not_run: number;
  };
  readonly public_endpoints: readonly TrustCenterPublicEndpoint[];
}

export interface TrustCenterSupplyChainItem {
  readonly status: TrustCenterStatus;
  readonly detail: string;
}

export interface TrustCenterSupplyChain {
  readonly slsa_provenance: TrustCenterSupplyChainItem;
  readonly sbom: TrustCenterSupplyChainItem;
  readonly vex: TrustCenterSupplyChainItem;
  readonly signed_releases: TrustCenterSupplyChainItem;
}

export interface TrustCenterArchitecture {
  readonly encryption_in_transit: string | null;
  readonly encryption_at_rest: string | null;
  readonly access_control: string | null;
  readonly vulnerability_management: string | null;
  readonly highlights: readonly string[];
}

export interface TrustCenterSummary {
  readonly format: 'panoptes-trust-center-v1';
  readonly schema_version: 1;
  readonly generated_by: 'panoptes-trust-center';
  readonly published_at: string;
  readonly disclaimer: string;
  readonly organization: {
    readonly name: string;
    readonly security_contact: string;
    readonly website: string | null;
    readonly security_policy_url: string | null;
    readonly description: string;
  };
  readonly controls: {
    readonly totals: {
      readonly frameworks: number;
      readonly total_controls: number;
      readonly pass_controls: number;
      readonly warn_controls: number;
      readonly fail_controls: number;
      readonly not_run_controls: number;
      readonly coverage_pct: number;
    };
    readonly frameworks: readonly TrustCenterFrameworkSummary[];
  };
  readonly pqc: TrustCenterPqcSummary;
  readonly supply_chain: TrustCenterSupplyChain;
  readonly architecture: TrustCenterArchitecture;
  readonly disclosure: {
    readonly contact: string;
    readonly security_policy_url: string | null;
    readonly security_txt_url: string | null;
    readonly response_sla_hours: number | null;
  };
}

export interface GenerateTrustCenterOptions {
  readonly org?: string;
  readonly contact?: string;
  readonly website?: string;
  readonly securityPolicyUrl?: string;
  readonly publishedAt?: string;
  readonly summaryHref?: string;
  readonly now?: () => Date;
}

export interface TrustCenterOutput {
  readonly format: 'panoptes-trust-center-v1';
  readonly schemaVersion: 1;
  readonly summary: TrustCenterSummary;
  readonly summaryJson: string;
  readonly summarySha256: string;
  readonly html: string;
  readonly htmlSha256: string;
  readonly files: {
    readonly html: string;
    readonly json: string;
  };
}

export interface AssertPublicSafeOptions {
  readonly allowedEmails?: readonly string[];
  readonly contact?: string;
  readonly allowMailtoContact?: boolean;
  readonly label?: string;
}

export interface TrustCenterWriteResult {
  readonly outDir: string;
  readonly htmlPath: string;
  readonly jsonPath: string;
  readonly htmlSha256: string;
  readonly summarySha256: string;
}

export interface TrustCenterCliOptions {
  help: boolean;
  json: boolean;
  input: string | null;
  out: string | null;
  org: string | undefined;
  contact: string | undefined;
  website: string | undefined;
  securityPolicyUrl: string | undefined;
  publishedAt: string | undefined;
}

export interface TrustCenterCliReport {
  readonly ok: boolean;
  readonly format: 'panoptes-trust-center-v1';
  readonly published_at: string;
  readonly frameworks: number;
  readonly html_path: string;
  readonly json_path: string;
  readonly html_sha256: string;
  readonly summary_sha256: string;
}

export interface TrustCenterCliDeps {
  readonly cwd?: string;
  readonly stdout?: (message: string) => void;
  readonly now?: () => Date;
}

export function escapeHtml(value: unknown): string;
export function assertPublicSafePayload(payload: unknown, options?: AssertPublicSafeOptions): true;
export function generateTrustCenter(
  input: unknown,
  options?: GenerateTrustCenterOptions
): TrustCenterOutput;
export function writeTrustCenter(
  outDir: string,
  generated: TrustCenterOutput
): TrustCenterWriteResult;
export function usageText(): string;
export function parseTrustCenterArgs(argv: readonly string[], cwd?: string): TrustCenterCliOptions;
export function runTrustCenterCli(
  argv: readonly string[],
  deps?: TrustCenterCliDeps
):
  | { readonly exitCode: number; readonly help: true }
  | {
      readonly exitCode: number;
      readonly report: TrustCenterCliReport;
      readonly generated: TrustCenterOutput;
      readonly written: TrustCenterWriteResult;
    };
