// Pure domain model, Zod response schemas, budget/CSV validators, and deterministic GitHub Actions
// workflow generator for Panoptes remote CI gate policies and budgeted LLM security audits.
import { isRepoName, type UntrustedText } from '@panoptes/core';
import { z } from 'zod';
import { isValidBranchName } from './form-validation.js';
import type { Tone } from './parity-ui.js';

export const CI_GATE_ENGINES = [
  'opengrep',
  'gitleaks',
  'kingfisher',
  'trivy',
  'osv-scanner',
  'zizmor',
  'actionlint',
  'pqc',
  'agent-guard',
  'auth-parity',
  'intent-drift',
  'attack-delta',
  'hndl-pqc',
] as const;
export type CiGateEngine = (typeof CI_GATE_ENGINES)[number];

export interface CiGateEngineMeta {
  readonly id: CiGateEngine;
  readonly label: string;
  readonly summary: string;
}

export const CI_GATE_ENGINE_CATALOG: readonly CiGateEngineMeta[] = [
  { id: 'opengrep', label: 'OpenGrep', summary: 'Static code rules (SAST)' },
  { id: 'gitleaks', label: 'Gitleaks', summary: 'Secret detection in code and diffs' },
  { id: 'kingfisher', label: 'Kingfisher', summary: 'Offline secret pattern scanning' },
  { id: 'trivy', label: 'Trivy', summary: 'IaC misconfigurations and lockfile CVEs' },
  { id: 'osv-scanner', label: 'OSV-Scanner', summary: 'Lockfile vulnerability matching' },
  { id: 'zizmor', label: 'Zizmor', summary: 'GitHub Actions workflow security audit' },
  { id: 'actionlint', label: 'Actionlint', summary: 'Workflow syntax and shell safety' },
  { id: 'pqc', label: 'PQC', summary: 'Post-quantum cryptography inventory' },
  { id: 'agent-guard', label: 'Agent Guard', summary: 'MCP, prompt, and IDE hook safety' },
  { id: 'auth-parity', label: 'Auth Parity', summary: 'Route auth, RBAC, and tenant isolation' },
  { id: 'intent-drift', label: 'Intent Drift', summary: 'Spec-to-code security drift checks' },
  { id: 'attack-delta', label: 'Attack Delta', summary: 'PR attack-path and crown-jewel delta' },
  { id: 'hndl-pqc', label: 'HNDL-PQC', summary: 'Harvest-now decrypt-later urgency checks' },
];

export const DEFAULT_CI_GATE_ENGINES: readonly CiGateEngine[] = [
  'opengrep',
  'gitleaks',
  'trivy',
  'zizmor',
  'actionlint',
  'pqc',
  'agent-guard',
  'auth-parity',
  'hndl-pqc',
];

export const CI_GATE_FAIL_ON_LEVELS = ['critical', 'high', 'medium', 'low', 'none'] as const;
export type CiGateFailOn = (typeof CI_GATE_FAIL_ON_LEVELS)[number];

export const CI_GATE_FAIL_ON_LABELS: Record<CiGateFailOn, string> = {
  critical: 'Critical only',
  high: 'High and Critical',
  medium: 'Medium and above',
  low: 'Low and above',
  none: 'None (advisory only)',
};

export const CI_LLM_AUDIT_MODES = [
  'off',
  'manual_label',
  'risk_triggered',
  'every_pr',
  'release_branch_only',
] as const;
export type CiLlmAuditMode = (typeof CI_LLM_AUDIT_MODES)[number];

export interface CiLlmAuditModeMeta {
  readonly id: CiLlmAuditMode;
  readonly label: string;
  readonly description: string;
}

export const CI_LLM_AUDIT_MODE_META: Record<CiLlmAuditMode, CiLlmAuditModeMeta> = {
  off: {
    id: 'off',
    label: 'Off',
    description: 'Run deterministic static engines only. No model calls run on pull requests.',
  },
  manual_label: {
    id: 'manual_label',
    label: 'Manual PR label',
    description:
      'Run only when a maintainer applies the configured trigger label to a pull request.',
  },
  risk_triggered: {
    id: 'risk_triggered',
    label: 'Risk-triggered -- sensitive paths & security deltas (Recommended)',
    description:
      'Run when changed files match sensitive path keywords or deterministic engines report security deltas.',
  },
  every_pr: {
    id: 'every_pr',
    label: 'Every PR',
    description: 'Run on every eligible pull request within your per-PR and monthly spend caps.',
  },
  release_branch_only: {
    id: 'release_branch_only',
    label: 'Release branches only',
    description: 'Run only on pull requests targeting one of the configured release branches.',
  },
};

export const CI_LLM_AUDIT_BLOCK_ON = [
  'advisory',
  'confirmed_critical',
  'confirmed_high_critical',
] as const;
export type CiLlmAuditBlockOn = (typeof CI_LLM_AUDIT_BLOCK_ON)[number];

export const CI_LLM_AUDIT_BLOCK_ON_LABELS: Record<CiLlmAuditBlockOn, string> = {
  advisory: 'Advisory only (Recommended)',
  confirmed_critical: 'Block confirmed Critical',
  confirmed_high_critical: 'Block confirmed Critical & High',
};

export const DEFAULT_TRIGGER_LABEL = 'panoptes-audit';
export const DEFAULT_SENSITIVE_PATHS: readonly string[] = [
  'auth',
  'middleware',
  'sql',
  'migrations',
  'billing',
  'webhook',
  'crypto',
  'iam',
  'rbac',
  'rls',
  'security',
  'session',
  'oidc',
  'token',
];
export const DEFAULT_RELEASE_BRANCHES: readonly string[] = [
  'main',
  'master',
  'production',
  'release',
];

export const MAX_PER_PR_BUDGET_USD = 25;
export const MAX_MONTHLY_BUDGET_USD = 100;
export const MAX_PER_PR_BUDGET_MICROS = MAX_PER_PR_BUDGET_USD * 1_000_000;
export const MAX_MONTHLY_BUDGET_MICROS = MAX_MONTHLY_BUDGET_USD * 1_000_000;
export const MAX_CSV_ITEMS = 50;
export const MAX_TRIGGER_LABEL_LENGTH = 80;
export const FALLBACK_PUBLIC_URL = 'https://panoptes.example.com';

// Matches the SHA-pinned actions/checkout reference used across Panoptes workflows.
export const CHECKOUT_ACTION_PIN =
  'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1';

function boundedUntrustedText(maxLength: number) {
  return z
    .union([
      z.object({ untrusted: z.literal(true), text: z.string().max(maxLength) }).readonly(),
      z
        .string()
        .max(maxLength)
        .transform((text): UntrustedText => ({ untrusted: true as const, text })),
    ])
    .readonly();
}

export const ciGatePolicyItemSchema = z.object({
  id: z.string().min(1).max(128).nullable().optional().default(null),
  repo: z.string().min(1).max(100),
  enabled: z.boolean(),
  engines: z.array(z.string().min(1).max(64)).max(50),
  fail_on: z.enum(CI_GATE_FAIL_ON_LEVELS),
  fail_on_partial_engine: z.boolean(),
  fail_on_new_attack_paths: z.boolean(),
  fail_on_toxic_combinations: z.boolean(),
  fail_on_reachable_only: z.boolean(),
  honor_risk_exceptions: z.boolean(),
  honor_vex_not_affected: z.boolean(),
  fail_on_license_violation: z.boolean().optional().default(false),
  post_pr_comment: z.boolean(),
  include_fix_hints: z.boolean(),
  llm_audit_mode: z.enum(CI_LLM_AUDIT_MODES),
  llm_audit_trigger_label: boundedUntrustedText(MAX_TRIGGER_LABEL_LENGTH),
  llm_audit_sensitive_paths: z.array(boundedUntrustedText(200)).max(100),
  llm_audit_per_pr_budget_micros: z.int().min(0).max(MAX_PER_PR_BUDGET_MICROS),
  llm_audit_monthly_budget_micros: z.int().min(0).max(MAX_MONTHLY_BUDGET_MICROS),
  llm_audit_block_on: z.enum(CI_LLM_AUDIT_BLOCK_ON),
  llm_audit_allow_forks: z.boolean(),
  llm_audit_release_branches: z.array(boundedUntrustedText(200)).max(100),
  monthly_spent_micros: z.int().min(0),
  monthly_remaining_micros: z.int().transform((value) => Math.max(0, value)),
  ci_runs_this_month: z.int().min(0),
  updated_at: z.string().nullable().optional().default(null),
});
export type CiGatePolicyItem = z.output<typeof ciGatePolicyItemSchema>;

export const ciGatePolicyListResponseSchema = z.object({
  default_policy: ciGatePolicyItemSchema,
  policies: z.array(ciGatePolicyItemSchema).max(500),
  model_ready: z.boolean(),
  active_provider: z.string().max(64).nullable(),
  desk_monthly_cap_micros: z.int().min(0),
  skill_version: z.string().max(128),
  skill_commit: z.string().max(128),
});
export type CiGatePolicyListResponse = z.output<typeof ciGatePolicyListResponseSchema>;

export const ciGatePolicySetResponseSchema = ciGatePolicyItemSchema;
export type CiGatePolicySetResponse = z.output<typeof ciGatePolicySetResponseSchema>;

export interface CiGatePolicyDraft {
  repo: string;
  enabled: boolean;
  engines: string[];
  fail_on: CiGateFailOn;
  fail_on_partial_engine: boolean;
  fail_on_new_attack_paths: boolean;
  fail_on_toxic_combinations: boolean;
  fail_on_reachable_only: boolean;
  honor_risk_exceptions: boolean;
  honor_vex_not_affected: boolean;
  fail_on_license_violation: boolean;
  post_pr_comment: boolean;
  include_fix_hints: boolean;
  llm_audit_mode: CiLlmAuditMode;
  llm_audit_trigger_label: string;
  llm_audit_sensitive_paths_csv: string;
  llm_audit_per_pr_budget_usd: string;
  llm_audit_monthly_budget_usd: string;
  llm_audit_block_on: CiLlmAuditBlockOn;
  llm_audit_allow_forks: boolean;
  llm_audit_release_branches_csv: string;
}

export interface CiGatePolicySetPayload {
  repo: string;
  enabled: boolean;
  engines: string[];
  fail_on: CiGateFailOn;
  fail_on_partial_engine: boolean;
  fail_on_new_attack_paths: boolean;
  fail_on_toxic_combinations: boolean;
  fail_on_reachable_only: boolean;
  honor_risk_exceptions: boolean;
  honor_vex_not_affected: boolean;
  fail_on_license_violation: boolean;
  post_pr_comment: boolean;
  include_fix_hints: boolean;
  llm_audit_mode: CiLlmAuditMode;
  llm_audit_trigger_label: string;
  llm_audit_sensitive_paths: string[];
  llm_audit_per_pr_budget_micros: number;
  llm_audit_monthly_budget_micros: number;
  llm_audit_block_on: CiLlmAuditBlockOn;
  llm_audit_allow_forks: boolean;
  llm_audit_release_branches: string[];
}

export type CiPolicyFieldErrorKey =
  | 'engines'
  | 'llm_audit_trigger_label'
  | 'llm_audit_sensitive_paths'
  | 'llm_audit_release_branches'
  | 'llm_audit_per_pr_budget_usd'
  | 'llm_audit_monthly_budget_usd';

export type CiPolicyValidationResult =
  | { readonly ok: true; readonly payload: CiGatePolicySetPayload }
  | {
      readonly ok: false;
      readonly errors: Partial<Record<CiPolicyFieldErrorKey, string>>;
      readonly firstMessage: string;
    };

const DECIMAL_USD_PATTERN = /^(?:\d+(?:\.\d{1,6})?|\.\d{1,6})$/;

function stripAsciiControlChars(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) out += value[i];
  }
  return out;
}

function hasControlOrSpaceChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code >= 0x7f) return true;
  }
  return false;
}

/**
 * Converts a non-negative USD dollar amount to integer microdollars (1_000_000 = $1.00).
 * Rejects blank strings, non-finite numbers, negative values, scientific notation, and values above `maxUsd`.
 */
export function dollarsToMicros(
  input: string | number,
  maxUsd: number = MAX_MONTHLY_BUDGET_USD
): number | null {
  if (!Number.isFinite(maxUsd) || maxUsd < 0) return null;
  let numeric: number;
  if (typeof input === 'number') {
    if (!Number.isFinite(input) || input < 0) return null;
    numeric = input;
  } else {
    const trimmed = input.trim();
    if (!trimmed || !DECIMAL_USD_PATTERN.test(trimmed)) return null;
    numeric = Number(trimmed);
    if (!Number.isFinite(numeric) || numeric < 0) return null;
  }
  const maxMicros = Math.round(maxUsd * 1_000_000);
  const micros = Math.round(numeric * 1_000_000);
  if (!Number.isSafeInteger(micros) || micros < 0 || micros > maxMicros) return null;
  return micros;
}

/** Formats integer microdollars for numeric USD form inputs (for example 500000 -> "0.50"). */
export function microsToDollarInput(micros: number): string {
  if (!Number.isFinite(micros) || micros <= 0) return '0.00';
  const dollars = micros / 1_000_000;
  if (dollars > 0 && dollars < 0.01) return dollars.toFixed(4);
  return dollars.toFixed(2);
}

/** Formats integer microdollars as tabular USD currency ($0.00, $0.50, $15.00, or $0.0025). */
export function formatBudgetUsd(micros: number): string {
  if (!Number.isFinite(micros) || micros <= 0) return '$0.00';
  const dollars = micros / 1_000_000;
  if (dollars > 0 && dollars < 0.01) return '$' + dollars.toFixed(4);
  return '$' + dollars.toFixed(2);
}

/** Computes bounded integer budget usage percentage (0..100). */
export function budgetUsagePercent(spentMicros: number, capMicros: number): number {
  if (!Number.isFinite(spentMicros) || spentMicros <= 0) return 0;
  if (!Number.isFinite(capMicros) || capMicros <= 0) return 100;
  return Math.min(100, Math.max(0, Math.round((spentMicros / capMicros) * 100)));
}

/** Maps monthly spend vs cap to Brand Guide progress bar tones (go < 80%, warn 80-99%, stop >= 100%). */
export function budgetUsageTone(spentMicros: number, capMicros: number): Tone {
  if (!Number.isFinite(capMicros) || capMicros <= 0) {
    return Number.isFinite(spentMicros) && spentMicros > 0 ? 'stop' : 'neutral';
  }
  if (!Number.isFinite(spentMicros) || spentMicros <= 0) return 'go';
  const ratio = spentMicros / capMicros;
  if (ratio >= 1) return 'stop';
  if (ratio >= 0.8) return 'warn';
  return 'go';
}

/** True when the active LLM provider runs locally at $0.00 per review. */
export function isLocalZeroCostProvider(provider: string | null | undefined): boolean {
  return provider === 'llamacpp' || provider === 'ollama';
}

const PROVIDER_LABELS: Record<string, string> = {
  openrouter: 'OpenRouter',
  anthropic: 'Anthropic',
  openai: 'OpenAI',
  gemini: 'Google Gemini',
  ollama: 'Ollama (local)',
  llamacpp: 'llama.cpp (local)',
  litellm: 'LiteLLM (AI Gateway)',
};

export function providerDisplayName(provider: string | null | undefined): string {
  if (!provider) return 'Not configured';
  const key = provider.trim().toLowerCase();
  if (!key) return 'Not configured';
  return PROVIDER_LABELS[key] ?? provider.trim();
}

function splitAndCleanCsv(
  raw: string,
  options: {
    caseInsensitiveDedupe: boolean;
    maxItemLength: number;
    rejectTraversal?: boolean;
    maxItems?: number;
  }
): { items: string[]; overflowed: boolean } {
  const maxItems = options.maxItems ?? MAX_CSV_ITEMS;
  const seen = new Set<string>();
  const items: string[] = [];
  let overflowed = false;

  for (const part of raw.split(/[,\r\n]+/)) {
    const cleaned = stripAsciiControlChars(part).trim();
    if (!cleaned) continue;
    if (options.rejectTraversal && cleaned.includes('..')) continue;
    const bounded = cleaned.slice(0, options.maxItemLength);
    const dedupeKey = options.caseInsensitiveDedupe ? bounded.toLowerCase() : bounded;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    if (items.length >= maxItems) {
      overflowed = true;
      continue;
    }
    items.push(bounded);
  }

  return { items, overflowed };
}

/**
 * Parses and sanitizes comma- or newline-separated sensitive path keywords.
 * Trims entries, strips control characters, rejects `..` traversal segments, deduplicates
 * case-insensitively, and caps output at 50 items.
 */
export function parseSensitivePathsCsv(raw: string): string[] {
  return splitAndCleanCsv(raw, {
    caseInsensitiveDedupe: true,
    maxItemLength: 120,
    rejectTraversal: true,
    maxItems: MAX_CSV_ITEMS,
  }).items;
}

/**
 * Parses and sanitizes comma- or newline-separated release branch names.
 * Trims entries, strips control characters, deduplicates preserving case, and caps at 50 items.
 */
export function parseReleaseBranchesCsv(raw: string): string[] {
  return splitAndCleanCsv(raw, {
    caseInsensitiveDedupe: false,
    maxItemLength: 100,
    maxItems: MAX_CSV_ITEMS,
  }).items;
}

/** Converts a server policy item into editable form state for the selected scope. */
export function policyToDraft(policy: CiGatePolicyItem, targetRepo: string): CiGatePolicyDraft {
  const knownSet = new Set<string>(CI_GATE_ENGINES);
  const engines = Array.from(new Set(policy.engines.filter((engine) => knownSet.has(engine))));
  return {
    repo: targetRepo,
    enabled: policy.enabled,
    engines,
    fail_on: policy.fail_on,
    fail_on_partial_engine: policy.fail_on_partial_engine,
    fail_on_new_attack_paths: policy.fail_on_new_attack_paths,
    fail_on_toxic_combinations: policy.fail_on_toxic_combinations,
    fail_on_reachable_only: policy.fail_on_reachable_only,
    honor_risk_exceptions: policy.honor_risk_exceptions,
    honor_vex_not_affected: policy.honor_vex_not_affected,
    fail_on_license_violation: policy.fail_on_license_violation,
    post_pr_comment: policy.post_pr_comment,
    include_fix_hints: policy.include_fix_hints,
    llm_audit_mode: policy.llm_audit_mode,
    llm_audit_trigger_label: policy.llm_audit_trigger_label.text,
    llm_audit_sensitive_paths_csv: policy.llm_audit_sensitive_paths
      .map((item) => item.text)
      .join(', '),
    llm_audit_per_pr_budget_usd: microsToDollarInput(policy.llm_audit_per_pr_budget_micros),
    llm_audit_monthly_budget_usd: microsToDollarInput(policy.llm_audit_monthly_budget_micros),
    llm_audit_block_on: policy.llm_audit_block_on,
    llm_audit_allow_forks: policy.llm_audit_allow_forks,
    llm_audit_release_branches_csv: policy.llm_audit_release_branches
      .map((item) => item.text)
      .join(', '),
  };
}

/** Validates editable CI policy draft and builds the authoritative `ci_gate.policy_set` payload. */
export function validateCiPolicyDraft(draft: CiGatePolicyDraft): CiPolicyValidationResult {
  const errors: Partial<Record<CiPolicyFieldErrorKey, string>> = {};

  const knownSet = new Set<string>(CI_GATE_ENGINES);
  const engines = Array.from(new Set(draft.engines.filter((engine) => knownSet.has(engine))));
  if (draft.enabled && engines.length === 0) {
    errors.engines =
      'Select at least one deterministic scanner engine while the CI gate is enabled.';
  }

  const cleanedTriggerLabel = stripAsciiControlChars(draft.llm_audit_trigger_label).trim();
  const triggerLabel =
    draft.llm_audit_mode === 'manual_label'
      ? cleanedTriggerLabel
      : cleanedTriggerLabel.slice(0, MAX_TRIGGER_LABEL_LENGTH) || DEFAULT_TRIGGER_LABEL;
  if (
    draft.llm_audit_mode === 'manual_label' &&
    (triggerLabel.length < 1 || triggerLabel.length > MAX_TRIGGER_LABEL_LENGTH)
  ) {
    errors.llm_audit_trigger_label = `Enter a trigger label from 1 to ${MAX_TRIGGER_LABEL_LENGTH} characters.`;
  }

  const rawPaths = splitAndCleanCsv(draft.llm_audit_sensitive_paths_csv, {
    caseInsensitiveDedupe: true,
    maxItemLength: 120,
    rejectTraversal: true,
    maxItems: MAX_CSV_ITEMS,
  });
  if (draft.llm_audit_mode === 'risk_triggered') {
    if (rawPaths.overflowed) {
      errors.llm_audit_sensitive_paths = `Enter at most ${MAX_CSV_ITEMS} sensitive path keywords.`;
    } else if (
      draft.llm_audit_sensitive_paths_csv
        .split(/[,\r\n]+/)
        .some((part) => stripAsciiControlChars(part).trim().includes('..'))
    ) {
      errors.llm_audit_sensitive_paths =
        'Remove ".." traversal segments from sensitive path keywords.';
    }
  }

  const rawBranches = splitAndCleanCsv(draft.llm_audit_release_branches_csv, {
    caseInsensitiveDedupe: false,
    maxItemLength: 100,
    maxItems: MAX_CSV_ITEMS,
  });
  const validBranches = rawBranches.items.filter((branch) => isValidBranchName(branch));
  if (draft.llm_audit_mode === 'release_branch_only') {
    if (rawBranches.overflowed) {
      errors.llm_audit_release_branches = `Enter at most ${MAX_CSV_ITEMS} release branch names.`;
    } else if (validBranches.length !== rawBranches.items.length) {
      errors.llm_audit_release_branches =
        'Enter valid comma-separated branch names such as main, production, release (no spaces or "..").';
    } else if (validBranches.length === 0) {
      errors.llm_audit_release_branches =
        'Enter at least one release branch when using Release branches only mode.';
    }
  }

  const perPrMicros = dollarsToMicros(draft.llm_audit_per_pr_budget_usd, MAX_PER_PR_BUDGET_USD);
  if (perPrMicros === null) {
    errors.llm_audit_per_pr_budget_usd = `Enter a per-PR cap from $0.00 to $${MAX_PER_PR_BUDGET_USD}.00.`;
  }

  const monthlyMicros = dollarsToMicros(draft.llm_audit_monthly_budget_usd, MAX_MONTHLY_BUDGET_USD);
  if (monthlyMicros === null) {
    errors.llm_audit_monthly_budget_usd = `Enter a monthly cap from $0.00 to $${MAX_MONTHLY_BUDGET_USD}.00.`;
  }

  const firstMessage = Object.values(errors)[0];
  if (firstMessage !== undefined || perPrMicros === null || monthlyMicros === null) {
    return {
      ok: false,
      errors,
      firstMessage: firstMessage ?? 'Review the highlighted policy fields before saving.',
    };
  }

  const safeRepo = draft.repo === '*' || isRepoName(draft.repo) ? draft.repo : '*';

  return {
    ok: true,
    payload: {
      repo: safeRepo,
      enabled: draft.enabled,
      engines,
      fail_on: draft.fail_on,
      fail_on_partial_engine: draft.fail_on_partial_engine,
      fail_on_new_attack_paths: draft.fail_on_new_attack_paths,
      fail_on_toxic_combinations: draft.fail_on_toxic_combinations,
      fail_on_reachable_only: draft.fail_on_reachable_only,
      honor_risk_exceptions: draft.honor_risk_exceptions,
      honor_vex_not_affected: draft.honor_vex_not_affected,
      fail_on_license_violation: draft.fail_on_license_violation,
      post_pr_comment: draft.post_pr_comment,
      include_fix_hints: draft.include_fix_hints,
      llm_audit_mode: draft.llm_audit_mode,
      llm_audit_trigger_label: triggerLabel,
      llm_audit_sensitive_paths: rawPaths.items,
      llm_audit_per_pr_budget_micros: perPrMicros,
      llm_audit_monthly_budget_micros: monthlyMicros,
      llm_audit_block_on: draft.llm_audit_block_on,
      llm_audit_allow_forks: draft.llm_audit_allow_forks,
      llm_audit_release_branches:
        validBranches.length > 0 ? validBranches : [...DEFAULT_RELEASE_BRANCHES],
    },
  };
}

export interface CiPolicyScopeOption {
  readonly repo: string;
  readonly hasOverride: boolean;
  readonly watched: boolean;
}

/** Builds a deterministic sorted list of repository scope choices from watched repos and saved overrides. */
export function buildScopeOptions(
  watchedRepos: readonly string[],
  policies: readonly CiGatePolicyItem[],
  requestedRepo?: string | null
): CiPolicyScopeOption[] {
  const watchedSet = new Set(watchedRepos.filter((name) => isRepoName(name)));
  const overrideSet = new Set(
    policies.map((policy) => policy.repo).filter((name) => name !== '*' && isRepoName(name))
  );
  const allNames = new Set<string>([...watchedSet, ...overrideSet]);
  if (requestedRepo && requestedRepo !== '*' && isRepoName(requestedRepo)) {
    allNames.add(requestedRepo);
  }
  return Array.from(allNames)
    .sort((a, b) => a.localeCompare(b))
    .map((repo) => ({
      repo,
      hasOverride: overrideSet.has(repo),
      watched: watchedSet.has(repo),
    }));
}

/** True when two editable policy drafts have identical values. */
export function areCiPolicyDraftsEqual(a: CiGatePolicyDraft, b: CiGatePolicyDraft): boolean {
  if (
    a.repo !== b.repo ||
    a.enabled !== b.enabled ||
    a.fail_on !== b.fail_on ||
    a.fail_on_partial_engine !== b.fail_on_partial_engine ||
    a.fail_on_new_attack_paths !== b.fail_on_new_attack_paths ||
    a.fail_on_toxic_combinations !== b.fail_on_toxic_combinations ||
    a.fail_on_reachable_only !== b.fail_on_reachable_only ||
    a.honor_risk_exceptions !== b.honor_risk_exceptions ||
    a.honor_vex_not_affected !== b.honor_vex_not_affected ||
    a.fail_on_license_violation !== b.fail_on_license_violation ||
    a.post_pr_comment !== b.post_pr_comment ||
    a.include_fix_hints !== b.include_fix_hints ||
    a.llm_audit_mode !== b.llm_audit_mode ||
    a.llm_audit_trigger_label !== b.llm_audit_trigger_label ||
    a.llm_audit_sensitive_paths_csv !== b.llm_audit_sensitive_paths_csv ||
    a.llm_audit_per_pr_budget_usd !== b.llm_audit_per_pr_budget_usd ||
    a.llm_audit_monthly_budget_usd !== b.llm_audit_monthly_budget_usd ||
    a.llm_audit_block_on !== b.llm_audit_block_on ||
    a.llm_audit_allow_forks !== b.llm_audit_allow_forks ||
    a.llm_audit_release_branches_csv !== b.llm_audit_release_branches_csv
  ) {
    return false;
  }
  if (a.engines.length !== b.engines.length) return false;
  const setA = new Set(a.engines);
  return b.engines.every((engine) => setA.has(engine));
}

/** Summarizes desk-wide CI audit spend and custom repository override count without double counting. */
export function summarizeCiPolicies(data: CiGatePolicyListResponse): {
  customOverrides: CiGatePolicyItem[];
  customOverrideCount: number;
  totalCiSpentMicros: number;
  totalCiRunsThisMonth: number;
} {
  const customOverrides = data.policies.filter((policy) => policy.repo !== '*');
  const overridesSpent = customOverrides.reduce(
    (sum, policy) => sum + policy.monthly_spent_micros,
    0
  );
  const overridesRuns = customOverrides.reduce((sum, policy) => sum + policy.ci_runs_this_month, 0);
  const totalCiSpentMicros = Math.max(data.default_policy.monthly_spent_micros, overridesSpent);
  const totalCiRunsThisMonth = Math.max(data.default_policy.ci_runs_this_month, overridesRuns);
  return {
    customOverrides,
    customOverrideCount: customOverrides.length,
    totalCiSpentMicros,
    totalCiRunsThisMonth,
  };
}

const SAFE_HTTPS_ORIGIN_PATTERN =
  /^https:\/\/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[1-9][0-9]{0,4})?$/;
const FORBIDDEN_RAW_URL_CHARS = /['"`#$\\{}[\]|>&;<>]/;

/**
 * Strictly validates and neutralizes a candidate Panoptes public URL for YAML embedding.
 * Rejects control characters, newlines, YAML metacharacters, non-HTTPS schemes, credentials,
 * loopback hosts, and paths/queries, falling back cleanly to `https://panoptes.example.com`.
 */
export function sanitizeWorkflowPublicUrl(raw: string | null | undefined): string {
  if (typeof raw !== 'string') return FALLBACK_PUBLIC_URL;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) return FALLBACK_PUBLIC_URL;
  // Reject control chars/newlines BEFORE URL parsing because WHATWG URL strips tabs and newlines.
  if (hasControlOrSpaceChar(trimmed) || FORBIDDEN_RAW_URL_CHARS.test(trimmed)) {
    return FALLBACK_PUBLIC_URL;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return FALLBACK_PUBLIC_URL;
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    (parsed.pathname !== '' && parsed.pathname !== '/')
  ) {
    return FALLBACK_PUBLIC_URL;
  }
  const hostname = parsed.hostname.toLowerCase();
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '0.0.0.0' ||
    hostname.endsWith('.localhost')
  ) {
    return FALLBACK_PUBLIC_URL;
  }
  const origin = `${parsed.protocol}//${parsed.host.toLowerCase()}`;
  return SAFE_HTTPS_ORIGIN_PATTERN.test(origin) ? origin : FALLBACK_PUBLIC_URL;
}

/**
 * Strictly validates and neutralizes a repository scope label for YAML comments.
 * Rejects newlines, expressions, and invalid characters so comment lines can never be broken.
 */
export function sanitizeWorkflowRepoLabel(raw: string | null | undefined): string {
  if (typeof raw !== 'string') return 'desk-wide default (*)';
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '*') return 'desk-wide default (*)';
  if (trimmed.length > 100 || hasControlOrSpaceChar(trimmed)) return 'custom-repository';
  if (!isRepoName(trimmed) || trimmed.includes('..')) return 'custom-repository';
  return trimmed;
}

export interface WorkflowGeneratorInput {
  repo: string;
  publicUrl: string | null | undefined;
  policy: {
    post_pr_comment: boolean;
    llm_audit_mode: CiLlmAuditMode;
  };
}

/**
 * Generates a deterministic, least-privilege `.github/workflows/panoptes-gate.yml` workflow.
 * - Top-level `permissions: {}` with job-scoped permissions only.
 * - Includes `pull-requests: write` only when `post_pr_comment` is enabled.
 * - Uses SHA-pinned `actions/checkout` with `persist-credentials: false` and `fetch-depth: 0`.
 * - Connects via `policy: remote` and `secrets.PANOPTES_RUN_TOKEN` with zero LLM API keys in CI.
 */
export function generatePanoptesWorkflowYaml(input: WorkflowGeneratorInput): string {
  const safeRepo = sanitizeWorkflowRepoLabel(input.repo);
  const safeUrl = sanitizeWorkflowPublicUrl(input.publicUrl);
  const llmAuditValue = input.policy.llm_audit_mode === 'off' ? "'off'" : 'policy';

  const permissionLines = ['      contents: read', '      security-events: write'];
  if (input.policy.post_pr_comment) {
    permissionLines.push('      pull-requests: write');
  }

  return [
    '# .github/workflows/panoptes-gate.yml',
    `# Panoptes CI Security Gate policy scope: ${safeRepo}`,
    '# Policy rules, spend caps, and sealed LLM provider credentials stay on your Panoptes desk.',
    '# No LLM provider API keys are needed in this repository; only add a run-scoped PANOPTES_RUN_TOKEN secret.',
    'name: Panoptes Security Gate',
    '',
    'on:',
    '  pull_request:',
    '  push:',
    '    branches: [main]',
    '',
    'permissions: {}',
    '',
    'jobs:',
    '  panoptes:',
    '    name: Panoptes CI Security Gate',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: 20',
    '    permissions:',
    ...permissionLines,
    '    steps:',
    '      - name: Check out repository',
    `        uses: ${CHECKOUT_ACTION_PIN}`,
    '        with:',
    '          fetch-depth: 0',
    '          persist-credentials: false',
    '',
    '      - name: Run Panoptes Security Gate',
    '        uses: eventools-io/panoptes@v1',
    '        with:',
    '          policy: remote',
    `          llm-audit: ${llmAuditValue}`,
    `          panoptes-url: '${safeUrl}'`,
    '          panoptes-token: ${{ secrets.PANOPTES_RUN_TOKEN }}',
    '          diff-base: ${{ github.event.pull_request.base.sha }}',
    '',
  ].join('\n');
}
