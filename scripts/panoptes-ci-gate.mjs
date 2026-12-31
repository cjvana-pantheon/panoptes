#!/usr/bin/env node
// Zero-dependency Panoptes Remote CI Policy client, deterministic policy adjuster,
// git diff-hash calculator, budgeted Cloudflare security-audit-skill PR audit runner,
// and operator CLI (`panoptes ci-gate`).
// Uses Node.js 24 built-ins only; invokes git solely via execFileSync argv arrays.

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  closeSync,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { dirname, posix, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { isCommand } from './entrypoint.mjs';
import {
  formatPrMarkdownReport,
  normalizeGitDiffPath,
  redactPrGateSecrets,
  resolveGitChangedFiles,
  validateGitDiffRef,
} from './panoptes-pr-gate.mjs';
import {
  FAIL_ON_LEVELS,
  SEVERITY_RANK,
  SUPPORTED_ENGINES,
  formatAttackDeltaMarkdownSection,
  normalizeEngineName,
  normalizeSeverity,
  parseAttackDeltaReport,
} from './panoptes-sarif-gate.mjs';

export const DEFAULT_CI_GATE_ENGINES = Object.freeze([
  'opengrep',
  'gitleaks',
  'trivy',
  'zizmor',
  'actionlint',
  'pqc',
  'agent-guard',
  'auth-parity',
  'hndl-pqc',
]);

export const SUPPORTED_CI_GATE_ENGINES = Object.freeze([...SUPPORTED_ENGINES]);
export const CI_GATE_FAIL_ON_LEVELS = Object.freeze([...FAIL_ON_LEVELS]);
export const CI_LLM_AUDIT_MODES = Object.freeze([
  'off',
  'manual_label',
  'risk_triggered',
  'every_pr',
  'release_branch_only',
]);
export const CI_LLM_AUDIT_BLOCK_ON = Object.freeze([
  'advisory',
  'confirmed_critical',
  'confirmed_high_critical',
]);

export const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
export const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
export const DEFAULT_POLL_INTERVAL_MS = 2_000;
export const MAX_POLL_INTERVAL_MS = 10_000;
export const DEFAULT_AUDIT_TIMEOUT_SECONDS = 300;
const MAX_TOKEN_FILE_BYTES = 16 * 1024;
const MAX_GITHUB_EVENT_BYTES = 10 * 1024 * 1024;
const MAX_LOCAL_JSON_FILE_BYTES = 32 * 1024 * 1024;

const PRINTABLE_ASCII =
  ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~';
const TOKEN_ASCII =
  '!"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~';
const HEX_LOWER_ASCII = '0123456789abcdef';

const AUDIT_STATUS_ALLOWLIST = Object.freeze([
  'skipped',
  'cached',
  'budget_exhausted',
  'in_progress',
  'queued',
  'running',
  'done',
  'budget_capped',
  'failed',
  'timeout',
]);
const AUDIT_VERDICT_ALLOWLIST = Object.freeze([
  'pass',
  'fail',
  'advisory',
  'budget_capped',
  'pending',
  'failed',
  'not_run',
]);
const FINDING_VERDICT_ALLOWLIST = Object.freeze([
  'confirmed',
  'primitive',
  'refuted',
  'not_security',
  'unclear',
]);
const FINDING_CONFIDENCE_ALLOWLIST = Object.freeze(['high', 'medium', 'low']);
const SEVERITY_ALLOWLIST = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);

const REPO_NAME_RE = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;
const CVE_TOKEN_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const GHSA_TOKEN_RE = /\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b/gi;
const OSV_TOKEN_RE = /\b(?:PYSEC|RUSTSEC|GO|OSV)-[A-Za-z0-9-]{4,32}\b/gi;

const SCA_ENGINE_SET = new Set(['trivy', 'osv-scanner', 'osv', 'sca', 'cyclonedx', 'sbom']);

export class CiGateUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CiGateUsageError';
    this.exitCode = 2;
  }
}

export class CiGateHttpError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'CiGateHttpError';
    this.status = status;
  }
}

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// Reconstruct strings strictly from constant ASCII alphabets so untrusted file/network bytes
// never propagate raw characters across file-to-HTTP or HTTP-to-file boundaries.
function reconstructPrintableAscii(value, maxLen = 1000) {
  const text = String(value ?? '');
  let out = '';
  for (let i = 0; i < text.length && out.length < maxLen; i += 1) {
    const ch = text[i];
    if (ch === '\t' || ch === '\n' || ch === '\r') {
      out += ' ';
      continue;
    }
    const idx = PRINTABLE_ASCII.indexOf(ch);
    if (idx >= 0) {
      out += PRINTABLE_ASCII[idx];
    }
  }
  return out;
}

function reconstructTokenAscii(value, maxLen = 4096) {
  const text = String(value ?? '');
  if (!text || text.length > maxLen) return '';
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const idx = TOKEN_ASCII.indexOf(text[i]);
    if (idx < 0) return '';
    out += TOKEN_ASCII[idx];
  }
  return out;
}

function reconstructHexLower(value, allowedLengths) {
  const lower = String(value ?? '')
    .trim()
    .toLowerCase();
  if (!allowedLengths.includes(lower.length)) return '';
  let out = '';
  for (let i = 0; i < lower.length; i += 1) {
    const idx = HEX_LOWER_ASCII.indexOf(lower[i]);
    if (idx < 0) return '';
    out += HEX_LOWER_ASCII[idx];
  }
  return out;
}

function reconstructFromAllowlist(value, allowlist, fallback) {
  const candidate = String(value ?? '')
    .trim()
    .toLowerCase();
  for (let i = 0; i < allowlist.length; i += 1) {
    if (allowlist[i] === candidate) {
      return allowlist[i];
    }
  }
  return fallback;
}

function readBoundedRegularFile(filePath, maxBytes, label = 'file') {
  let fd;
  try {
    fd = openSync(filePath, 'r');
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : 'EIO';
    return { ok: false, code, text: '', error: `Unable to open ${label} (${code}).` };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: 'EINVAL', text: '', error: `${label} must be a regular file.` };
    }
    if (st.size > maxBytes) {
      return {
        ok: false,
        code: 'EFBIG',
        text: '',
        error: `${label} exceeds the ${maxBytes}-byte limit.`,
      };
    }
    const text = readFileSync(fd, 'utf8');
    return { ok: true, code: null, text, error: null };
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : 'EIO';
    return { ok: false, code, text: '', error: `Unable to read ${label} (${code}).` };
  } finally {
    closeSync(fd);
  }
}

/**
 * Scrubs secret tokens, credential-like patterns, and control/non-ASCII characters from text.
 */
export function scrubSecretText(value, token = '', maxLen = 280) {
  let text = String(value ?? '');
  if (typeof token === 'string' && token.length >= 4) {
    text = text.split(token).join('[REDACTED]');
  }
  text = redactPrGateSecrets(text);
  const ascii = reconstructPrintableAscii(text, Math.max(maxLen * 2, 1024));
  const collapsed = ascii.replace(/\s+/g, ' ').trim();
  if (!collapsed) return '';
  return collapsed.length > maxLen
    ? `${collapsed.slice(0, Math.max(1, maxLen - 3)).trimEnd()}...`
    : collapsed;
}

/**
 * Validates a Panoptes base URL: strictly HTTPS for remote hosts, allowing only
 * http://127.0.0.1 and http://localhost for local tests. Rejects embedded credentials.
 */
export function validatePanoptesUrl(rawUrl, label = '--url') {
  const value = String(rawUrl ?? '').trim();
  if (!value || value.includes('\r') || value.includes('\n') || value.includes('\0')) {
    throw new CiGateUsageError(`${label} must be a single-line https:// URL.`);
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new CiGateUsageError(`${label} must be a valid https:// URL.`);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new CiGateUsageError(`${label} must not include embedded credentials.`);
  }
  const isLoopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new CiGateUsageError(
      `Refusing non-HTTPS ${label} (only http://127.0.0.1 and http://localhost are allowed for local tests).`
    );
  }
  return parsed.origin;
}

function validateRepoSlug(rawRepo, label = '--repo') {
  const repo = String(rawRepo ?? '').trim();
  if (!repo || repo.length > 100 || !REPO_NAME_RE.test(repo) || /(^|\/)\.\.?(\/|$)/.test(repo)) {
    throw new CiGateUsageError(
      `Invalid ${label} value. Expected a repository slug such as "owner/repo".`
    );
  }
  return repo;
}

function validateBranchName(rawBranch, label) {
  const branch = String(rawBranch ?? '').trim();
  if (!branch || branch.length > 200 || /[\r\n\0]/.test(branch) || branch.startsWith('-')) {
    throw new CiGateUsageError(`Invalid ${label} value.`);
  }
  return branch;
}

/**
 * Converts microdollars (1,000,000 = $1.00) to a fixed 2-decimal numeric USD string (e.g. "0.18").
 */
export function formatMicrosToUsd(micros) {
  const safe = typeof micros === 'number' && Number.isFinite(micros) && micros >= 0 ? micros : 0;
  return (safe / 1_000_000).toFixed(2);
}

function nonNegInt(value, fallback = 0) {
  const num = Number(value);
  return Number.isFinite(num) && num >= 0 ? Math.floor(num) : fallback;
}

function normalizePathForMatch(rawPath) {
  let cleaned = String(rawPath ?? '')
    .trim()
    .replaceAll('\\', '/');
  if (cleaned.startsWith('/work/')) {
    cleaned = cleaned.slice('/work/'.length);
  }
  const norm = normalizeGitDiffPath(cleaned);
  return norm || posix.normalize(cleaned.replace(/^\/+/, '')).replace(/^\.\//, '');
}

async function readBoundedResponseText(response, maxBytes = MAX_RESPONSE_BYTES) {
  const contentLengthHeader = response.headers?.get?.('content-length');
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new Error(`Panoptes response exceeded maximum size limit (${maxBytes} bytes).`);
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const decoder = new globalThis.TextDecoder('utf-8');
    let totalBytes = 0;
    const chunks = [];
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new Error(`Panoptes response exceeded maximum size limit (${maxBytes} bytes).`);
          }
          chunks.push(decoder.decode(value, { stream: true }));
        }
      }
      chunks.push(decoder.decode());
      return chunks.join('');
    } finally {
      reader.releaseLock?.();
    }
  }

  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`Panoptes response exceeded maximum size limit (${maxBytes} bytes).`);
  }
  return text;
}

async function postPanoptesCapability(
  { url, token, capability, payload, requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS },
  deps = {}
) {
  const origin = validatePanoptesUrl(url, 'panoptes-url');
  const bearer = reconstructTokenAscii(String(token ?? '').trim(), 4096);
  if (!bearer) {
    throw new CiGateUsageError(
      'Missing Panoptes bearer token. Provide PANOPTES_TOKEN or --token-file <path>.'
    );
  }
  const timeoutMs =
    typeof requestTimeoutMs === 'number' &&
    Number.isFinite(requestTimeoutMs) &&
    requestTimeoutMs >= 100 &&
    requestTimeoutMs <= 120_000
      ? Math.floor(requestTimeoutMs)
      : DEFAULT_REQUEST_TIMEOUT_MS;

  const fetchImpl = deps.fetch ?? fetch;
  const endpoint = `${origin}/api/v1/capabilities/${capability}`;
  let response;
  try {
    response = await fetchImpl(endpoint, {
      method: 'POST',
      redirect: 'error',
      signal: globalThis.AbortSignal.timeout(timeoutMs),
      headers: {
        Authorization: `Bearer ${bearer}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'User-Agent': 'panoptes-ci-gate',
      },
      body: JSON.stringify(payload),
    });
  } catch (error) {
    const reason = scrubSecretText(
      error instanceof Error ? error.message : 'network error',
      bearer
    );
    throw new Error(`Panoptes ${capability} request failed: ${reason || 'network error'}`, {
      cause: error,
    });
  }

  const rawText = await readBoundedResponseText(response, MAX_RESPONSE_BYTES);
  let parsed = null;
  if (rawText.trim()) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      parsed = null;
    }
  }

  if (!response.ok) {
    const apiErrMsg =
      isObject(parsed) && isObject(parsed.error) && typeof parsed.error.message === 'string'
        ? scrubSecretText(parsed.error.message, bearer, 180)
        : scrubSecretText(rawText, bearer, 180);
    throw new CiGateHttpError(
      `Panoptes ${capability} failed with HTTP ${response.status}${apiErrMsg ? `: ${apiErrMsg}` : ''}.`,
      response.status
    );
  }

  if (!isObject(parsed)) {
    throw new Error(`Panoptes ${capability} returned a non-JSON response.`);
  }
  const unwrapped = isObject(parsed.result) ? parsed.result : parsed;
  if (!isObject(unwrapped)) {
    throw new Error(`Panoptes ${capability} returned an unexpected response payload.`);
  }
  return unwrapped;
}

function normalizeRemotePolicy(rawPolicy) {
  if (!isObject(rawPolicy)) {
    throw new Error('Panoptes ci_gate.policy_get response is missing a valid policy object.');
  }

  const rawEngines = Array.isArray(rawPolicy.engines) ? rawPolicy.engines : DEFAULT_CI_GATE_ENGINES;
  const engines = [];
  const seenEngines = new Set();
  for (const item of rawEngines) {
    if (typeof item !== 'string') continue;
    const normalized = reconstructFromAllowlist(
      normalizeEngineName(item),
      SUPPORTED_CI_GATE_ENGINES,
      ''
    );
    if (normalized && !seenEngines.has(normalized)) {
      seenEngines.add(normalized);
      engines.push(normalized);
    }
  }
  if (engines.length === 0) {
    engines.push(...DEFAULT_CI_GATE_ENGINES);
  }

  const fail_on = reconstructFromAllowlist(
    rawPolicy.fail_on ?? 'high',
    CI_GATE_FAIL_ON_LEVELS,
    'high'
  );
  const llm_audit_mode = reconstructFromAllowlist(
    rawPolicy.llm_audit_mode ?? 'off',
    CI_LLM_AUDIT_MODES,
    'off'
  );
  const llm_audit_block_on = reconstructFromAllowlist(
    rawPolicy.llm_audit_block_on ?? 'advisory',
    CI_LLM_AUDIT_BLOCK_ON,
    'advisory'
  );

  const triggerLabel = scrubSecretText(
    rawPolicy.llm_audit_trigger_label || 'panoptes-audit',
    '',
    80
  );
  const sensitivePaths = Array.isArray(rawPolicy.llm_audit_sensitive_paths)
    ? rawPolicy.llm_audit_sensitive_paths
        .filter((s) => typeof s === 'string' && s.trim().length > 0)
        .map((s) => scrubSecretText(s, '', 100))
        .filter(Boolean)
        .slice(0, 100)
    : [];
  const releaseBranches = Array.isArray(rawPolicy.llm_audit_release_branches)
    ? rawPolicy.llm_audit_release_branches
        .filter((s) => typeof s === 'string' && s.trim().length > 0)
        .map((s) => scrubSecretText(s, '', 100))
        .filter(Boolean)
        .slice(0, 50)
    : ['main', 'master', 'production', 'release'];

  const perPrBudget = nonNegInt(rawPolicy.llm_audit_per_pr_budget_micros, 500_000);
  const monthlyBudget = nonNegInt(rawPolicy.llm_audit_monthly_budget_micros, 15_000_000);
  const monthlySpent = nonNegInt(rawPolicy.monthly_spent_micros, 0);
  const monthlyRemaining =
    typeof rawPolicy.monthly_remaining_micros === 'number' &&
    Number.isFinite(rawPolicy.monthly_remaining_micros) &&
    rawPolicy.monthly_remaining_micros >= 0
      ? Math.floor(rawPolicy.monthly_remaining_micros)
      : Math.max(0, monthlyBudget - monthlySpent);

  return {
    enabled: rawPolicy.enabled !== false,
    engines,
    fail_on,
    fail_on_partial_engine: Boolean(rawPolicy.fail_on_partial_engine),
    fail_on_new_attack_paths: Boolean(rawPolicy.fail_on_new_attack_paths),
    fail_on_toxic_combinations: Boolean(rawPolicy.fail_on_toxic_combinations),
    fail_on_reachable_only: Boolean(rawPolicy.fail_on_reachable_only),
    honor_risk_exceptions: rawPolicy.honor_risk_exceptions !== false,
    honor_vex_not_affected: rawPolicy.honor_vex_not_affected === true,
    fail_on_license_violation: rawPolicy.fail_on_license_violation === true,
    post_pr_comment: rawPolicy.post_pr_comment !== false,
    include_fix_hints: rawPolicy.include_fix_hints !== false,
    llm_audit_mode,
    llm_audit_trigger_label: triggerLabel || 'panoptes-audit',
    llm_audit_sensitive_paths: sensitivePaths,
    llm_audit_per_pr_budget_micros: perPrBudget,
    llm_audit_monthly_budget_micros: monthlyBudget,
    llm_audit_block_on,
    llm_audit_allow_forks: rawPolicy.llm_audit_allow_forks === true,
    llm_audit_release_branches: releaseBranches,
    monthly_spent_micros: monthlySpent,
    monthly_remaining_micros: monthlyRemaining,
    ...(typeof rawPolicy.ci_runs_this_month === 'number'
      ? { ci_runs_this_month: nonNegInt(rawPolicy.ci_runs_this_month, 0) }
      : {}),
  };
}

function resolveNowMs(now) {
  if (typeof now === 'number' && Number.isFinite(now)) return now;
  if (now instanceof Date && Number.isFinite(now.getTime())) return now.getTime();
  if (typeof now === 'string') {
    const parsed = Date.parse(now);
    if (Number.isFinite(parsed)) return parsed;
  }
  return Date.now();
}

function normalizeActiveExceptions(rawList, nowMs) {
  if (!Array.isArray(rawList)) return [];
  const valid = [];
  for (const item of rawList) {
    if (!isObject(item)) continue;
    const ruleId =
      typeof item.rule_id === 'string' ? reconstructPrintableAscii(item.rule_id.trim(), 180) : '';
    const path =
      typeof item.path === 'string'
        ? reconstructPrintableAscii(normalizePathForMatch(item.path), 500)
        : '';
    const expiresAt =
      typeof item.expires_at === 'string'
        ? reconstructPrintableAscii(item.expires_at.trim(), 64)
        : '';
    if (!ruleId || !path || !expiresAt) continue;
    const expiresMs = Date.parse(expiresAt);
    if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) continue;
    valid.push({
      finding_id:
        typeof item.finding_id === 'string'
          ? reconstructPrintableAscii(item.finding_id.trim(), 80)
          : '',
      rule_id: ruleId,
      path,
      expires_at: expiresAt,
      reason: typeof item.reason === 'string' ? scrubSecretText(item.reason, '', 200) : '',
    });
  }
  return valid;
}

function normalizeVexIds(rawIds) {
  if (!Array.isArray(rawIds)) return [];
  const seen = new Set();
  const out = [];
  for (const raw of rawIds) {
    if (typeof raw !== 'string') continue;
    const norm = reconstructPrintableAscii(raw.trim().toUpperCase(), 80).trim();
    if (!norm || norm.length > 80 || seen.has(norm)) continue;
    seen.add(norm);
    out.push(norm);
  }
  return out;
}

const LICENSE_ACTIONS = Object.freeze(['allow', 'warn', 'deny']);
const LICENSE_TIERS = Object.freeze([
  'permissive',
  'weak_copyleft',
  'strong_copyleft',
  'network_copyleft',
  'prohibited',
  'unknown',
]);
const LICENSE_CONTEXTS = Object.freeze([
  'saas_internal',
  'distributed_customer',
  'open_source_library',
  'internal_only',
]);
const LICENSE_POLICY_SOURCES = Object.freeze(['service', 'repo', 'org', 'built_in']);
const LICENSE_STAGES = Object.freeze(['all', 'code', 'runtime']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The text when it is printable ASCII and within the bound, else null: a changed glob or license
 * id would match something else. */
function exactAscii(value, maxLen) {
  const carried = reconstructPrintableAscii(value, maxLen);
  return carried !== '' && carried === value ? carried : null;
}

class LicensePolicyError extends Error {}

/**
 * Carries the desk's license policy to the scanner image, which judges by it. Null when the desk
 * sent none. An allow or ignore entry this script can't carry exactly is left out, which only
 * makes the gate stricter; a deny entry or an action it can't carry is a LicensePolicyError.
 */
function normalizeLicensePolicy(rawPolicy, rawRules, nowMs) {
  if (rawPolicy === undefined || rawPolicy === null) return null;
  const refuse = (what) => {
    throw new LicensePolicyError(`unusable ${what}`);
  };
  if (!isObject(rawPolicy) || !isObject(rawPolicy.tier_actions)) return refuse('shape');
  const from = (value, allowlist, what) =>
    reconstructFromAllowlist(value, allowlist, '') || refuse(what);
  const list = (value, what) => (Array.isArray(value) ? value : refuse(what));
  const tierActions = {};
  for (const tier of LICENSE_TIERS) {
    tierActions[tier] = from(rawPolicy.tier_actions[tier], LICENSE_ACTIONS, `${tier} action`);
  }
  const policyId = String(rawPolicy.policy_id ?? '');
  const rules = [];
  for (const rule of Array.isArray(rawRules) ? rawRules : []) {
    if (!isObject(rule) || !UUID_RE.test(String(rule.id))) continue;
    const patterns = {};
    let exact = true;
    for (const key of [
      'repo_pattern',
      'package_pattern',
      'ecosystem',
      'license_pattern',
      'path_pattern',
    ]) {
      patterns[key] = rule[key] === null ? null : exactAscii(rule[key], 300);
      if (rule[key] !== null && patterns[key] === null) exact = false;
    }
    const expiresMs = Date.parse(String(rule.expires_at));
    const stage = reconstructFromAllowlist(rule.target_stage, LICENSE_STAGES, '');
    if (!exact || stage === '' || !Number.isFinite(expiresMs) || expiresMs <= nowMs) continue;
    rules.push({
      id: reconstructPrintableAscii(rule.id, 36),
      ...patterns,
      target_stage: stage,
      expires_at: new Date(expiresMs).toISOString(),
    });
  }
  return {
    license_policy: {
      source: from(rawPolicy.source, LICENSE_POLICY_SOURCES, 'source'),
      policy_id: UUID_RE.test(policyId) ? reconstructPrintableAscii(policyId, 36) : null,
      distribution_context: from(rawPolicy.distribution_context, LICENSE_CONTEXTS, 'context'),
      tier_actions: tierActions,
      allow_licenses: list(rawPolicy.allow_licenses, 'allow list')
        .map((entry) => exactAscii(entry, 200))
        .filter((entry) => entry !== null),
      deny_licenses: list(rawPolicy.deny_licenses, 'deny list').map(
        (entry) => exactAscii(entry, 200) ?? refuse('deny list entry')
      ),
      first_party_packages: list(rawPolicy.first_party_packages, 'first-party list')
        .map((entry) => exactAscii(entry, 200))
        .filter((entry) => entry !== null),
    },
    license_ignore_rules: rules,
  };
}

/**
 * Fetches and validates the repository's effective CI policy, active unexpired Risk Exceptions,
 * VEX not_affected IDs and the license policy from Panoptes (`ci_gate.policy_get`).
 */
export async function fetchRemoteCiPolicy({ url, token, repo, requestTimeoutMs }, deps = {}) {
  const validRepo = validateRepoSlug(repo, 'repo');
  const data = await postPanoptesCapability(
    {
      url,
      token,
      capability: 'ci_gate.policy_get',
      payload: { repo: validRepo },
      requestTimeoutMs,
    },
    deps
  );

  const nowMs = resolveNowMs(typeof deps.now === 'function' ? deps.now() : deps.now);
  const policy = normalizeRemotePolicy(data.policy);
  const active_exceptions = normalizeActiveExceptions(data.active_exceptions, nowMs);
  const vex_not_affected_ids = normalizeVexIds(data.vex_not_affected_ids);
  let license = null;
  let license_problem = null;
  try {
    license = normalizeLicensePolicy(data.license_policy, data.license_ignore_rules, nowMs);
  } catch (error) {
    if (!(error instanceof LicensePolicyError)) throw error;
    license_problem = error.message;
  }
  const safeRepo =
    typeof data.repo === 'string' && data.repo.trim()
      ? reconstructPrintableAscii(data.repo.trim(), 100) || validRepo
      : validRepo;

  return {
    repo: safeRepo,
    inherited_from_default: Boolean(data.inherited_from_default),
    policy,
    active_exceptions,
    vex_not_affected_ids,
    license,
    license_problem,
    model_ready: Boolean(data.model_ready),
    active_provider:
      typeof data.active_provider === 'string' && data.active_provider.trim()
        ? scrubSecretText(data.active_provider, '', 64)
        : null,
    skill_version:
      typeof data.skill_version === 'string' ? scrubSecretText(data.skill_version, '', 64) : '',
    skill_commit:
      typeof data.skill_commit === 'string' ? scrubSecretText(data.skill_commit, '', 64) : '',
  };
}

/**
 * What is left of a desk's disabled CI policy when the workflow itself asked for the license gate:
 * that gate alone. Disabling the policy ends the desk's own gates, not the workflow's.
 */
export function licenseGateOnly(result) {
  return {
    ...result,
    license_gate_only: true,
    policy: {
      ...result.policy,
      enabled: true,
      engines: ['osv-scanner'],
      fail_on: 'none',
      fail_on_partial_engine: false,
      fail_on_new_attack_paths: false,
      fail_on_toxic_combinations: false,
      fail_on_license_violation: true,
      post_pr_comment: false,
      llm_audit_mode: 'off',
    },
  };
}

function isScaFinding(finding) {
  const engine = String(finding?.engine ?? '')
    .trim()
    .toLowerCase();
  const ruleId = String(finding?.ruleId ?? finding?.rule_id ?? '')
    .trim()
    .toLowerCase();
  const category = String(finding?.category ?? finding?.properties?.category ?? '')
    .trim()
    .toLowerCase();

  if (ruleId.startsWith('trivy_config:') || ruleId.startsWith('osv:license_')) {
    return false;
  }
  if (category === 'sca' || category === 'dependency' || category === 'vulnerability') {
    return true;
  }
  if (
    ruleId.startsWith('trivy_vuln:') ||
    ruleId.startsWith('osv:') ||
    ruleId.startsWith('cve-') ||
    ruleId.startsWith('ghsa-') ||
    ruleId.startsWith('sca:')
  ) {
    return true;
  }
  if (engine === 'trivy') {
    return !ruleId.startsWith('trivy_config:');
  }
  return SCA_ENGINE_SET.has(engine);
}

function extractReachabilityStatus(finding) {
  const direct = finding?.reachability;
  if (typeof direct === 'string' && direct.trim()) return direct.trim().toLowerCase();
  if (isObject(direct) && typeof direct.status === 'string' && direct.status.trim()) {
    return direct.status.trim().toLowerCase();
  }
  const props = isObject(finding?.properties) ? finding.properties : null;
  if (props) {
    if (typeof props.reachability_status === 'string' && props.reachability_status.trim()) {
      return props.reachability_status.trim().toLowerCase();
    }
    if (typeof props.reachability === 'string' && props.reachability.trim()) {
      return props.reachability.trim().toLowerCase();
    }
    if (
      isObject(props.reachability) &&
      typeof props.reachability.status === 'string' &&
      props.reachability.status.trim()
    ) {
      return props.reachability.status.trim().toLowerCase();
    }
  }
  const evidence = isObject(finding?.evidence) ? finding.evidence : null;
  if (
    evidence &&
    isObject(evidence.reachability) &&
    typeof evidence.reachability.status === 'string'
  ) {
    return evidence.reachability.status.trim().toLowerCase();
  }
  return '';
}

function isKevFinding(finding) {
  if (
    finding?.kev === true ||
    finding?.isKev === true ||
    finding?.is_kev === true ||
    finding?.cisa_kev === true ||
    Boolean(finding?.kev_added_at)
  ) {
    return true;
  }
  const props = isObject(finding?.properties) ? finding.properties : null;
  if (props) {
    if (
      props.kev === true ||
      props.isKev === true ||
      props.is_kev === true ||
      props.cisa_kev === true ||
      Boolean(props.kev_added_at)
    ) {
      return true;
    }
    if (Array.isArray(props.tags)) {
      for (const tag of props.tags) {
        const t = String(tag ?? '')
          .trim()
          .toLowerCase();
        if (t === 'kev' || t === 'cisa-kev' || t === 'cisa_kev') return true;
      }
    }
  }
  if (Array.isArray(finding?.tags)) {
    for (const tag of finding.tags) {
      const t = String(tag ?? '')
        .trim()
        .toLowerCase();
      if (t === 'kev' || t === 'cisa-kev' || t === 'cisa_kev') return true;
    }
  }
  return false;
}

function extractVulnerabilityIds(finding) {
  const ids = new Set();
  const addTokens = (raw) => {
    if (typeof raw !== 'string' || !raw) return;
    for (const match of raw.matchAll(CVE_TOKEN_RE)) {
      if (match[0]) ids.add(match[0].toUpperCase());
    }
    for (const match of raw.matchAll(GHSA_TOKEN_RE)) {
      if (match[0]) ids.add(match[0].toUpperCase());
    }
    for (const match of raw.matchAll(OSV_TOKEN_RE)) {
      if (match[0]) ids.add(match[0].toUpperCase());
    }
  };

  addTokens(finding?.ruleId);
  addTokens(finding?.rule_id);
  addTokens(finding?.title);
  addTokens(finding?.message);
  addTokens(finding?.dedupKey);

  const props = isObject(finding?.properties) ? finding.properties : null;
  if (props) {
    for (const key of ['vuln_id', 'vulnerability_id', 'cve', 'ghsa', 'advisory_id']) {
      if (typeof props[key] === 'string' && props[key].trim()) {
        ids.add(props[key].trim().toUpperCase());
        addTokens(props[key]);
      }
    }
    if (Array.isArray(props.aliases)) {
      for (const alias of props.aliases) {
        if (typeof alias === 'string' && alias.trim()) {
          ids.add(alias.trim().toUpperCase());
          addTokens(alias);
        }
      }
    }
  }
  return [...ids];
}

/**
 * Applies remote Panoptes CI policy adjustments to deterministic findings:
 *   1. Honors active unexpired Risk Exceptions (`rule_id` + `path`) as non-blocking while retaining
 *      them transparently in reports with expiry dates.
 *   2. When `policy.fail_on_reachable_only` is true, downgrades `dev_or_test_only` non-KEV SCA
 *      findings to advisory while keeping `direct_prod_imported` and non-SCA findings blocking.
 *   3. Annotates CVE/GHSA/OSV findings matching `vexNotAffectedIds` with vendor VEX context, and
 *      downgrades blocking ONLY when `policy.honor_vex_not_affected` is explicitly true.
 */
export function applyRemotePolicyAdjustments({
  findings = [],
  policy = {},
  activeExceptions = [],
  vexNotAffectedIds = [],
  now,
} = {}) {
  const list = Array.isArray(findings) ? findings : [];
  const nowMs = resolveNowMs(now);
  const honorExceptions = policy?.honor_risk_exceptions !== false;
  const failOnReachableOnly = policy?.fail_on_reachable_only === true;
  const honorVexNotAffected = policy?.honor_vex_not_affected === true;
  const failOnLicenseViolation = policy?.fail_on_license_violation === true;

  const rawFailOn = String(policy?.fail_on ?? 'high')
    .trim()
    .toLowerCase();
  const failOn = CI_GATE_FAIL_ON_LEVELS.includes(rawFailOn) ? rawFailOn : 'high';
  const minRank = failOn === 'none' ? Infinity : (SEVERITY_RANK[failOn] ?? SEVERITY_RANK.high);

  const validExceptions = honorExceptions ? normalizeActiveExceptions(activeExceptions, nowMs) : [];
  const exceptionMap = new Map();
  for (const ex of validExceptions) {
    const key = `${ex.rule_id.toLowerCase()}::${ex.path}`;
    if (!exceptionMap.has(key)) {
      exceptionMap.set(key, ex);
    }
  }

  const vexSet = new Set(normalizeVexIds(vexNotAffectedIds));

  const adjustedFindings = [];
  const acceptedExceptions = [];
  let vexAnnotatedCount = 0;
  let vexDowngradedCount = 0;
  let reachabilityDowngradedCount = 0;

  for (const original of list) {
    if (!isObject(original)) continue;
    const ruleId = String(original.ruleId ?? original.rule_id ?? '').trim();
    const normPath = normalizePathForMatch(original.path ?? '');
    const severity = normalizeSeverity(original.severity, 'medium');
    const finding = { ...original, severity };

    let nonBlocking = false;
    let policyAdjustment = null;

    // 1. Active unexpired Risk Exception matching (rule_id + path)
    if (honorExceptions && ruleId && normPath) {
      const matchedException = exceptionMap.get(`${ruleId.toLowerCase()}::${normPath}`);
      if (matchedException) {
        nonBlocking = true;
        policyAdjustment = 'accepted_risk_exception';
        finding.status = 'accepted_risk_exception';
        finding.riskException = { ...matchedException };
        acceptedExceptions.push({
          ...matchedException,
          severity,
          ...(typeof original.startLine === 'number' ? { startLine: original.startLine } : {}),
        });
      }
    }

    // 2. Reachability-only gating for dev_or_test_only non-KEV SCA findings
    if (!nonBlocking && failOnReachableOnly && isScaFinding(finding)) {
      const reachStatus = extractReachabilityStatus(finding);
      if (reachStatus === 'dev_or_test_only' && !isKevFinding(finding)) {
        nonBlocking = true;
        policyAdjustment = 'reachability_dev_or_test_only';
        finding.advisory = true;
        finding.advisoryReason = 'reachability_dev_or_test_only';
        reachabilityDowngradedCount += 1;
      }
    }

    // 3. Vendor VEX not_affected matching (always annotate; only downgrade if explicitly enabled)
    if (vexSet.size > 0) {
      const vulnIds = extractVulnerabilityIds(finding);
      const matchedVexIds = vulnIds.filter((id) => vexSet.has(id));
      if (matchedVexIds.length > 0) {
        vexAnnotatedCount += 1;
        const downgradedByVex = !nonBlocking && honorVexNotAffected;
        finding.vexAdvisory = {
          status: 'not_affected',
          matchedIds: matchedVexIds,
          downgraded: downgradedByVex,
          note: downgradedByVex
            ? `Vendor VEX not_affected (${matchedVexIds.join(', ')}) honored by CI policy.`
            : `Vendor VEX not_affected advisory matched (${matchedVexIds.join(', ')}); advisory only.`,
        };
        if (downgradedByVex) {
          nonBlocking = true;
          policyAdjustment = 'vex_not_affected';
          finding.advisory = true;
          finding.advisoryReason = 'vex_not_affected';
          vexDowngradedCount += 1;
        }
      }
    }

    finding.nonBlocking = nonBlocking;
    if (policyAdjustment) {
      finding.policyAdjustment = policyAdjustment;
    }
    adjustedFindings.push(finding);
  }

  // The policy only asks for a review of a `warn` license. A finding with no recorded action came
  // from a scanner's own allowlist, so it is a violation.
  const isDeniedLicense = (item) =>
    String(item.ruleId ?? item.rule_id ?? '')
      .toLowerCase()
      .startsWith('osv:license_') && item.properties?.licenseAction !== 'warn';
  const blockingFindings = adjustedFindings.filter(
    (item) =>
      !item.nonBlocking &&
      ((SEVERITY_RANK[item.severity] ?? 0) >= minRank ||
        (failOnLicenseViolation && isDeniedLicense(item)))
  );

  return {
    findings: adjustedFindings,
    blockingFindings,
    blockingCount: blockingFindings.length,
    totalCount: adjustedFindings.length,
    passed: blockingFindings.length === 0,
    failOn,
    acceptedExceptions,
    vexAnnotatedCount,
    vexDowngradedCount,
    reachabilityDowngradedCount,
  };
}

function defaultGitExec(cwd, args) {
  return execFileSync('git', ['-c', `safe.directory=${cwd}`, ...args], {
    cwd,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    timeout: 30_000,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

/**
 * Computes a deterministic 64-char SHA-256 hex digest of the canonical git diff + refs + skillVersion
 * using strict ref validation (rejecting leading '-' flags) and safe execFileSync argv arrays.
 */
export function computeGitDiffHash(
  { cwd = process.cwd(), baseRef, headRef = 'HEAD', skillVersion = '' } = {},
  deps = {}
) {
  const validBaseRef = validateGitDiffRef(baseRef, 'baseRef');
  const validHeadRef = validateGitDiffRef(headRef, 'headRef');
  const absCwd = resolve(cwd || process.cwd());
  const execGit = deps.execGit ?? defaultGitExec;

  let resolvedBase = validBaseRef;
  let resolvedHead = validHeadRef;
  try {
    const baseRev = execGit(absCwd, ['rev-parse', '--verify', `${validBaseRef}^{commit}`]);
    if (typeof baseRev === 'string' && baseRev.trim()) {
      resolvedBase = baseRev.trim();
    }
  } catch {
    // Keep validated ref string if rev-parse is unavailable in minimal mocks.
  }
  try {
    const headRev = execGit(absCwd, ['rev-parse', '--verify', `${validHeadRef}^{commit}`]);
    if (typeof headRev === 'string' && headRev.trim()) {
      resolvedHead = headRev.trim();
    }
  } catch {
    // Keep validated ref string if rev-parse is unavailable in minimal mocks.
  }

  let rawDiff;
  try {
    rawDiff = execGit(absCwd, [
      'diff',
      '--no-ext-diff',
      '--no-color',
      validBaseRef,
      validHeadRef,
      '--',
    ]);
  } catch (error) {
    const stderr =
      error && typeof error === 'object' && 'stderr' in error ? String(error.stderr ?? '') : '';
    const detail = scrubSecretText(
      stderr || (error instanceof Error ? error.message : 'git diff failed'),
      '',
      180
    );
    throw new Error(
      `Unable to compute git diff between "${validBaseRef}" and "${validHeadRef}": ${detail}`,
      { cause: error }
    );
  }

  const canonicalDiff = String(rawDiff ?? '').replace(/\r\n/g, '\n');
  const canonicalPayload = JSON.stringify({
    v: 1,
    baseRef: resolvedBase,
    headRef: resolvedHead,
    skillVersion: String(skillVersion ?? '').trim(),
    diff: canonicalDiff,
  });

  return createHash('sha256').update(canonicalPayload, 'utf8').digest('hex');
}

function normalizeAuditFindings(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  for (const item of rawList) {
    if (!isObject(item)) continue;
    const verdict = reconstructFromAllowlist(
      item.verdict ?? 'unclear',
      FINDING_VERDICT_ALLOWLIST,
      'unclear'
    );
    const severity = reconstructFromAllowlist(
      normalizeSeverity(item.severity, 'medium'),
      SEVERITY_ALLOWLIST,
      'medium'
    );
    const confidence = reconstructFromAllowlist(
      item.confidence ?? '',
      FINDING_CONFIDENCE_ALLOWLIST,
      ''
    );
    const lineNum =
      typeof item.line === 'number' && Number.isInteger(item.line) && item.line >= 1
        ? Math.floor(item.line)
        : null;
    out.push({
      id: typeof item.id === 'string' ? reconstructPrintableAscii(item.id.trim(), 80) : '',
      verdict,
      severity,
      confidence,
      title: scrubSecretText(item.title || 'Deep audit finding', '', 200),
      file_path: scrubSecretText(item.file_path ?? item.path ?? 'repository', '', 300),
      line: lineNum,
      category:
        typeof item.category === 'string' && item.category.trim()
          ? scrubSecretText(item.category, '', 80)
          : null,
      summary:
        typeof item.summary === 'string' && item.summary.trim()
          ? scrubSecretText(item.summary, '', 400)
          : null,
    });
  }
  return out;
}

function normalizeAuditResponse(status, data, fallback = {}) {
  const safeStatus = reconstructFromAllowlist(status, AUDIT_STATUS_ALLOWLIST, 'failed');
  const findings = normalizeAuditFindings(data.findings ?? fallback.findings ?? []);
  const confirmedFromFindings = findings.filter((f) => f.verdict === 'confirmed').length;
  const primitiveFromFindings = findings.filter((f) => f.verdict === 'primitive').length;
  const refutedFromFindings = findings.filter(
    (f) => f.verdict === 'refuted' || f.verdict === 'not_security'
  ).length;
  const unclearFromFindings = findings.filter((f) => f.verdict === 'unclear').length;

  const spentMicros = nonNegInt(data.spent_micros ?? fallback.spent_micros, 0);
  const budgetMicros = nonNegInt(data.budget_micros ?? fallback.budget_micros, 0);
  const monthlySpentMicros = nonNegInt(
    data.monthly_spent_micros ?? fallback.monthly_spent_micros,
    0
  );
  const monthlyBudgetMicros = nonNegInt(
    data.monthly_budget_micros ?? fallback.monthly_budget_micros,
    0
  );
  const safeVerdict = reconstructFromAllowlist(
    data.verdict ?? fallback.verdict ?? 'advisory',
    AUDIT_VERDICT_ALLOWLIST,
    'advisory'
  );
  const rawRunId =
    typeof data.run_id === 'string' && data.run_id.trim()
      ? data.run_id.trim()
      : typeof fallback.run_id === 'string' && fallback.run_id.trim()
        ? fallback.run_id.trim()
        : '';
  const safeRunId = rawRunId ? reconstructPrintableAscii(rawRunId, 80) : null;
  const safeBlockOn = reconstructFromAllowlist(
    data.block_on ?? fallback.block_on ?? '',
    CI_LLM_AUDIT_BLOCK_ON,
    null
  );
  const rawMatchedPaths = Array.isArray(data.matched_paths)
    ? data.matched_paths
    : Array.isArray(fallback.matched_paths)
      ? fallback.matched_paths
      : [];
  const safeMatchedPaths = rawMatchedPaths
    .filter((p) => typeof p === 'string' && p.trim().length > 0)
    .map((p) => reconstructPrintableAscii(p.trim(), 500))
    .filter(Boolean)
    .slice(0, 100);
  const safeReason =
    typeof data.reason === 'string' && data.reason.trim()
      ? scrubSecretText(data.reason, '', 180)
      : typeof fallback.reason === 'string' && fallback.reason.trim()
        ? scrubSecretText(fallback.reason, '', 180)
        : null;
  const safeWarning =
    typeof fallback.warning === 'string' && fallback.warning.trim()
      ? scrubSecretText(fallback.warning, '', 240)
      : '';

  return {
    status: safeStatus,
    verdict: safeVerdict,
    reason: safeReason,
    matched_paths: safeMatchedPaths,
    run_id: safeRunId,
    block_on: safeBlockOn,
    spent_micros: spentMicros,
    spent_usd: formatMicrosToUsd(spentMicros),
    budget_micros: budgetMicros,
    monthly_spent_micros: monthlySpentMicros,
    monthly_budget_micros: monthlyBudgetMicros,
    confirmed_count: Math.max(
      nonNegInt(data.confirmed_count ?? fallback.confirmed_count, confirmedFromFindings),
      confirmedFromFindings
    ),
    primitive_count: nonNegInt(data.primitive_count, primitiveFromFindings),
    refuted_count: nonNegInt(data.refuted_count, refutedFromFindings),
    unclear_count: nonNegInt(data.unclear_count, unclearFromFindings),
    findings,
    timed_out: Boolean(fallback.timed_out),
    ...(safeWarning ? { warning: safeWarning } : {}),
  };
}

function sanitizeDeterministicSummary(items) {
  if (!Array.isArray(items)) return [];
  const out = [];
  for (const item of items) {
    if (!isObject(item) || out.length >= 40) continue;
    const engine = scrubSecretText(item.engine || 'scanner', '', 40);
    const ruleId = scrubSecretText(item.rule_id ?? item.ruleId ?? 'finding', '', 120);
    const severity = reconstructFromAllowlist(
      normalizeSeverity(item.severity, 'medium'),
      SEVERITY_ALLOWLIST,
      'medium'
    );
    const path = scrubSecretText(normalizePathForMatch(item.path || 'repository'), '', 400);
    if (!engine || !ruleId || !path) continue;
    const rawLine = item.line ?? item.startLine;
    const line =
      typeof rawLine === 'number' &&
      Number.isInteger(rawLine) &&
      rawLine >= 1 &&
      rawLine <= 10_000_000
        ? Math.floor(rawLine)
        : undefined;
    out.push({
      engine,
      rule_id: ruleId,
      severity,
      path,
      ...(line !== undefined ? { line } : {}),
    });
  }
  return out;
}

/**
 * Extracts up to 40 highest-severity deterministic findings formatted for `ci_gate.audit_request`.
 */
export function extractDeterministicSummary(findings = [], maxItems = 40) {
  const list = Array.isArray(findings) ? findings : [];
  const limit = Math.max(0, Math.min(40, Math.floor(maxItems)));
  const sorted = [...list].sort((a, b) => {
    const rankA = SEVERITY_RANK[normalizeSeverity(a?.severity, 'medium')] ?? 0;
    const rankB = SEVERITY_RANK[normalizeSeverity(b?.severity, 'medium')] ?? 0;
    if (rankA !== rankB) return rankB - rankA;
    return String(a?.path ?? '').localeCompare(String(b?.path ?? ''));
  });
  return sanitizeDeterministicSummary(sorted.slice(0, limit));
}

/**
 * Determines whether deterministic scan results contain a security risk signal
 * (auth-parity findings, attack-delta regressions, intent-drift findings, or critical/high issues).
 */
export function detectRiskSignal({ findings = [], attackDelta = null } = {}) {
  if (isObject(attackDelta)) {
    const verdict = String(attackDelta.verdict ?? '').toLowerCase();
    if (
      verdict === 'block' ||
      verdict === 'warn' ||
      nonNegInt(attackDelta.newPathCount, 0) > 0 ||
      nonNegInt(attackDelta.newToxicCombinationCount, 0) > 0 ||
      nonNegInt(attackDelta.newlyReachableCrownJewelCount, 0) > 0
    ) {
      return true;
    }
  }
  const list = Array.isArray(findings) ? findings : [];
  for (const item of list) {
    if (!isObject(item) || item.nonBlocking === true) continue;
    const engine = String(item.engine ?? '')
      .trim()
      .toLowerCase();
    if (engine === 'auth-parity' || engine === 'attack-delta' || engine === 'intent-drift') {
      return true;
    }
    const sev = normalizeSeverity(item.severity, 'medium');
    if (sev === 'critical' || sev === 'high') {
      return true;
    }
  }
  return false;
}

/**
 * Requests a budgeted Cloudflare security-audit-skill PR diff audit via Panoptes (`ci_gate.audit_request`)
 * and polls `ci_gate.audit_status` with bounded backoff until terminal or timeout (failing open as advisory).
 */
export async function runBudgetedLlmAudit(
  {
    url,
    token,
    repo,
    branch,
    baseBranch,
    baseSha,
    headSha,
    prNumber,
    isFork = false,
    prLabels = [],
    changedFiles = [],
    diffHash,
    hasRiskSignal = false,
    forceMode = 'policy',
    deterministicSummary = [],
    timeoutSeconds = DEFAULT_AUDIT_TIMEOUT_SECONDS,
    pollIntervalMs = DEFAULT_POLL_INTERVAL_MS,
    wait = true,
    requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
  },
  deps = {}
) {
  const validRepo = validateRepoSlug(repo, 'repo');
  const validBranch = validateBranchName(branch, 'branch');
  const validBaseBranch = validateBranchName(baseBranch, 'baseBranch');

  const safeForceMode = forceMode === 'request' ? 'request' : 'policy';
  const safeTimeoutSeconds =
    typeof timeoutSeconds === 'number' && Number.isFinite(timeoutSeconds) && timeoutSeconds > 0
      ? Math.min(3600, timeoutSeconds)
      : DEFAULT_AUDIT_TIMEOUT_SECONDS;
  const safeInitialPollMs =
    typeof pollIntervalMs === 'number' && Number.isFinite(pollIntervalMs) && pollIntervalMs >= 1
      ? Math.min(MAX_POLL_INTERVAL_MS, Math.floor(pollIntervalMs))
      : DEFAULT_POLL_INTERVAL_MS;

  const safeBaseSha = typeof baseSha === 'string' ? reconstructHexLower(baseSha, [40, 64]) : '';
  const safeHeadSha = typeof headSha === 'string' ? reconstructHexLower(headSha, [40, 64]) : '';
  const safeDiffHash = typeof diffHash === 'string' ? reconstructHexLower(diffHash, [64]) : '';
  const safePrNumber =
    typeof prNumber === 'number' &&
    Number.isInteger(prNumber) &&
    prNumber >= 1 &&
    prNumber <= 2_147_483_647
      ? Math.floor(prNumber)
      : null;

  const payload = {
    repo: reconstructPrintableAscii(validRepo, 100),
    branch: reconstructPrintableAscii(validBranch, 200),
    base_branch: reconstructPrintableAscii(validBaseBranch, 200),
    ...(safeBaseSha ? { base_sha: safeBaseSha } : {}),
    ...(safeHeadSha ? { head_sha: safeHeadSha } : {}),
    ...(safePrNumber !== null ? { pr_number: safePrNumber } : {}),
    is_fork: Boolean(isFork),
    pr_labels: Array.isArray(prLabels)
      ? prLabels
          .filter((l) => typeof l === 'string' && l.trim().length > 0)
          .map((l) => scrubSecretText(l, '', 100))
          .filter(Boolean)
          .slice(0, 50)
      : [],
    changed_files: Array.isArray(changedFiles)
      ? changedFiles
          .filter((f) => typeof f === 'string' && f.trim().length > 0)
          .map((f) => scrubSecretText(normalizePathForMatch(f), '', 500))
          .filter(Boolean)
          .slice(0, 2000)
      : [],
    ...(safeDiffHash ? { diff_hash: safeDiffHash } : {}),
    has_risk_signal: Boolean(hasRiskSignal),
    force_mode: safeForceMode,
    deterministic_summary: sanitizeDeterministicSummary(deterministicSummary),
  };

  const reqData = await postPanoptesCapability(
    {
      url,
      token,
      capability: 'ci_gate.audit_request',
      payload,
      requestTimeoutMs,
    },
    deps
  );

  const action = String(reqData.action ?? 'skipped')
    .trim()
    .toLowerCase();

  if (action === 'skipped' || action === 'cached' || action === 'budget_exhausted') {
    const defaultVerdict =
      action === 'skipped' ? 'not_run' : action === 'budget_exhausted' ? 'advisory' : 'pass';
    return normalizeAuditResponse(action, reqData, {
      verdict: reqData.verdict ?? defaultVerdict,
      spent_micros: action === 'cached' || action === 'skipped' ? 0 : reqData.spent_micros,
    });
  }

  const runId = typeof reqData.run_id === 'string' ? reqData.run_id.trim() : '';
  if (!runId) {
    return normalizeAuditResponse('failed', reqData, {
      verdict: 'advisory',
      warning: 'Panoptes ci_gate.audit_request did not return a run_id; failing open as advisory.',
    });
  }

  if (!wait) {
    return normalizeAuditResponse(action === 'in_progress' ? 'in_progress' : 'queued', reqData, {
      verdict: 'pending',
      run_id: runId,
    });
  }

  const nowMs = deps.nowMs ?? (() => Date.now());
  const sleepFn = deps.sleep ?? ((ms) => sleep(ms));
  const deadlineMs = nowMs() + safeTimeoutSeconds * 1000;
  let currentIntervalMs = safeInitialPollMs;
  let latestStatus = reqData;

  while (true) {
    const remainingBeforePoll = deadlineMs - nowMs();
    if (remainingBeforePoll <= 0) {
      return normalizeAuditResponse(
        'timeout',
        { ...latestStatus, verdict: 'advisory' },
        {
          verdict: 'advisory',
          run_id: runId,
          reason: reqData.reason ?? null,
          matched_paths: reqData.matched_paths ?? [],
          timed_out: true,
          warning: `Deep security audit timed out after ${safeTimeoutSeconds}s; failing open as advisory so deterministic gate results are preserved.`,
        }
      );
    }

    const statusData = await postPanoptesCapability(
      {
        url,
        token,
        capability: 'ci_gate.audit_status',
        payload: { run_id: runId },
        requestTimeoutMs: Math.min(requestTimeoutMs, Math.max(100, remainingBeforePoll)),
      },
      deps
    );
    latestStatus = statusData;

    const state = String(statusData.state ?? '')
      .trim()
      .toLowerCase();
    if (state === 'done' || state === 'budget_capped' || state === 'failed') {
      // An older desk does not report the commit, so there is nothing to compare.
      const auditedCommit =
        typeof statusData.commit === 'string'
          ? reconstructHexLower(statusData.commit, [40, 64])
          : '';
      if (safeHeadSha && auditedCommit && auditedCommit !== safeHeadSha) {
        return normalizeAuditResponse(
          'failed',
          {
            run_id: runId,
            block_on: statusData.block_on,
            spent_micros: statusData.spent_micros,
            budget_micros: statusData.budget_micros,
            monthly_spent_micros: statusData.monthly_spent_micros,
            monthly_budget_micros: statusData.monthly_budget_micros,
          },
          {
            verdict: 'advisory',
            reason: reqData.reason ?? null,
            matched_paths: reqData.matched_paths ?? [],
            warning: `Deep security audit checked out ${auditedCommit.slice(0, 12)}, not the requested ${safeHeadSha.slice(0, 12)}; its verdict is set aside and deterministic gate results are preserved.`,
          }
        );
      }
      return normalizeAuditResponse(state, statusData, {
        run_id: runId,
        reason: reqData.reason ?? null,
        matched_paths: reqData.matched_paths ?? [],
        budget_micros: reqData.budget_micros,
        monthly_spent_micros: reqData.monthly_spent_micros,
        monthly_budget_micros: reqData.monthly_budget_micros,
      });
    }

    const remainingAfterPoll = deadlineMs - nowMs();
    if (remainingAfterPoll <= 0) {
      return normalizeAuditResponse(
        'timeout',
        { ...latestStatus, verdict: 'advisory' },
        {
          verdict: 'advisory',
          run_id: runId,
          reason: reqData.reason ?? null,
          matched_paths: reqData.matched_paths ?? [],
          timed_out: true,
          warning: `Deep security audit timed out after ${safeTimeoutSeconds}s; failing open as advisory so deterministic gate results are preserved.`,
        }
      );
    }

    const delayMs = Math.min(currentIntervalMs, remainingAfterPoll);
    if (delayMs > 0) {
      await sleepFn(delayMs);
    }
    currentIntervalMs = Math.min(
      MAX_POLL_INTERVAL_MS,
      Math.max(currentIntervalMs + 1, Math.round(currentIntervalMs * 1.5))
    );
  }
}

/**
 * Safely reads PR labels, fork status, base/head SHAs, and PR number from GITHUB_EVENT_PATH.
 */
export function readGithubEventMetadata(eventPath) {
  const empty = {
    prNumber: null,
    prLabels: [],
    isFork: false,
    baseBranch: '',
    baseSha: '',
    headSha: '',
  };
  if (typeof eventPath !== 'string' || !eventPath.trim()) {
    return empty;
  }
  const fileRes = readBoundedRegularFile(
    eventPath.trim(),
    MAX_GITHUB_EVENT_BYTES,
    'GitHub event file'
  );
  if (!fileRes.ok) {
    return empty;
  }
  try {
    const raw = JSON.parse(fileRes.text);
    if (!isObject(raw)) return empty;
    const pr = isObject(raw.pull_request) ? raw.pull_request : null;
    if (!pr) return empty;

    const prNumber =
      typeof pr.number === 'number' &&
      Number.isInteger(pr.number) &&
      pr.number >= 1 &&
      pr.number <= 2_147_483_647
        ? Math.floor(pr.number)
        : null;
    const prLabels = Array.isArray(pr.labels)
      ? pr.labels
          .map((item) =>
            isObject(item) && typeof item.name === 'string'
              ? reconstructPrintableAscii(item.name.trim(), 100).trim()
              : ''
          )
          .filter(Boolean)
          .slice(0, 50)
      : [];
    const baseObj = isObject(pr.base) ? pr.base : {};
    const headObj = isObject(pr.head) ? pr.head : {};
    const headRepo = isObject(headObj.repo) ? headObj.repo : null;
    const baseRepo = isObject(baseObj.repo) ? baseObj.repo : null;
    const repoObj = isObject(raw.repository) ? raw.repository : null;
    const baseFullName =
      (typeof baseRepo?.full_name === 'string' && baseRepo.full_name) ||
      (typeof repoObj?.full_name === 'string' && repoObj.full_name) ||
      '';
    const headFullName = typeof headRepo?.full_name === 'string' ? headRepo.full_name : '';
    const isFork =
      headRepo?.fork === true ||
      (Boolean(baseFullName) && Boolean(headFullName) && headFullName !== baseFullName);

    return {
      prNumber,
      prLabels,
      isFork,
      baseBranch:
        typeof baseObj.ref === 'string' ? reconstructPrintableAscii(baseObj.ref.trim(), 200) : '',
      baseSha: typeof baseObj.sha === 'string' ? reconstructHexLower(baseObj.sha, [40, 64]) : '',
      headSha: typeof headObj.sha === 'string' ? reconstructHexLower(headObj.sha, [40, 64]) : '',
    };
  } catch {
    return empty;
  }
}

/** The findings of a SARIF report; none when no report is named, null when it can't be read. */
function readFindingsFromSarif(sarifPath) {
  if (typeof sarifPath !== 'string' || !sarifPath.trim()) return [];
  const fileRes = readBoundedRegularFile(
    sarifPath.trim(),
    MAX_LOCAL_JSON_FILE_BYTES,
    'SARIF report'
  );
  if (!fileRes.ok) return null;
  try {
    const doc = JSON.parse(fileRes.text);
    if (!isObject(doc) || !Array.isArray(doc.runs)) return null;
    const findings = [];
    for (const run of doc.runs) {
      if (!isObject(run)) continue;
      const driver = isObject(run.tool) && isObject(run.tool.driver) ? run.tool.driver : {};
      const rules = Array.isArray(driver.rules) ? driver.rules : [];
      const rulesById = new Map();
      for (const rule of rules) {
        if (isObject(rule) && typeof rule.id === 'string') {
          rulesById.set(rule.id, rule);
        }
      }
      const results = Array.isArray(run.results) ? run.results : [];
      for (const res of results) {
        if (!isObject(res) || typeof res.ruleId !== 'string') continue;
        const ruleMeta =
          rulesById.get(res.ruleId) ??
          (typeof res.ruleIndex === 'number' ? rules[res.ruleIndex] : null);
        const props = isObject(res.properties) ? res.properties : {};
        const locs = Array.isArray(res.locations) ? res.locations : [];
        const firstLoc = isObject(locs[0]) ? locs[0] : {};
        const phys = isObject(firstLoc.physicalLocation) ? firstLoc.physicalLocation : {};
        const art = isObject(phys.artifactLocation) ? phys.artifactLocation : {};
        const reg = isObject(phys.region) ? phys.region : {};
        const startLine =
          typeof reg.startLine === 'number' && Number.isInteger(reg.startLine) && reg.startLine >= 1
            ? Math.floor(reg.startLine)
            : 1;
        const path =
          reconstructPrintableAscii(normalizePathForMatch(art.uri ?? 'repository'), 500) ||
          'repository';
        const severity = reconstructFromAllowlist(
          normalizeSeverity(props.severity ?? props['security-severity'] ?? res.level, 'medium'),
          SEVERITY_ALLOWLIST,
          'medium'
        );
        const engine =
          typeof props.engine === 'string'
            ? reconstructPrintableAscii(props.engine.trim(), 48) || 'panoptes'
            : 'panoptes';
        const ruleId = reconstructPrintableAscii(res.ruleId.trim(), 180) || 'finding';
        const message =
          isObject(res.message) && typeof res.message.text === 'string'
            ? reconstructPrintableAscii(res.message.text, 500)
            : ruleId;
        const title =
          isObject(ruleMeta) &&
          isObject(ruleMeta.shortDescription) &&
          typeof ruleMeta.shortDescription.text === 'string'
            ? reconstructPrintableAscii(ruleMeta.shortDescription.text, 240)
            : ruleId;
        const remediation =
          isObject(ruleMeta) && isObject(ruleMeta.help) && typeof ruleMeta.help.text === 'string'
            ? reconstructPrintableAscii(ruleMeta.help.text, 500)
            : undefined;
        findings.push({
          engine,
          ruleId,
          severity,
          path,
          startLine,
          title,
          message,
          ...(remediation ? { remediation } : {}),
          properties: props,
        });
      }
    }
    return findings;
  } catch {
    return null;
  }
}

/** Stands in for the findings of a SARIF report nobody could read, which are not zero findings. */
const UNREADABLE_SARIF_FINDING = Object.freeze({
  engine: 'panoptes',
  ruleId: 'panoptes:sarif-unreadable',
  severity: 'critical',
  path: 'repository',
  startLine: 1,
  title: 'The SARIF report could not be read',
  message:
    'The SARIF report of this run is missing, over 32 MiB or malformed, so its findings are not known.',
  remediation: 'Read the job log for the engine that failed, or scan less at once.',
  properties: {},
});

/** Stands in for the attack-delta and partial-engine blockers of a gate summary nobody could read. */
const UNREADABLE_SUMMARY_FINDING = Object.freeze({
  engine: 'panoptes',
  ruleId: 'panoptes:summary-unreadable',
  severity: 'critical',
  path: 'repository',
  startLine: 1,
  title: 'The gate summary could not be read',
  message:
    'The gate summary of this run is missing, over 32 MiB or malformed, so its attack-delta and partial-engine results are not known.',
  remediation: 'Read the job log for the step that failed, then run the gate again.',
  properties: {},
});

/** The gate summary, or null when a named one can't be read. No name means no summary to miss. */
function readGateSummary(summaryPath) {
  if (!summaryPath) return {};
  const fileRes = readBoundedRegularFile(summaryPath, MAX_LOCAL_JSON_FILE_BYTES, 'summary JSON');
  if (!fileRes.ok) return null;
  try {
    const parsed = JSON.parse(fileRes.text);
    return isObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function resolveBearerToken(tokenFile, env) {
  if (tokenFile && tokenFile.trim()) {
    const absPath = resolve(tokenFile.trim());
    const fileRes = readBoundedRegularFile(absPath, MAX_TOKEN_FILE_BYTES, '--token-file');
    if (!fileRes.ok) {
      throw new CiGateUsageError(
        fileRes.code === 'EINVAL' || fileRes.code === 'EFBIG'
          ? `--token-file "${tokenFile}" must be a small regular file.`
          : `Unable to read --token-file "${tokenFile}".`
      );
    }
    const content = fileRes.text.trim();
    const firstLine = content.split(/\r?\n/)[0]?.trim() ?? '';
    const safeToken = reconstructTokenAscii(firstLine, 4096);
    if (!safeToken) {
      throw new CiGateUsageError(`--token-file "${tokenFile}" is empty or invalid.`);
    }
    return { token: safeToken, source: 'token-file' };
  }
  if (typeof env.PANOPTES_TOKEN === 'string' && env.PANOPTES_TOKEN.trim()) {
    const safeToken = reconstructTokenAscii(env.PANOPTES_TOKEN.trim(), 4096);
    if (safeToken) return { token: safeToken, source: 'PANOPTES_TOKEN' };
  }
  if (typeof env.PANOPTES_MCP_TOKEN === 'string' && env.PANOPTES_MCP_TOKEN.trim()) {
    const safeToken = reconstructTokenAscii(env.PANOPTES_MCP_TOKEN.trim(), 4096);
    if (safeToken) return { token: safeToken, source: 'PANOPTES_MCP_TOKEN' };
  }
  throw new CiGateUsageError(
    'Missing Panoptes bearer token. Set PANOPTES_TOKEN (or pass --token-file <path>).'
  );
}

export function formatPolicyReport(result) {
  const p = result.policy;
  const prCapUsd = formatMicrosToUsd(p.llm_audit_per_pr_budget_micros);
  const monthSpentUsd = formatMicrosToUsd(p.monthly_spent_micros);
  const monthCapUsd = formatMicrosToUsd(p.llm_audit_monthly_budget_micros);
  const monthRemUsd = formatMicrosToUsd(p.monthly_remaining_micros);
  const lines = [
    `Panoptes Remote CI Gate Policy: ${result.repo}`,
    `Source:               ${result.inherited_from_default ? 'desk default (*)' : 'repository override'}`,
    `Gate enabled:         ${p.enabled ? 'yes' : 'no'}`,
    `Engines:              ${p.engines.join(', ')}`,
    `Fail on severity:     ${p.fail_on}`,
    `Fail partial engine:  ${p.fail_on_partial_engine ? 'yes' : 'no'}`,
    `Fail license policy:  ${p.fail_on_license_violation ? 'yes' : 'no'}`,
    `License policy:       ${
      result.license
        ? `${result.license.license_policy.source} (${result.license.license_policy.distribution_context}, ${result.license.license_ignore_rules.length} ignore rules)`
        : (result.license_problem ?? 'not provided by this desk')
    }`,
    `Reachable-only SCA:   ${p.fail_on_reachable_only ? 'yes' : 'no'}`,
    `Honor Risk Exc.:      ${p.honor_risk_exceptions ? 'yes' : 'no'} (${result.active_exceptions.length} active unexpired)`,
    `Honor VEX not_aff.:   ${p.honor_vex_not_affected ? 'yes' : 'no'} (${result.vex_not_affected_ids.length} advisory IDs)`,
    `Sticky PR comment:    ${p.post_pr_comment ? 'yes' : 'no'} (fix hints: ${p.include_fix_hints ? 'yes' : 'no'})`,
    '',
    'Deep Security Audit (cloudflare/security-audit-skill)',
    `Mode:                 ${p.llm_audit_mode}`,
    `Trigger label:        ${p.llm_audit_trigger_label}`,
    `Block on:             ${p.llm_audit_block_on}`,
    `Allow fork PRs:       ${p.llm_audit_allow_forks ? 'yes' : 'no'}`,
    `Per-PR cap:           $${prCapUsd}`,
    `Monthly repo budget:  $${monthSpentUsd} spent / $${monthCapUsd} cap ($${monthRemUsd} remaining)`,
    `Model provider:       ${result.model_ready ? result.active_provider || 'ready' : 'not ready (disabled)'}`,
    `Skill version:        ${result.skill_version || 'unknown'}${result.skill_commit ? ` (${result.skill_commit.slice(0, 7)})` : ''}`,
  ];
  return `${lines.join('\n')}\n`;
}

export function formatAuditReport(result) {
  const lines = [
    'Panoptes Deep Security Audit (cloudflare/security-audit-skill)',
    `Status:               ${result.status}`,
    `Verdict:              ${result.verdict}`,
    ...(result.run_id ? [`Run ID:               ${result.run_id}`] : []),
    ...(result.reason ? [`Detail:               ${result.reason}`] : []),
    `Spend:                $${result.spent_usd} / $${formatMicrosToUsd(result.budget_micros)} PR cap | $${formatMicrosToUsd(result.monthly_spent_micros)} / $${formatMicrosToUsd(result.monthly_budget_micros)} monthly repo cap`,
    `Candidates reviewed:  ${result.confirmed_count} confirmed, ${result.primitive_count} primitive, ${result.refuted_count} refuted, ${result.unclear_count} unclear`,
  ];
  if (result.warning) {
    lines.push(`Warning:              ${result.warning}`);
  }
  const confirmed = (result.findings || []).filter((f) => f.verdict === 'confirmed');
  if (confirmed.length > 0) {
    lines.push('', 'Confirmed Findings:');
    for (const item of confirmed) {
      const loc = item.line ? `${item.file_path}:${item.line}` : item.file_path;
      lines.push(
        `- [${item.severity.toUpperCase()}] ${item.category || 'security'} ${loc} -- ${item.title}`
      );
    }
  }
  return `${lines.join('\n')}\n`;
}

export function usageText() {
  return [
    'Panoptes Remote CI Gate & Budgeted Deep Security Audit CLI (panoptes ci-gate)',
    '',
    'Usage:',
    '  panoptes ci-gate policy --repo <owner/repo> [--url <url>] [--token-file <path>] [--json]',
    '      Fetch and display the resolved remote CI gate policy and monthly LLM audit budget status.',
    '',
    '  panoptes ci-gate audit --repo <owner/repo> --branch <head> --base-branch <base> [options]',
    '      Trigger (and optionally wait for) a budgeted cloudflare/security-audit-skill PR diff audit.',
    '',
    'Audit options:',
    '  --repo <owner/repo>          Repository slug (required)',
    '  --branch <head>              Head branch name (required)',
    '  --base-branch <base>         Base branch name (required)',
    '  --base-sha <sha>             Optional base commit SHA',
    '  --head-sha <sha>             Head commit the verdict must be for (recommended)',
    '  --diff-base <git-ref>        Optional git ref to resolve changed files and canonical diff hash',
    '  --git-root <dir>             Git repository root for --diff-base (default: cwd)',
    '  --pr <number>                Optional pull request number',
    '  --label <name>               Pull request label (repeatable)',
    '  --is-fork                    Mark pull request as originating from a fork',
    '  --has-risk-signal            Mark deterministic scan risk signal as present',
    '  --force-mode policy|request  Request mode (default: policy; desk off/fork policy always wins)',
    '  --wait                       Poll ci_gate.audit_status until completion or timeout',
    '  --timeout-seconds <n>        Max wait time in seconds when --wait is set (default: 300)',
    '  --url <url>                  Panoptes HTTPS origin (or PANOPTES_URL env var)',
    '  --token-file <path>          Read bearer token from a file (or PANOPTES_TOKEN env var; never --token)',
    '  --json                       Emit machine-readable JSON output',
    '  --help, -h                   Show this help text',
  ].join('\n');
}

function parseFlagValue(argv, index, flag, inlineValue) {
  if (inlineValue !== null) return { value: inlineValue, nextIndex: index };
  const nextIndex = index + 1;
  const val = argv[nextIndex];
  if (val === undefined) {
    throw new CiGateUsageError(`Missing value for ${flag}.`);
  }
  return { value: val, nextIndex };
}

function rejectRawTokenFlag() {
  throw new CiGateUsageError(
    'Raw bearer tokens are not accepted on --token because CLI arguments appear in process listings. Use --token-file <path> or PANOPTES_TOKEN instead.'
  );
}

function parsePolicyArgs(argv) {
  const opts = {
    help: false,
    repo: '',
    url: '',
    tokenFile: '',
    json: false,
    out: '',
    licensePolicyOut: '',
    workflowLicenseGate: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const raw = argv[i];
    if (!raw) continue;
    const eq = raw.indexOf('=');
    const flag = eq >= 0 ? raw.slice(0, eq) : raw;
    const inlineValue = eq >= 0 ? raw.slice(eq + 1) : null;
    const next = () => {
      const res = parseFlagValue(argv, i, flag, inlineValue);
      i = res.nextIndex;
      return res.value;
    };
    switch (flag) {
      case '--help':
      case '-h':
        opts.help = true;
        break;
      case '--license-policy-out':
        opts.licensePolicyOut = next();
        break;
      case '--workflow-license-gate':
        opts.workflowLicenseGate = next() === 'true';
        break;
      case '--repo':
        opts.repo = next();
        break;
      case '--url':
      case '--panoptes-url':
        opts.url = next();
        break;
      case '--token-file':
        opts.tokenFile = next();
        break;
      case '--out':
        opts.out = next();
        break;
      case '--json':
        opts.json = true;
        break;
      case '--token':
        rejectRawTokenFlag();
        break;
      default:
        throw new CiGateUsageError(`Unknown option "${flag}" for "panoptes ci-gate policy".`);
    }
  }
  return opts;
}

function parseAuditArgs(argv) {
  const opts = {
    help: false,
    repo: '',
    branch: '',
    baseBranch: '',
    baseSha: '',
    headSha: '',
    diffBase: '',
    gitRoot: '',
    prNumber: null,
    prLabels: [],
    isFork: false,
    hasRiskSignal: false,
    forceMode: 'policy',
    wait: false,
    timeoutSeconds: DEFAULT_AUDIT_TIMEOUT_SECONDS,
    pollIntervalMs: DEFAULT_POLL_INTERVAL_MS,
    url: '',
    tokenFile: '',
    json: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const raw = argv[i];
    if (!raw) continue;
    const eq = raw.indexOf('=');
    const flag = eq >= 0 ? raw.slice(0, eq) : raw;
    const inlineValue = eq >= 0 ? raw.slice(eq + 1) : null;
    const next = () => {
      const res = parseFlagValue(argv, i, flag, inlineValue);
      i = res.nextIndex;
      return res.value;
    };
    switch (flag) {
      case '--help':
      case '-h':
        opts.help = true;
        break;
      case '--repo':
        opts.repo = next();
        break;
      case '--branch':
        opts.branch = next();
        break;
      case '--base-branch':
        opts.baseBranch = next();
        break;
      case '--base-sha':
        opts.baseSha = next();
        break;
      case '--head-sha':
        opts.headSha = next();
        break;
      case '--diff-base':
        opts.diffBase = validateGitDiffRef(next(), '--diff-base');
        break;
      case '--git-root':
        opts.gitRoot = next();
        break;
      case '--pr': {
        const rawPr = next().trim();
        if (!/^[1-9][0-9]*$/.test(rawPr)) {
          throw new CiGateUsageError('--pr must be a positive integer.');
        }
        opts.prNumber = Number.parseInt(rawPr, 10);
        break;
      }
      case '--label':
        opts.prLabels.push(next());
        break;
      case '--is-fork':
        opts.isFork = true;
        break;
      case '--has-risk-signal':
        opts.hasRiskSignal = true;
        break;
      case '--force-mode': {
        const val = next().trim().toLowerCase();
        if (val !== 'policy' && val !== 'request') {
          throw new CiGateUsageError('--force-mode must be "policy" or "request".');
        }
        opts.forceMode = val;
        break;
      }
      case '--wait':
        opts.wait = true;
        break;
      case '--timeout-seconds': {
        const rawSec = next().trim();
        if (!/^[1-9][0-9]*$/.test(rawSec)) {
          throw new CiGateUsageError('--timeout-seconds must be a positive integer.');
        }
        opts.timeoutSeconds = Number.parseInt(rawSec, 10);
        break;
      }
      case '--poll-interval-ms': {
        const rawMs = next().trim();
        if (!/^[1-9][0-9]*$/.test(rawMs)) {
          throw new CiGateUsageError('--poll-interval-ms must be a positive integer.');
        }
        opts.pollIntervalMs = Number.parseInt(rawMs, 10);
        break;
      }
      case '--url':
      case '--panoptes-url':
        opts.url = next();
        break;
      case '--token-file':
        opts.tokenFile = next();
        break;
      case '--json':
        opts.json = true;
        break;
      case '--token':
        rejectRawTokenFlag();
        break;
      default:
        throw new CiGateUsageError(`Unknown option "${flag}" for "panoptes ci-gate audit".`);
    }
  }
  return opts;
}

function parseActionFinalizeArgs(argv) {
  const opts = {
    summaryJson: '',
    sarif: '',
    out: '',
    remotePolicyJson: '',
    policySource: 'local',
    llmAudit: 'policy',
    llmAuditTimeoutSeconds: DEFAULT_AUDIT_TIMEOUT_SECONDS,
    panoptesUrl: '',
    repo: '',
    branch: '',
    baseBranch: '',
    baseRef: '',
    headSha: '',
    prNumber: '',
    eventName: '',
    isSameRepoPr: 'false',
    gitRoot: '',
    attackDelta: '',
    includeFixHints: true,
    prCommentOut: '',
    githubStepSummary: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const raw = argv[i];
    if (!raw) continue;
    const eq = raw.indexOf('=');
    const flag = eq >= 0 ? raw.slice(0, eq) : raw;
    const inlineValue = eq >= 0 ? raw.slice(eq + 1) : null;
    const next = () => {
      const res = parseFlagValue(argv, i, flag, inlineValue);
      i = res.nextIndex;
      return res.value;
    };
    switch (flag) {
      case '--summary-json':
        opts.summaryJson = next();
        break;
      case '--sarif':
        opts.sarif = next();
        break;
      case '--out':
        opts.out = next();
        break;
      case '--remote-policy-json':
        opts.remotePolicyJson = next();
        break;
      case '--policy-source':
        opts.policySource = next();
        break;
      case '--llm-audit':
        opts.llmAudit = next();
        break;
      case '--llm-audit-timeout-seconds':
        opts.llmAuditTimeoutSeconds = Number.parseInt(next(), 10) || DEFAULT_AUDIT_TIMEOUT_SECONDS;
        break;
      case '--panoptes-url':
        opts.panoptesUrl = next();
        break;
      case '--repo':
        opts.repo = next();
        break;
      case '--branch':
        opts.branch = next();
        break;
      case '--base-branch':
        opts.baseBranch = next();
        break;
      case '--base-ref':
        opts.baseRef = next();
        break;
      case '--head-sha':
        opts.headSha = next();
        break;
      case '--pr-number':
        opts.prNumber = next();
        break;
      case '--event-name':
        opts.eventName = next();
        break;
      case '--is-same-repo-pr':
        opts.isSameRepoPr = next();
        break;
      case '--git-root':
        opts.gitRoot = next();
        break;
      case '--attack-delta':
        opts.attackDelta = next();
        break;
      case '--include-fix-hints':
        opts.includeFixHints = true;
        break;
      case '--no-include-fix-hints':
        opts.includeFixHints = false;
        break;
      case '--pr-comment-out':
        opts.prCommentOut = next();
        break;
      case '--github-step-summary':
        opts.githubStepSummary = true;
        break;
      case '--token':
        rejectRawTokenFlag();
        break;
      default:
        throw new CiGateUsageError(`Unknown option "${flag}" for "action-finalize".`);
    }
  }
  return opts;
}

async function runActionFinalize(opts, deps = {}) {
  const env = deps.env ?? process.env;
  const stdout = deps.stdout ?? process.stdout;
  const readSummary = readGateSummary(opts.summaryJson);
  const summaryGap = readSummary === null;
  const summary = readSummary ?? {};
  const remotePolicyRead = opts.remotePolicyJson
    ? readBoundedRegularFile(opts.remotePolicyJson, MAX_LOCAL_JSON_FILE_BYTES, 'remote policy JSON')
    : { ok: false, text: '' };
  const remotePolicyBundle = remotePolicyRead.ok ? JSON.parse(remotePolicyRead.text) : null;

  const rawFindings = readFindingsFromSarif(opts.sarif) ?? [UNREADABLE_SARIF_FINDING];
  const policyObj = isObject(remotePolicyBundle?.policy)
    ? remotePolicyBundle.policy
    : {
        fail_on: summary.failOn || 'high',
        fail_on_reachable_only: false,
        honor_risk_exceptions: false,
        honor_vex_not_affected: false,
      };
  const summaryLicenseGate = isObject(summary.licenseGate) ? summary.licenseGate : null;
  const licenseGateOn =
    policyObj.fail_on_license_violation === true || summaryLicenseGate?.enabled === true;

  const adjusted = applyRemotePolicyAdjustments({
    findings: rawFindings,
    policy: { ...policyObj, fail_on_license_violation: licenseGateOn },
    activeExceptions: remotePolicyBundle?.active_exceptions ?? [],
    vexNotAffectedIds: remotePolicyBundle?.vex_not_affected_ids ?? [],
    now: typeof deps.now === 'function' ? deps.now() : deps.now,
  });

  if (summaryGap) {
    // Added after the policy, so no risk exception or severity threshold waives it.
    adjusted.findings.push(UNREADABLE_SUMMARY_FINDING);
    adjusted.totalCount += 1;
  }

  let licenseGate = { ...(summaryLicenseGate ?? {}), enabled: licenseGateOn };
  if (licenseGateOn) {
    const denied = adjusted.findings.filter((item) => item.properties?.licenseAction === 'deny');
    const left = denied.filter((item) => !item.nonBlocking);
    // The verdict comes from the SARIF report, which reads as no findings when it can't be read.
    const lost = denied.length < nonNegInt(summaryLicenseGate?.denyCount, 0);
    const evaluated = summaryLicenseGate?.status === 'evaluated' && !lost;
    licenseGate = {
      ...licenseGate,
      status: evaluated
        ? 'evaluated'
        : lost
          ? 'incomplete'
          : reconstructFromAllowlist(summaryLicenseGate?.status, ['incomplete'], 'not_run'),
      reason: evaluated
        ? null
        : lost
          ? 'findings_lost'
          : (summaryLicenseGate?.reason ?? 'missing_report'),
      passed: evaluated && left.length === 0,
      denyCount: left.length,
    };
  }
  const licenseGap = licenseGateOn && licenseGate.status !== 'evaluated';

  // Combine adjusted severity blockers with attack-delta, partial-engine, license and summary blockers
  const partialEngineBlocked = Boolean(summary.partialEngineBlocked);
  const partialEngineCount = nonNegInt(summary.partialEngineCount, 0);
  const attackDeltaPassed = summary.attackDelta ? summary.attackDelta.passed !== false : true;
  const attackDeltaBlockingCount = attackDeltaPassed
    ? 0
    : Math.max(
        1,
        nonNegInt(summary.attackDelta?.newPathCount, 0) +
          nonNegInt(summary.attackDelta?.newToxicCombinationCount, 0)
      );

  const deterministicBlockingCount =
    adjusted.blockingCount +
    attackDeltaBlockingCount +
    (partialEngineBlocked ? partialEngineCount : 0) +
    (licenseGap ? 1 : 0) +
    (summaryGap ? 1 : 0);
  const deterministicPassed =
    adjusted.passed && attackDeltaPassed && !partialEngineBlocked && !licenseGap && !summaryGap;

  let attackDeltaMarkdown = '';
  const attackDeltaRead = opts.attackDelta
    ? readBoundedRegularFile(opts.attackDelta, MAX_LOCAL_JSON_FILE_BYTES, 'attack-delta report')
    : { ok: false, text: '' };
  if (attackDeltaRead.ok) {
    try {
      const parsedDelta = parseAttackDeltaReport(
        JSON.parse(attackDeltaRead.text),
        opts.gitRoot || ''
      );
      attackDeltaMarkdown = formatAttackDeltaMarkdownSection({
        ...parsedDelta.summary,
        passed: attackDeltaPassed,
        blockingReasons: Array.isArray(summary.attackDelta?.blockingReasons)
          ? summary.attackDelta.blockingReasons
          : [],
      });
    } catch {
      // Ignore attack-delta markdown rendering errors when summary already captured status.
    }
  } else if (summary.attackDelta && summary.attackDelta.status === 'executed') {
    attackDeltaMarkdown = formatAttackDeltaMarkdownSection(summary.attackDelta);
  }

  let llmAuditResult = {
    status: 'skipped',
    verdict: 'not_run',
    reason: 'llm_audit_disabled',
    matched_paths: [],
    run_id: null,
    block_on: null,
    spent_micros: 0,
    spent_usd: '0.00',
    budget_micros: 0,
    monthly_spent_micros: 0,
    monthly_budget_micros: 0,
    confirmed_count: 0,
    primitive_count: 0,
    refuted_count: 0,
    unclear_count: 0,
    findings: [],
    timed_out: false,
  };
  let llmAuditInvoked = false;

  const panoptesUrl = (opts.panoptesUrl || env.PANOPTES_URL || '').trim();
  const panoptesToken = (env.PANOPTES_TOKEN || '').trim();
  const llmAuditSetting = String(opts.llmAudit || 'policy')
    .trim()
    .toLowerCase();

  if (llmAuditSetting !== 'off' && panoptesUrl && panoptesToken) {
    llmAuditInvoked = true;
    const eventMeta = readGithubEventMetadata(env.GITHUB_EVENT_PATH);
    const gitRoot = opts.gitRoot || process.cwd();
    const baseRef = opts.baseRef || eventMeta.baseSha || '';
    const baseBranch = opts.baseBranch || eventMeta.baseBranch || 'main';
    const headSha = opts.headSha || eventMeta.headSha || '';
    const baseSha = eventMeta.baseSha || reconstructHexLower(baseRef, [40, 64]);
    const prNumber =
      opts.prNumber && /^[1-9][0-9]*$/.test(opts.prNumber.trim())
        ? Number.parseInt(opts.prNumber.trim(), 10)
        : eventMeta.prNumber;
    const isFork =
      eventMeta.isFork || (opts.eventName === 'pull_request' && opts.isSameRepoPr !== 'true');

    let changedFiles = [];
    let diffHash;
    if (baseRef) {
      try {
        const diffRes = resolveGitChangedFiles(gitRoot, {
          mode: 'diff',
          ref: baseRef,
          flagLabel: '--base-ref',
          execGit: deps.execGit,
        });
        changedFiles = diffRes.changedFiles;
      } catch {
        changedFiles = [];
      }
      try {
        diffHash = computeGitDiffHash(
          {
            cwd: gitRoot,
            baseRef,
            headRef: 'HEAD',
            skillVersion: remotePolicyBundle?.skill_version || '',
          },
          deps
        );
      } catch {
        diffHash = undefined;
      }
    }

    const deterministicSummary = extractDeterministicSummary(adjusted.findings, 40);
    // An unreadable summary already fails the gate, but it says nothing about the code, so it must not
    // make a risk_triggered policy send the diff to a model.
    const hasRiskSignal = detectRiskSignal({
      findings: adjusted.findings.filter((finding) => finding !== UNREADABLE_SUMMARY_FINDING),
      attackDelta: summary.attackDelta ?? null,
    });

    try {
      llmAuditResult = await runBudgetedLlmAudit(
        {
          url: panoptesUrl,
          token: panoptesToken,
          repo: opts.repo,
          branch: opts.branch,
          baseBranch,
          baseSha,
          headSha,
          prNumber: prNumber ?? undefined,
          isFork,
          prLabels: eventMeta.prLabels,
          changedFiles,
          diffHash,
          hasRiskSignal,
          forceMode: llmAuditSetting === 'true' ? 'request' : 'policy',
          deterministicSummary,
          timeoutSeconds: opts.llmAuditTimeoutSeconds,
        },
        deps
      );
    } catch (error) {
      const safeDetail = scrubSecretText(
        error instanceof Error ? error.message : 'audit request failed',
        panoptesToken,
        200
      );
      if (
        error instanceof CiGateHttpError &&
        error.status === 404 &&
        llmAuditSetting === 'policy'
      ) {
        llmAuditResult = {
          ...llmAuditResult,
          status: 'skipped',
          verdict: 'not_run',
          reason: 'Panoptes desk does not expose ci_gate.audit_request (upgrade desk to enable).',
        };
        stdout.write(
          '::warning::Panoptes Deep Security Audit skipped because the target desk returned HTTP 404 for ci_gate.audit_request.\n'
        );
      } else {
        llmAuditResult = {
          ...llmAuditResult,
          status: 'failed',
          verdict: 'advisory',
          reason: safeDetail || 'Deep security audit request failed.',
          warning: `Deep security audit failed open as advisory (${safeDetail || 'request error'}); deterministic gate results are preserved.`,
        };
        stdout.write(
          `::warning::Panoptes Deep Security Audit failed open as advisory (${safeDetail || 'request error'}).\n`
        );
      }
    }
  }

  const finalPassed = deterministicPassed && llmAuditResult.verdict !== 'fail';
  const finalCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const item of adjusted.findings) {
    finalCounts[item.severity] = (finalCounts[item.severity] ?? 0) + 1;
  }

  const diffScope =
    typeof summary.diffBase === 'string' && summary.diffBase
      ? {
          mode: 'diff',
          ref: summary.diffBase,
          changedFilesScanned: nonNegInt(summary.changedFilesScanned, 0),
          totalUnfilteredFindings:
            typeof summary.totalUnfilteredFindings === 'number'
              ? summary.totalUnfilteredFindings
              : undefined,
          filteredOutFindings:
            typeof summary.filteredOutFindings === 'number'
              ? summary.filteredOutFindings
              : undefined,
        }
      : null;

  const unifiedMarkdown = formatPrMarkdownReport(
    {
      passed: finalPassed,
      failOn: adjusted.failOn,
      failOnPartialEngine: Boolean(summary.failOnPartialEngine),
      partialEngine: Boolean(summary.partialEngine),
      partialEngineCount,
      partialEngineBlocked,
      totalFindings: adjusted.totalCount,
      blockingFindings: deterministicBlockingCount,
      counts: finalCounts,
      engineStatuses: Array.isArray(summary.engineStatuses) ? summary.engineStatuses : [],
      findings: adjusted.findings,
      sarifOutput: summary.sarifOutput || opts.sarif,
      diffScope,
      licenseGate,
      ...(llmAuditInvoked ? { llmAudit: llmAuditResult } : {}),
      ...(adjusted.acceptedExceptions.length > 0
        ? { acceptedExceptions: adjusted.acceptedExceptions }
        : {}),
    },
    {
      includeFixHints: opts.includeFixHints,
      ...(attackDeltaMarkdown ? { attackDeltaMarkdown } : {}),
    }
  );

  if (opts.prCommentOut) {
    mkdirSync(dirname(resolve(opts.prCommentOut)), { recursive: true });
    writeFileSync(opts.prCommentOut, unifiedMarkdown, 'utf8');
  }

  if (opts.githubStepSummary && env.GITHUB_STEP_SUMMARY) {
    appendFileSync(env.GITHUB_STEP_SUMMARY, unifiedMarkdown, 'utf8');
  }

  const finalSummary = {
    ...summary,
    passed: finalPassed,
    gateResult: finalPassed ? 'pass' : 'fail',
    exitCode: finalPassed ? 0 : 1,
    failOn: adjusted.failOn,
    totalCount: adjusted.totalCount,
    blockingCount: deterministicBlockingCount,
    counts: finalCounts,
    policySource: opts.policySource === 'remote' ? 'remote' : 'local',
    postPrComment: Boolean(opts.prCommentOut),
    acceptedExceptionCount: adjusted.acceptedExceptions.length,
    vexAnnotatedCount: adjusted.vexAnnotatedCount,
    vexDowngradedCount: adjusted.vexDowngradedCount,
    reachabilityDowngradedCount: adjusted.reachabilityDowngradedCount,
    licenseGate,
    llmAudit: {
      status: llmAuditResult.status,
      verdict: llmAuditResult.verdict,
      confirmedCount: llmAuditResult.confirmed_count,
      spentUsd: llmAuditResult.spent_usd,
      runId: llmAuditResult.run_id || '',
    },
  };

  if (opts.out) {
    mkdirSync(dirname(resolve(opts.out)), { recursive: true });
    writeFileSync(opts.out, `${JSON.stringify(finalSummary, null, 2)}\n`, 'utf8');
  }
  return finalSummary;
}

/**
 * Runs the `panoptes ci-gate` CLI (policy, audit, action-policy, action-finalize).
 */
export async function runCiGateCli(argv = process.argv.slice(2), deps = {}) {
  const stdout = deps.stdout ?? process.stdout;
  const stderr = deps.stderr ?? process.stderr;
  const env = deps.env ?? process.env;

  const [subcommand, ...rest] = argv;
  if (!subcommand || subcommand === '--help' || subcommand === '-h' || subcommand === 'help') {
    stdout.write(`${usageText()}\n`);
    return 0;
  }

  let activeToken = '';
  try {
    if (subcommand === 'policy' || subcommand === 'action-policy') {
      const opts = parsePolicyArgs(rest);
      if (opts.help) {
        stdout.write(`${usageText()}\n`);
        return 0;
      }
      if (!opts.repo) {
        throw new CiGateUsageError('Specify --repo <owner/repo> for "panoptes ci-gate policy".');
      }
      const url = (opts.url || env.PANOPTES_URL || '').trim();
      if (!url) {
        throw new CiGateUsageError(
          'Specify --url <https://...> or set PANOPTES_URL for "panoptes ci-gate policy".'
        );
      }
      const { token } = resolveBearerToken(opts.tokenFile, env);
      activeToken = token;
      const fetched = await fetchRemoteCiPolicy({ url, token, repo: opts.repo }, deps);
      const result =
        opts.workflowLicenseGate && !fetched.policy.enabled ? licenseGateOnly(fetched) : fetched;
      if (opts.out) {
        mkdirSync(dirname(resolve(opts.out)), { recursive: true });
        writeFileSync(opts.out, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
      }
      if (opts.licensePolicyOut && (result.license || result.license_problem)) {
        // The scanner image takes a file that holds no policy as one it can't judge by, so the
        // license gate has not run. A run without that gate goes on.
        const content = result.license ?? { problem: result.license_problem };
        writeFileSync(opts.licensePolicyOut, `${JSON.stringify(content)}\n`, 'utf8');
      }
      if (subcommand === 'action-policy' && result.license_problem) {
        stdout.write(
          `::warning::The Panoptes desk returned a license policy with an ${result.license_problem}. The license gate can't judge by it.\n`
        );
      }
      if (subcommand === 'policy') {
        if (opts.json) {
          stdout.write(`${JSON.stringify(result, null, 2)}\n`);
        } else {
          stdout.write(formatPolicyReport(result));
        }
      }
      return 0;
    }

    if (subcommand === 'audit') {
      const opts = parseAuditArgs(rest);
      if (opts.help) {
        stdout.write(`${usageText()}\n`);
        return 0;
      }
      if (!opts.repo || !opts.branch || !opts.baseBranch) {
        throw new CiGateUsageError(
          'Specify --repo <owner/repo>, --branch <head>, and --base-branch <base> for "panoptes ci-gate audit".'
        );
      }
      const url = (opts.url || env.PANOPTES_URL || '').trim();
      if (!url) {
        throw new CiGateUsageError(
          'Specify --url <https://...> or set PANOPTES_URL for "panoptes ci-gate audit".'
        );
      }
      const { token } = resolveBearerToken(opts.tokenFile, env);
      activeToken = token;

      let changedFiles = [];
      let diffHash;
      let baseSha = opts.baseSha;
      if (opts.diffBase) {
        const gitRoot = opts.gitRoot || deps.cwd || process.cwd();
        const diffRes = resolveGitChangedFiles(gitRoot, {
          mode: 'diff',
          ref: opts.diffBase,
          flagLabel: '--diff-base',
          execGit: deps.execGit,
        });
        changedFiles = diffRes.changedFiles;
        if (!baseSha && diffRes.baseCommit) {
          baseSha = diffRes.baseCommit;
        }
        diffHash = computeGitDiffHash(
          {
            cwd: gitRoot,
            baseRef: opts.diffBase,
            headRef: 'HEAD',
            skillVersion: '',
          },
          deps
        );
      }

      const result = await runBudgetedLlmAudit(
        {
          url,
          token,
          repo: opts.repo,
          branch: opts.branch,
          baseBranch: opts.baseBranch,
          baseSha,
          headSha: opts.headSha,
          prNumber: opts.prNumber ?? undefined,
          isFork: opts.isFork,
          prLabels: opts.prLabels,
          changedFiles,
          diffHash,
          hasRiskSignal: opts.hasRiskSignal,
          forceMode: opts.forceMode,
          timeoutSeconds: opts.timeoutSeconds,
          pollIntervalMs: opts.pollIntervalMs,
          wait: opts.wait,
        },
        deps
      );

      if (opts.json) {
        stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      } else {
        stdout.write(formatAuditReport(result));
      }
      return result.verdict === 'fail' ? 1 : 0;
    }

    if (subcommand === 'action-finalize') {
      const opts = parseActionFinalizeArgs(rest);
      activeToken = (env.PANOPTES_TOKEN || '').trim();
      await runActionFinalize(opts, deps);
      return 0;
    }

    throw new CiGateUsageError(
      `Unknown ci-gate subcommand "${subcommand}". Use "panoptes ci-gate policy" or "panoptes ci-gate audit".`
    );
  } catch (error) {
    if (error instanceof CiGateUsageError) {
      stderr.write(`panoptes ci-gate: ${scrubSecretText(error.message, activeToken)}\n`);
      return error.exitCode;
    }
    const msg = scrubSecretText(
      error instanceof Error ? error.message : 'Unexpected ci-gate failure.',
      activeToken
    );
    stderr.write(`panoptes ci-gate: ${msg}\n`);
    return 1;
  }
}

if (isCommand(import.meta)) {
  process.exitCode = await runCiGateCli(process.argv.slice(2));
}
