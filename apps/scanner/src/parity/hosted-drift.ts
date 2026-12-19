// Opt-in Hosted Config Drift & Ops CSP checker (`drift.hosted`,
// PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED=false).
// Evaluates enabled declarative `hosted_baselines` rows (Netlify headers incl.
// Ops CSP, Supabase Auth posture, Cloudflare Access/TLS, Stripe webhooks and
// GitHub branch protection) through read-only GETs behind a strict SSRF guard
// and host allowlist, writes append-only `hosted_drift_checks` rows, and files
// or closes `hosted_drift:*` posture findings.

import { fileFinding } from '@panoptes/capabilities';
import { HOSTED_PROVIDERS, type HostedProvider, type Severity, fingerprint } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { type FetchFn, type ResolveHost, SsrfRefusedError, safeFetch } from './net.js';
import { boundedAssetKey, sanitizeJsonArray, sanitizeJsonObject } from './sanitize.js';

export type CredentialedHostedProvider = Exclude<HostedProvider, 'netlify_headers'>;

/** Official API origins each credentialed hosted-drift provider may receive a bearer token on. */
export const DEFAULT_PROVIDER_API_ORIGINS: Readonly<Record<CredentialedHostedProvider, string>> = {
  supabase_auth: 'https://api.supabase.com',
  cloudflare_access: 'https://api.cloudflare.com',
  stripe_webhooks: 'https://api.stripe.com',
  github_branch_protection: 'https://api.github.com',
};

export interface DriftDiff {
  field: string;
  expected: unknown;
  actual: unknown;
  severity: Severity;
  rule: string;
  message: string;
}

export interface DriftEvaluation {
  status: 'passed' | 'drifted' | 'not_run' | 'error';
  diffs: DriftDiff[];
  observed: Record<string, unknown>;
  error?: string;
}

interface BaselineRow {
  id: string;
  provider: HostedProvider;
  target_key: string;
  target_url: string | null;
  expected: Record<string, unknown>;
  asset_key: string | null;
}

const baselineRowSchema = z.object({
  id: z.guid(),
  provider: z.enum(HOSTED_PROVIDERS),
  target_key: z.string(),
  target_url: z.string().nullable(),
  expected: z.record(z.string(), z.unknown()),
  asset_key: z.string().nullable(),
});

const payloadSchema = z.object({
  provider: z.enum(HOSTED_PROVIDERS).optional(),
  target_key: z.string().optional(),
});

function isExpectedStatus(expected: Record<string, unknown>, status: number): boolean {
  if (typeof expected.expected_status === 'number') return expected.expected_status === status;
  if (Array.isArray(expected.expected_status)) {
    return expected.expected_status.some((v) => typeof v === 'number' && v === status);
  }
  return false;
}

function isCloudflareAccessRedirect(location: string, targetUrl: string): boolean {
  try {
    const resolved = new URL(location, targetUrl);
    const host = resolved.hostname.toLowerCase().replace(/\.$/, '');
    if (host === 'cloudflareaccess.com' || host.endsWith('.cloudflareaccess.com')) return true;
    if (resolved.pathname.toLowerCase().includes('/cdn-cgi/access/login')) return true;
  } catch {
    // Fall back to substring check on raw location header.
  }
  return /cloudflareaccess\.com|\/cdn-cgi\/access\/login/i.test(location);
}

function cspReferencesHost(csp: string, expectedHost: string): boolean {
  const target = expectedHost.toLowerCase();
  for (const rawToken of csp.split(/[\s;]+/)) {
    const token = rawToken.trim().toLowerCase();
    if (token === '' || token.startsWith("'")) continue;
    const candidate = token.includes('://')
      ? token
      : `https://${token.startsWith('*.') ? token.slice(2) : token}`;
    try {
      const hostname = new URL(candidate).hostname.toLowerCase().replace(/\.$/, '');
      if (hostname === target || hostname.endsWith(`.${target}`)) return true;
    } catch {
      // Ignore non-URL CSP directives and keywords.
    }
  }
  return false;
}

function isCloudflareChallenge(status: number, headers: Headers, bodyText: string): boolean {
  const mitigated = headers.get('cf-mitigated');
  if (mitigated !== null && mitigated.toLowerCase().includes('challenge')) return true;
  if (status === 401 || status === 403 || status === 503) {
    const server = headers.get('server')?.toLowerCase() ?? '';
    const csp = headers.get('content-security-policy')?.toLowerCase() ?? '';
    if (cspReferencesHost(csp, 'challenges.cloudflare.com')) return true;
    if (
      server.includes('cloudflare') &&
      (/\/cdn-cgi\/challenge-platform|cf-chl-|just a moment\.\.\./i.test(bodyText) ||
        headers.has('cf-chl-out'))
    ) {
      return true;
    }
  }
  return false;
}

function evaluateNetlifyHeaders(
  expected: Record<string, unknown>,
  headers: Headers,
  status: number,
  targetUrl: string,
  bodyText: string
): DriftEvaluation {
  const location = headers.get('location');
  const expectedMatch = isExpectedStatus(expected, status);

  if (!expectedMatch) {
    if (
      status >= 300 &&
      status < 400 &&
      location !== null &&
      isCloudflareAccessRedirect(location, targetUrl)
    ) {
      return {
        status: 'not_run',
        diffs: [],
        observed: {
          http_status: status,
          location: cutText(location, 500),
          reason: 'access_gate',
        },
        error: `access_gate: blocked by Cloudflare Access redirect (HTTP ${status})`,
      };
    }
    if (isCloudflareChallenge(status, headers, bodyText)) {
      return {
        status: 'not_run',
        diffs: [],
        observed: {
          http_status: status,
          ...(location === null ? {} : { location: cutText(location, 500) }),
          reason: 'challenge',
        },
        error: `challenge: blocked by Cloudflare challenge (HTTP ${status})`,
      };
    }
    if (status === 401 || status === 403) {
      return {
        status: 'not_run',
        diffs: [],
        observed: {
          http_status: status,
          ...(location === null ? {} : { location: cutText(location, 500) }),
          reason: 'access_gate',
        },
        error: `access_gate: blocked by authentication gate (HTTP ${status})`,
      };
    }
    if (status < 200 || status >= 300) {
      return {
        status: 'not_run',
        diffs: [],
        observed: {
          http_status: status,
          ...(location === null ? {} : { location: cutText(location, 500) }),
          reason: 'unexpected_status',
        },
        error: `unexpected_status: received non-2xx HTTP ${status}`,
      };
    }
  }

  const diffs: DriftDiff[] = [];
  const csp = headers.get('content-security-policy');
  const hsts = headers.get('strict-transport-security');
  const xfo = headers.get('x-frame-options');
  const xcto = headers.get('x-content-type-options');
  const rp = headers.get('referrer-policy');
  const coop = headers.get('cross-origin-opener-policy');

  const observed: Record<string, unknown> = {
    http_status: status,
    ...(location === null ? {} : { location: cutText(location, 500) }),
    has_csp: csp !== null && csp.trim() !== '',
    csp: csp === null ? null : cutText(csp, 1000),
    strict_transport_security: hsts,
    x_frame_options: xfo,
    x_content_type_options: xcto,
    referrer_policy: rp,
    cross_origin_opener_policy: coop,
  };

  if (expected.require_csp === true && (csp === null || csp.trim() === '')) {
    diffs.push({
      field: 'content-security-policy',
      expected: 'non-empty Content-Security-Policy header',
      actual: null,
      severity: 'high',
      rule: 'hosted_drift:missing_csp',
      message: 'Response is missing an enforced Content-Security-Policy header',
    });
  }

  if (Array.isArray(expected.required_csp_directives) && csp !== null) {
    const lowerCsp = csp.toLowerCase();
    for (const dir of expected.required_csp_directives) {
      if (typeof dir !== 'string') continue;
      if (!lowerCsp.includes(dir.toLowerCase())) {
        diffs.push({
          field: `csp.${dir}`,
          expected: dir,
          actual: 'missing',
          severity: 'medium',
          rule: 'hosted_drift:header_drift',
          message: `Content-Security-Policy is missing required directive ${dir}`,
        });
      }
    }
  }

  if (expected.forbid_unsafe_eval === true && csp !== null && /'unsafe-eval'/i.test(csp)) {
    diffs.push({
      field: 'csp.unsafe-eval',
      expected: 'absent',
      actual: 'present',
      severity: 'medium',
      rule: 'hosted_drift:header_drift',
      message: 'Content-Security-Policy permits unsafe-eval',
    });
  }

  if (expected.require_hsts === true) {
    const minAge =
      typeof expected.min_hsts_max_age === 'number' ? expected.min_hsts_max_age : 31536000;
    const ageMatch = hsts ? /(?:^|[;\s])max-age\s*=\s*"?(\d+)"?/i.exec(hsts) : null;
    const actualAge = ageMatch ? Number(ageMatch[1]) : 0;
    if (hsts === null || actualAge < minAge) {
      diffs.push({
        field: 'strict-transport-security',
        expected: `max-age>=${minAge}`,
        actual: hsts,
        severity: 'medium',
        rule: 'hosted_drift:header_drift',
        message: 'Strict-Transport-Security header is missing or below expected max-age',
      });
    }
  }

  if (
    expected.require_hsts_subdomains === true &&
    (hsts === null || !/includesubdomains/i.test(hsts))
  ) {
    diffs.push({
      field: 'strict-transport-security.includeSubDomains',
      expected: true,
      actual: false,
      severity: 'low',
      rule: 'hosted_drift:header_drift',
      message: 'Strict-Transport-Security lacks includeSubDomains',
    });
  }

  if (
    typeof expected.required_headers === 'object' &&
    expected.required_headers !== null &&
    !Array.isArray(expected.required_headers)
  ) {
    for (const [headerName, expectedValue] of Object.entries(expected.required_headers)) {
      const actual = headers.get(headerName);
      if (typeof expectedValue === 'string') {
        if (actual === null || !actual.toLowerCase().includes(expectedValue.toLowerCase())) {
          diffs.push({
            field: headerName.toLowerCase(),
            expected: expectedValue,
            actual,
            severity: 'medium',
            rule: 'hosted_drift:header_drift',
            message: `Header ${headerName} drifted from expected value`,
          });
        }
      } else if (expectedValue === true && (actual === null || actual.trim() === '')) {
        diffs.push({
          field: headerName.toLowerCase(),
          expected: 'present',
          actual: null,
          severity: 'medium',
          rule: 'hosted_drift:header_drift',
          message: `Required header ${headerName} is absent`,
        });
      }
    }
  }

  return {
    status: diffs.length > 0 ? 'drifted' : 'passed',
    diffs,
    observed,
  };
}

function evaluateSupabaseAuth(
  expected: Record<string, unknown>,
  data: Record<string, unknown>
): DriftEvaluation {
  const diffs: DriftDiff[] = [];
  const minPw =
    typeof expected.min_password_length === 'number' ? expected.min_password_length : undefined;
  const actualMinPw =
    typeof data.password_min_length === 'number' ? data.password_min_length : undefined;
  if (minPw !== undefined && (actualMinPw === undefined || actualMinPw < minPw)) {
    diffs.push({
      field: 'password_min_length',
      expected: minPw,
      actual: actualMinPw ?? null,
      severity: 'high',
      rule: 'hosted_drift:supabase_auth',
      message: `Supabase Auth password_min_length (${String(actualMinPw ?? 'unset')}) is below baseline (${minPw})`,
    });
  }
  if (expected.enable_confirmations === true && data.mailer_autoconfirm === true) {
    diffs.push({
      field: 'mailer_autoconfirm',
      expected: false,
      actual: true,
      severity: 'high',
      rule: 'hosted_drift:supabase_auth',
      message: 'Supabase Auth email confirmation is disabled (mailer_autoconfirm=true)',
    });
  }
  if (
    expected.secure_password_change === true &&
    data.security_update_password_require_reauthentication !== true
  ) {
    diffs.push({
      field: 'security_update_password_require_reauthentication',
      expected: true,
      actual: data.security_update_password_require_reauthentication ?? null,
      severity: 'medium',
      rule: 'hosted_drift:supabase_auth',
      message: 'Supabase Auth secure password change reauthentication is off',
    });
  }
  if (
    expected.disable_anonymous_signins === true &&
    data.external_anonymous_users_enabled === true
  ) {
    diffs.push({
      field: 'external_anonymous_users_enabled',
      expected: false,
      actual: true,
      severity: 'high',
      rule: 'hosted_drift:supabase_auth',
      message: 'Supabase Auth anonymous sign-ins are enabled',
    });
  }
  return {
    status: diffs.length > 0 ? 'drifted' : 'passed',
    diffs,
    observed: {
      password_min_length: actualMinPw ?? null,
      mailer_autoconfirm: data.mailer_autoconfirm ?? null,
      security_update_password_require_reauthentication:
        data.security_update_password_require_reauthentication ?? null,
      external_anonymous_users_enabled: data.external_anonymous_users_enabled ?? null,
    },
  };
}

function evaluateCloudflareAccess(
  expected: Record<string, unknown>,
  data: Record<string, unknown>
): DriftEvaluation {
  const diffs: DriftDiff[] = [];
  const apps = Array.isArray(data.result) ? data.result : Array.isArray(data.apps) ? data.apps : [];
  const resultObj =
    typeof data.result === 'object' && data.result !== null && !Array.isArray(data.result)
      ? (data.result as Record<string, unknown>)
      : undefined;
  const tlsVersion =
    typeof data.min_tls_version === 'string'
      ? data.min_tls_version
      : typeof resultObj?.value === 'string'
        ? resultObj.value
        : typeof resultObj?.min_tls_version === 'string'
          ? resultObj.min_tls_version
          : undefined;

  if (expected.require_access_policy === true && apps.length === 0) {
    diffs.push({
      field: 'access_policies',
      expected: '>= 1 active Access application',
      actual: 0,
      severity: 'high',
      rule: 'hosted_drift:cloudflare_access',
      message: 'No active Cloudflare Access policy was observed for target',
    });
  }
  if (typeof expected.min_tls_version === 'string') {
    const expectedNum = Number(expected.min_tls_version);
    const actualNum = tlsVersion === undefined ? Number.NaN : Number(tlsVersion);
    if (
      tlsVersion === undefined ||
      !Number.isFinite(actualNum) ||
      (Number.isFinite(expectedNum) && actualNum < expectedNum)
    ) {
      diffs.push({
        field: 'min_tls_version',
        expected: expected.min_tls_version,
        actual: tlsVersion ?? null,
        severity: 'high',
        rule: 'hosted_drift:cloudflare_access',
        message:
          tlsVersion === undefined
            ? `Cloudflare minimum TLS version is missing from response (expected >= ${expected.min_tls_version})`
            : `Cloudflare minimum TLS version (${tlsVersion}) is below ${expected.min_tls_version}`,
      });
    }
  }
  return {
    status: diffs.length > 0 ? 'drifted' : 'passed',
    diffs,
    observed: { access_apps_count: apps.length, min_tls_version: tlsVersion ?? null },
  };
}

function evaluateStripeWebhooks(
  expected: Record<string, unknown>,
  data: Record<string, unknown>
): DriftEvaluation {
  const diffs: DriftDiff[] = [];
  const endpoints = Array.isArray(data.data) ? data.data : [];
  const activeUrls: string[] = [];
  const disabledUrls: string[] = [];
  for (const item of endpoints) {
    if (typeof item !== 'object' || item === null) continue;
    const rec = item as Record<string, unknown>;
    if (typeof rec.url !== 'string') continue;
    if (rec.status === 'enabled') activeUrls.push(rec.url);
    else disabledUrls.push(rec.url);
  }
  if (Array.isArray(expected.allowed_urls)) {
    const allowed = new Set(
      expected.allowed_urls.filter((u): u is string => typeof u === 'string')
    );
    const unexpected = activeUrls.filter((u) => !allowed.has(u));
    const missing = [...allowed].filter((u) => !activeUrls.includes(u));
    if (unexpected.length > 0) {
      diffs.push({
        field: 'unexpected_webhook_urls',
        expected: [...allowed],
        actual: unexpected,
        severity: 'high',
        rule: 'hosted_drift:stripe_webhooks',
        message: `Unexpected active Stripe webhook endpoints found (${unexpected.length})`,
      });
    }
    if (missing.length > 0) {
      diffs.push({
        field: 'missing_webhook_urls',
        expected: [...allowed],
        actual: missing,
        severity: 'medium',
        rule: 'hosted_drift:stripe_webhooks',
        message: `Expected Stripe webhook endpoints are missing or disabled (${missing.length})`,
      });
    }
  }
  return {
    status: diffs.length > 0 ? 'drifted' : 'passed',
    diffs,
    observed: {
      active_count: activeUrls.length,
      disabled_count: disabledUrls.length,
      active_urls: activeUrls.slice(0, 20),
    },
  };
}

function evaluateGithubBranchProtection(
  expected: Record<string, unknown>,
  data: Record<string, unknown>
): DriftEvaluation {
  const diffs: DriftDiff[] = [];
  const requiredChecksObj = data.required_status_checks as Record<string, unknown> | undefined;
  const contexts = Array.isArray(requiredChecksObj?.contexts)
    ? requiredChecksObj.contexts.filter((c): c is string => typeof c === 'string')
    : Array.isArray(requiredChecksObj?.checks)
      ? requiredChecksObj.checks
          .map((c) =>
            typeof c === 'object' && c !== null ? (c as Record<string, unknown>).context : undefined
          )
          .filter((c): c is string => typeof c === 'string')
      : [];
  const hasPrReview =
    data.required_pull_request_reviews !== undefined && data.required_pull_request_reviews !== null;
  const allowForcePush =
    (data.allow_force_pushes as Record<string, unknown> | undefined)?.enabled === true;
  const allowDeletions =
    (data.allow_deletions as Record<string, unknown> | undefined)?.enabled === true;

  if (expected.require_pr === true && !hasPrReview) {
    diffs.push({
      field: 'required_pull_request_reviews',
      expected: true,
      actual: false,
      severity: 'high',
      rule: 'hosted_drift:github_branch_protection',
      message: 'Branch protection does not require pull request reviews',
    });
  }
  if (expected.block_force_push === true && allowForcePush) {
    diffs.push({
      field: 'allow_force_pushes',
      expected: false,
      actual: true,
      severity: 'high',
      rule: 'hosted_drift:github_branch_protection',
      message: 'Branch protection allows force pushes',
    });
  }
  if (expected.block_deletion === true && allowDeletions) {
    diffs.push({
      field: 'allow_deletions',
      expected: false,
      actual: true,
      severity: 'high',
      rule: 'hosted_drift:github_branch_protection',
      message: 'Branch protection allows branch deletion',
    });
  }
  if (Array.isArray(expected.required_checks)) {
    const missingChecks = expected.required_checks
      .filter((c): c is string => typeof c === 'string')
      .filter((c) => !contexts.includes(c));
    if (missingChecks.length > 0) {
      diffs.push({
        field: 'required_checks',
        expected: expected.required_checks,
        actual: contexts,
        severity: 'high',
        rule: 'hosted_drift:github_branch_protection',
        message: `Missing required status checks: ${missingChecks.join(', ')}`,
      });
    }
  }
  return {
    status: diffs.length > 0 ? 'drifted' : 'passed',
    diffs,
    observed: {
      required_checks: contexts,
      require_pr: hasPrReview,
      allow_force_pushes: allowForcePush,
      allow_deletions: allowDeletions,
    },
  };
}

export interface HostedDriftConfig {
  enabled: boolean;
  allowlist: readonly string[];
  /**
   * Optional per-provider API origin overrides (e.g. from settings.githubApiUrl
   * or a test double). Any credentialed baseline whose target_url origin does
   * not match its provider's pinned origin is refused before tokenFor is called.
   */
  providerApiOrigins?: Partial<Record<CredentialedHostedProvider, string>>;
  /** Optional provider bearer token lookup (read from secret file, never env). */
  tokenFor?: (provider: HostedProvider) => Promise<string | undefined>;
  fetch?: FetchFn;
  resolve?: ResolveHost;
  now?: () => Date;
}

async function ensureBaselineAsset(
  tx: TransactionSql,
  baseline: BaselineRow,
  at: Date
): Promise<string> {
  const key = baseline.asset_key ?? boundedAssetKey('site', baseline.target_key);
  const kind = key.startsWith('repo:') ? 'repo' : 'site';
  const name = cutText(baseline.target_key, 300);
  await tx`
    insert into assets (kind, key, name, first_seen_at, last_seen_at)
    values (${kind}, ${key}, ${name}, ${at}, ${at})
    on conflict (key) do update set last_seen_at = greatest(assets.last_seen_at, excluded.last_seen_at)
    where assets.retired_at is null`;
  return key;
}

async function evaluateBaseline(
  baseline: BaselineRow,
  config: HostedDriftConfig,
  signal: AbortSignal
): Promise<DriftEvaluation> {
  if (baseline.target_url === null || baseline.target_url === '') {
    return {
      status: 'not_run',
      diffs: [],
      observed: {},
      error: 'baseline has no target_url configured',
    };
  }
  const headers: Record<string, string> = {};
  if (baseline.provider !== 'netlify_headers') {
    let parsedTarget: URL;
    try {
      parsedTarget = new URL(baseline.target_url);
    } catch {
      return {
        status: 'not_run',
        diffs: [],
        observed: {},
        error: 'baseline target_url is not a valid URL',
      };
    }
    const expectedOrigin =
      config.providerApiOrigins?.[baseline.provider] ??
      DEFAULT_PROVIDER_API_ORIGINS[baseline.provider];
    if (
      parsedTarget.protocol !== 'https:' ||
      parsedTarget.origin !== expectedOrigin ||
      parsedTarget.username !== '' ||
      parsedTarget.password !== '' ||
      parsedTarget.hash !== '' ||
      (parsedTarget.port !== '' && parsedTarget.port !== '443')
    ) {
      return {
        status: 'not_run',
        diffs: [],
        observed: {},
        error: `target_url origin does not match pinned API origin for ${baseline.provider}`,
      };
    }
    const token = await config.tokenFor?.(baseline.provider);
    if (token === undefined || token === '') {
      return {
        status: 'not_run',
        diffs: [],
        observed: {},
        error: `no read-only credential configured for ${baseline.provider}`,
      };
    }
    headers.Authorization = `Bearer ${token}`;
    if (baseline.provider === 'github_branch_protection') {
      headers.Accept = 'application/vnd.github+json';
      headers['X-GitHub-Api-Version'] = '2022-11-28';
    }
  }
  try {
    const res = await safeFetch(baseline.target_url, {
      allowlist: config.allowlist,
      method: 'GET',
      headers,
      signal,
      timeoutMs: 10_000,
      maxBytes: 256 * 1024,
      ...(config.fetch === undefined ? {} : { fetch: config.fetch }),
      ...(config.resolve === undefined ? {} : { resolve: config.resolve }),
    });
    if (baseline.provider === 'netlify_headers') {
      return evaluateNetlifyHeaders(
        baseline.expected,
        res.headers,
        res.status,
        baseline.target_url,
        res.text
      );
    }
    if (res.status === 401 || res.status === 403) {
      return {
        status: 'not_run',
        diffs: [],
        observed: { http_status: res.status },
        error: `provider rejected credential with HTTP ${res.status}`,
      };
    }
    if (res.status !== 200) {
      return {
        status: 'error',
        diffs: [],
        observed: { http_status: res.status },
        error: `provider answered HTTP ${res.status}`,
      };
    }
    let body: unknown;
    try {
      body = JSON.parse(res.text);
    } catch {
      return {
        status: 'error',
        diffs: [],
        observed: { http_status: res.status },
        error: 'provider returned non-JSON body',
      };
    }
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return {
        status: 'error',
        diffs: [],
        observed: { http_status: res.status },
        error: 'provider returned unexpected JSON shape',
      };
    }
    const obj = body as Record<string, unknown>;
    switch (baseline.provider) {
      case 'supabase_auth':
        return evaluateSupabaseAuth(baseline.expected, obj);
      case 'cloudflare_access':
        return evaluateCloudflareAccess(baseline.expected, obj);
      case 'stripe_webhooks':
        return evaluateStripeWebhooks(baseline.expected, obj);
      case 'github_branch_protection':
        return evaluateGithubBranchProtection(baseline.expected, obj);
    }
  } catch (error) {
    if (error instanceof SsrfRefusedError) {
      return {
        status: 'not_run',
        diffs: [],
        observed: {},
        error: `blocked by outbound guard (${error.code}): ${error.message}`,
      };
    }
    if (signal.aborted) throw new Error('the hosted drift check was stopped', { cause: error });
    return {
      status: 'error',
      diffs: [],
      observed: {},
      error: 'request failed',
    };
  }
}

const PROVIDER_RULES: Record<HostedProvider, readonly string[]> = {
  netlify_headers: ['hosted_drift:missing_csp', 'hosted_drift:header_drift'],
  supabase_auth: ['hosted_drift:supabase_auth'],
  cloudflare_access: ['hosted_drift:cloudflare_access'],
  stripe_webhooks: ['hosted_drift:stripe_webhooks'],
  github_branch_protection: ['hosted_drift:github_branch_protection'],
};

export function hostedDriftCheck(config: HostedDriftConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    if (!config.enabled) {
      return { skipped: 1, reason: 'hosted drift engine is disabled' };
    }
    const payload = readPayload(job.payload.text, payloadSchema);
    const baselines = (
      await ctx.db`
        select id, provider, target_key, target_url, expected, asset_key
        from hosted_baselines
        where enabled
          ${payload.provider === undefined ? ctx.db`` : ctx.db`and provider = ${payload.provider}`}
          ${payload.target_key === undefined ? ctx.db`` : ctx.db`and target_key = ${payload.target_key}`}
        order by provider, target_key
        limit 200`
    ).map((row) => baselineRowSchema.parse(row));

    const at = now();
    let passed = 0;
    let drifted = 0;
    let notRun = 0;
    let errors = 0;
    let findingsCreated = 0;
    let findingsClosed = 0;

    for (const baseline of baselines) {
      const outcome = await evaluateBaseline(baseline, config, ctx.signal);
      if (outcome.status === 'passed') passed += 1;
      else if (outcome.status === 'drifted') drifted += 1;
      else if (outcome.status === 'not_run') notRun += 1;
      else errors += 1;

      const safeDiffs = sanitizeJsonArray(outcome.diffs, { maxString: 400, maxArray: 50 });
      const safeObserved = sanitizeJsonObject(outcome.observed, { maxString: 400, maxArray: 50 });
      await ctx.db.begin(async (tx) => {
        await tx`
          insert into hosted_drift_checks
            (baseline_id, provider, target_key, status, diffs, observed, error, checked_at)
          values
            (${baseline.id}, ${baseline.provider}, ${baseline.target_key}, ${outcome.status},
             ${tx.json(safeDiffs)}, ${tx.json(safeObserved)},
             ${outcome.error === undefined ? null : cutText(outcome.error, 2000)}, ${at})`;

        if (outcome.status === 'not_run' || outcome.status === 'error') return;

        const assetKey = await ensureBaselineAsset(tx, baseline, at);
        const anchor = `${baseline.provider}:${baseline.target_key}`;
        const diffsByRule = new Map<string, DriftDiff[]>();
        for (const diff of outcome.diffs) {
          const list = diffsByRule.get(diff.rule) ?? [];
          list.push(diff);
          diffsByRule.set(diff.rule, list);
        }

        for (const ruleId of PROVIDER_RULES[baseline.provider]) {
          const hits = diffsByRule.get(ruleId) ?? [];
          if (hits.length > 0) {
            const topSeverity = hits.some((h) => h.severity === 'critical')
              ? 'critical'
              : hits.some((h) => h.severity === 'high')
                ? 'high'
                : hits.some((h) => h.severity === 'medium')
                  ? 'medium'
                  : 'low';
            const rawTitle =
              ruleId === 'hosted_drift:missing_csp'
                ? `Missing enforced CSP on ${baseline.target_key}`
                : `Hosted configuration drift on ${baseline.target_key} (${baseline.provider})`;
            const rawDesc = hits.map((h) => h.message).join('; ');
            const safeEvidence = sanitizeJsonObject(
              {
                provider: baseline.provider,
                target_key: baseline.target_key,
                diffs: hits.slice(0, 50).map((h) => ({
                  field: h.field,
                  expected: h.expected,
                  actual: h.actual,
                  message: h.message,
                })),
              },
              { maxString: 300, maxArray: 50 }
            );
            const filed = await fileFinding(tx, at, {
              source: 'posture',
              rule_id: ruleId,
              asset_key: assetKey,
              anchor,
              severity: topSeverity,
              title: cutText(rawTitle, 500),
              description: cutText(rawDesc, 10_000),
              remediation:
                'Update the hosted provider configuration or review the declared hosted baseline.',
              location: { provider: baseline.provider, target_key: baseline.target_key },
              evidence: safeEvidence,
            });
            if (filed.filed.created) findingsCreated += 1;
          } else {
            const fp = fingerprint({ source: 'posture', ruleId, assetKey, anchor });
            const open = await tx<{ id: string }[]>`
              select id from findings where fingerprint = ${fp} and status in ('open', 'awaiting_promotion')`;
            for (const row of open) {
              if (
                await closeFinding(
                  tx,
                  row.id,
                  at,
                  `Closed as fixed by the scanner: hosted baseline ${anchor} passed ${ruleId}.`
                )
              ) {
                findingsClosed += 1;
              }
            }
          }
        }
      });
    }

    return {
      baselines_checked: baselines.length,
      passed,
      drifted,
      not_run: notRun,
      errors,
      findings_created: findingsCreated,
      findings_closed: findingsClosed,
    };
  };
}
