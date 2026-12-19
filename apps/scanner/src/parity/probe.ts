// Opt-in unauthenticated Edge Function runtime probe (`probe.functions`,
// PANOPTES_SCANNER_PROBE_ENABLED=false).
// Performs strictly read-only, non-destructive OPTIONS/GET/invalid-bearer checks
// on configured `verify_jwt = false` functions behind an explicit host allowlist
// and strict SSRF guard (rejecting IP literals, private IPs and redirects).
// Never logs or stores raw secret values.

import {
  fileFinding,
  identifierSchema,
  repoNameSchema,
  repositoryAsset,
} from '@panoptes/capabilities';
import { type Severity, fingerprint } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { type FetchFn, type ResolveHost, SsrfRefusedError, safeFetch } from './net.js';
import { boundedAssetKey, sanitizeJsonObject } from './sanitize.js';

export const PROBE_RULES = [
  'unauthenticated_access',
  'invalid_bearer_accepted',
  'server_error',
  'stack_trace_leak',
  'secret_leak',
  'permissive_cors_credentials',
] as const;
export type ProbeRule = (typeof PROBE_RULES)[number];

interface RuleMeta {
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
}

const RULE_META: Readonly<Record<ProbeRule, RuleMeta>> = {
  unauthenticated_access: {
    severity: 'high',
    title: 'Unauthenticated request succeeded on auth-required function',
    description:
      'An unauthenticated read-only GET request returned a 2xx response on a verify_jwt = false edge function expected to enforce handler-level authentication.',
    remediation:
      'Verify caller credentials, signature or shared secret before returning data or enable verify_jwt = true.',
  },
  invalid_bearer_accepted: {
    severity: 'critical',
    title: 'Invalid bearer token accepted by edge function',
    description:
      'A read-only GET request carrying an invalid bearer token received a 2xx response instead of 401/403.',
    remediation: 'Reject invalid Authorization headers before performing any handler work.',
  },
  server_error: {
    severity: 'medium',
    title: 'Edge function returned 5xx on unauthenticated probe',
    description: 'A non-destructive OPTIONS or GET probe triggered an unhandled 5xx server error.',
    remediation:
      'Handle missing or invalid credentials gracefully with 400/401/403/405 responses instead of throwing.',
  },
  stack_trace_leak: {
    severity: 'medium',
    title: 'Edge function response leaked internal stack or database error details',
    description:
      'A probe response body matched an internal runtime stack trace or PostgreSQL error signature.',
    remediation:
      'Return fixed generic error payloads to external callers and keep stack traces in server logs only.',
  },
  secret_leak: {
    severity: 'critical',
    title: 'Edge function response matched secret or key material pattern',
    description:
      'A probe response body matched a sensitive credential or private-key pattern. Raw matched content is never stored.',
    remediation:
      'Immediately remove secret material from the response path and rotate the exposed credential.',
  },
  permissive_cors_credentials: {
    severity: 'high',
    title: 'Edge function combines wildcard CORS with Allow-Credentials',
    description:
      'An OPTIONS preflight response paired Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.',
    remediation: 'Use an explicit trusted origin allowlist whenever credentials are permitted.',
  },
};

const STACK_PATTERNS: readonly { name: string; re: RegExp }[] = [
  { name: 'js_stack_frame', re: /\bat\s+[A-Za-z0-9_$.<>]+\s+\([^)]+:\d+:\d+\)/ },
  { name: 'deno_error', re: /\bDeno\.errors\.[A-Za-z]+/ },
  {
    name: 'postgres_error',
    re: /\b(?:PostgresError|syntax error at or near|permission denied for relation)\b/i,
  },
  { name: 'json_stack_field', re: /"stack"\s*:\s*"[^"]{10,}/ },
];

const SECRET_PATTERNS: readonly { name: string; re: RegExp }[] = [
  { name: 'supabase_secret_key', re: /\bsb_secret_[A-Za-z0-9_-]{16,}/ },
  { name: 'stripe_live_key', re: /\bsk_live_[A-Za-z0-9]{16,}/ },
  { name: 'pem_private_key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'service_role_jwt', re: /"role"\s*:\s*"service_role"/ },
  { name: 'github_pat', re: /\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,}/ },
];

export interface ProbeTarget {
  name: string;
  url: string;
  allow_public_get?: boolean | undefined;
}

const targetSchema = z.strictObject({
  name: identifierSchema,
  url: z.string().min(1).max(2000),
  allow_public_get: z.boolean().optional(),
});

const payloadSchema = z.object({
  repo: repoNameSchema.optional(),
  targets: z.array(targetSchema).max(100).optional(),
});

export interface ProbeViolation {
  rule: ProbeRule;
  method: 'OPTIONS' | 'GET';
  status: number;
  detail: string;
}

export interface ProbeOutcome {
  target: string;
  status: 'checked' | 'refused' | 'error';
  refusal_code?: string;
  violations: ProbeViolation[];
}

function detectLeaks(text: string): { stacks: string[]; secrets: string[] } {
  const stacks: string[] = [];
  const secrets: string[] = [];
  for (const p of STACK_PATTERNS) {
    if (p.re.test(text)) stacks.push(p.name);
  }
  for (const p of SECRET_PATTERNS) {
    if (p.re.test(text)) secrets.push(p.name);
  }
  return { stacks, secrets };
}

/**
 * Runs read-only OPTIONS, unauthenticated GET, and invalid-bearer GET probes
 * against one allowlisted target URL.
 */
export async function probeOneFunction(
  target: ProbeTarget,
  options: {
    allowlist: readonly string[];
    signal: AbortSignal;
    fetch?: FetchFn;
    resolve?: ResolveHost;
    timeoutMs?: number;
  }
): Promise<ProbeOutcome> {
  const violations: ProbeViolation[] = [];
  const common = {
    allowlist: options.allowlist,
    signal: options.signal,
    timeoutMs: options.timeoutMs ?? 10_000,
    maxBytes: 64 * 1024,
    ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
    ...(options.resolve === undefined ? {} : { resolve: options.resolve }),
  };

  try {
    // 1. OPTIONS preflight probe
    const probeOrigin = 'https://untrusted.invalid';
    const opt = await safeFetch(target.url, {
      ...common,
      method: 'OPTIONS',
      headers: {
        Origin: probeOrigin,
        'Access-Control-Request-Method': 'GET',
      },
    });
    const acao = opt.headers.get('access-control-allow-origin')?.trim();
    const acac = opt.headers.get('access-control-allow-credentials')?.trim().toLowerCase();
    if ((acao === '*' || acao === probeOrigin) && acac === 'true') {
      violations.push({
        rule: 'permissive_cors_credentials',
        method: 'OPTIONS',
        status: opt.status,
        detail:
          acao === '*'
            ? 'OPTIONS returned wildcard Access-Control-Allow-Origin with credentials enabled'
            : 'OPTIONS reflected untrusted Origin in Access-Control-Allow-Origin with credentials enabled',
      });
    }
    if (opt.status >= 500) {
      violations.push({
        rule: 'server_error',
        method: 'OPTIONS',
        status: opt.status,
        detail: `OPTIONS returned HTTP ${opt.status}`,
      });
    }

    // 2. Unauthenticated GET probe
    const unauth = await safeFetch(target.url, { ...common, method: 'GET' });
    if (unauth.status >= 500) {
      violations.push({
        rule: 'server_error',
        method: 'GET',
        status: unauth.status,
        detail: `Unauthenticated GET returned HTTP ${unauth.status}`,
      });
    } else if (!target.allow_public_get && unauth.status >= 200 && unauth.status < 300) {
      violations.push({
        rule: 'unauthenticated_access',
        method: 'GET',
        status: unauth.status,
        detail: `Unauthenticated GET returned HTTP ${unauth.status}`,
      });
    }
    const unauthLeaks = detectLeaks(unauth.text);
    if (unauthLeaks.stacks.length > 0) {
      violations.push({
        rule: 'stack_trace_leak',
        method: 'GET',
        status: unauth.status,
        detail: `Matched stack patterns: ${unauthLeaks.stacks.join(', ')}`,
      });
    }
    if (unauthLeaks.secrets.length > 0) {
      violations.push({
        rule: 'secret_leak',
        method: 'GET',
        status: unauth.status,
        detail: `Matched secret patterns: ${unauthLeaks.secrets.join(', ')}`,
      });
    }

    // 3. Invalid-bearer GET probe (non-destructive)
    const badBearer = await safeFetch(target.url, {
      ...common,
      method: 'GET',
      headers: { Authorization: 'Bearer panoptes-invalid-probe-token' },
    });
    if (badBearer.status >= 500) {
      violations.push({
        rule: 'server_error',
        method: 'GET',
        status: badBearer.status,
        detail: `Invalid-bearer GET returned HTTP ${badBearer.status}`,
      });
    } else if (!target.allow_public_get && badBearer.status >= 200 && badBearer.status < 300) {
      violations.push({
        rule: 'invalid_bearer_accepted',
        method: 'GET',
        status: badBearer.status,
        detail: `Invalid-bearer GET returned HTTP ${badBearer.status}`,
      });
    }
    const badLeaks = detectLeaks(badBearer.text);
    if (badLeaks.stacks.length > 0) {
      violations.push({
        rule: 'stack_trace_leak',
        method: 'GET',
        status: badBearer.status,
        detail: `Matched stack patterns on invalid bearer: ${badLeaks.stacks.join(', ')}`,
      });
    }
    if (badLeaks.secrets.length > 0) {
      violations.push({
        rule: 'secret_leak',
        method: 'GET',
        status: badBearer.status,
        detail: `Matched secret patterns on invalid bearer: ${badLeaks.secrets.join(', ')}`,
      });
    }

    return { target: target.name, status: 'checked', violations };
  } catch (error) {
    if (error instanceof SsrfRefusedError) {
      return {
        target: target.name,
        status: 'refused',
        refusal_code: error.code,
        violations: [],
      };
    }
    if (options.signal.aborted) throw new Error('the function probe was stopped', { cause: error });
    return { target: target.name, status: 'error', violations: [] };
  }
}

async function ensureEdgeAsset(tx: TransactionSql, name: string, at: Date): Promise<string> {
  const key = boundedAssetKey('edge', name);
  const safeName = cutText(name, 300);
  await tx`
    insert into assets (kind, key, name, first_seen_at, last_seen_at)
    values ('edge_function', ${key}, ${safeName}, ${at}, ${at})
    on conflict (key) do update set last_seen_at = greatest(assets.last_seen_at, excluded.last_seen_at)
    where assets.retired_at is null`;
  return key;
}

export interface ProbeConfig {
  enabled: boolean;
  allowlist: readonly string[];
  defaultTargets?: readonly ProbeTarget[];
  fetch?: FetchFn;
  resolve?: ResolveHost;
  now?: () => Date;
}

export function probeFunctions(config: ProbeConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    if (!config.enabled) {
      return { skipped: 1, reason: 'probe engine is disabled' };
    }
    if (config.allowlist.length === 0) {
      return { skipped: 1, reason: 'no probe hosts are allowlisted' };
    }
    const payload = readPayload(job.payload.text, payloadSchema);
    const targets: readonly ProbeTarget[] = payload.targets ?? config.defaultTargets ?? [];
    if (targets.length === 0) {
      return { targets_checked: 0, targets_refused: 0, findings_created: 0, findings_closed: 0 };
    }

    const at = now();
    let checked = 0;
    let refused = 0;
    let errors = 0;
    let findingsCreated = 0;
    let findingsClosed = 0;

    const outcomes: ProbeOutcome[] = [];
    for (const target of targets.slice(0, 100)) {
      const outcome = await probeOneFunction(target, {
        allowlist: config.allowlist,
        signal: ctx.signal,
        ...(config.fetch === undefined ? {} : { fetch: config.fetch }),
        ...(config.resolve === undefined ? {} : { resolve: config.resolve }),
      });
      outcomes.push(outcome);
      if (outcome.status === 'checked') checked += 1;
      else if (outcome.status === 'refused') refused += 1;
      else errors += 1;
    }

    await ctx.db.begin(async (tx) => {
      if (payload.repo !== undefined) {
        await repositoryAsset(tx, payload.repo, at);
      }
      for (const outcome of outcomes) {
        if (outcome.status !== 'checked') continue;
        const assetKey =
          payload.repo !== undefined
            ? `repo:${payload.repo}`
            : await ensureEdgeAsset(tx, outcome.target, at);
        const byRule = new Map<ProbeRule, ProbeViolation[]>();
        for (const v of outcome.violations) {
          const list = byRule.get(v.rule) ?? [];
          list.push(v);
          byRule.set(v.rule, list);
        }
        for (const rule of PROBE_RULES) {
          const ruleId = `probe:${rule}`;
          const hits = byRule.get(rule) ?? [];
          const meta = RULE_META[rule];
          if (hits.length > 0) {
            const filed = await fileFinding(tx, at, {
              source: 'posture',
              rule_id: ruleId,
              asset_key: assetKey,
              anchor: outcome.target,
              severity: meta.severity,
              title: cutText(`${meta.title} (${outcome.target})`, 500),
              description: meta.description,
              remediation: meta.remediation,
              location: { function: cutText(outcome.target, 300) },
              evidence: sanitizeJsonObject({
                function: outcome.target,
                checks: hits.map((h) => ({
                  method: h.method,
                  status: h.status,
                  detail: h.detail,
                })),
              }),
            });
            if (filed.filed.created) findingsCreated += 1;
          } else {
            const fp = fingerprint({
              source: 'posture',
              ruleId,
              assetKey,
              anchor: outcome.target,
            });
            const open = await tx<{ id: string }[]>`
              select id from findings where fingerprint = ${fp} and status in ('open', 'awaiting_promotion')`;
            for (const row of open) {
              if (
                await closeFinding(
                  tx,
                  row.id,
                  at,
                  `Closed as fixed by the scanner: probe ${ruleId} passed for ${outcome.target}.`
                )
              ) {
                findingsClosed += 1;
              }
            }
          }
        }
      }
    });

    return {
      targets_checked: checked,
      targets_refused: refused,
      targets_error: errors,
      findings_created: findingsCreated,
      findings_closed: findingsClosed,
    };
  };
}
