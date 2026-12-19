// Opt-in read-only secret liveness verification scaffold (`secrets.liveness`,
// PANOPTES_SCANNER_LIVENESS_ENABLED=false).
// Strictly refuses whenever disabled or when the provider endpoint is not
// explicitly allowlisted or fails the SSRF guard. Performs only non-destructive
// GET checks and NEVER logs, stores or returns raw secret values.

import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { type FetchFn, type ResolveHost, SsrfRefusedError, safeFetch } from './net.js';

export const LIVENESS_PROVIDERS = ['github', 'stripe', 'cloudflare', 'supabase'] as const;
export type LivenessProvider = (typeof LIVENESS_PROVIDERS)[number];

const PROVIDER_ENDPOINTS: Readonly<
  Record<LivenessProvider, { url: string; header: (secret: string) => Record<string, string> }>
> = {
  github: {
    url: 'https://api.github.com/user',
    header: (secret) => ({
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${secret}`,
      'X-GitHub-Api-Version': '2022-11-28',
    }),
  },
  stripe: {
    url: 'https://api.stripe.com/v1/balance',
    header: (secret) => ({
      Authorization: `Bearer ${secret}`,
    }),
  },
  cloudflare: {
    url: 'https://api.cloudflare.com/client/v4/user/tokens/verify',
    header: (secret) => ({
      Authorization: `Bearer ${secret}`,
    }),
  },
  supabase: {
    url: 'https://api.supabase.com/v1/projects',
    header: (secret) => ({
      Authorization: `Bearer ${secret}`,
    }),
  },
};

export interface LivenessResult {
  provider: LivenessProvider;
  fingerprint: string;
  redacted_prefix: string;
  status: 'active' | 'revoked' | 'unknown' | 'refused';
  http_status?: number;
  reason: string;
}

/** Computes a safe SHA-256 fingerprint and short redacted prefix; never exposes the secret. */
export function secretIdentity(secret: string): { fingerprint: string; redacted_prefix: string } {
  const fingerprint = 'sha256:' + createHash('sha256').update(secret, 'utf8').digest('hex');
  const prefix = secret.length >= 6 ? `${secret.slice(0, 4)}...` : '[redacted]';
  return { fingerprint, redacted_prefix: prefix };
}

/** Strips raw, base64 and URL-encoded forms of `secret` from any diagnostic message. */
export function scrubSecret(text: string, secret: string): string {
  if (secret === '') return text;
  let cleaned = text.replaceAll(secret, '[redacted]');
  const b64 = Buffer.from(secret, 'utf8').toString('base64');
  if (b64.length >= 6) cleaned = cleaned.replaceAll(b64, '[redacted]');
  const encoded = encodeURIComponent(secret);
  if (encoded !== secret) cleaned = cleaned.replaceAll(encoded, '[redacted]');
  return cleaned;
}

/**
 * Verifies whether a candidate secret is active via a read-only GET endpoint.
 * Strictly refuses when disabled, unallowlisted or blocked by SSRF checks.
 */
export async function verifySecretLiveness(input: {
  enabled: boolean;
  provider: LivenessProvider;
  secret: string;
  allowlist: readonly string[];
  signal: AbortSignal;
  endpointOverride?: string;
  fetch?: FetchFn;
  resolve?: ResolveHost;
}): Promise<LivenessResult> {
  const id = secretIdentity(input.secret);
  if (!input.enabled) {
    return {
      provider: input.provider,
      ...id,
      status: 'refused',
      reason: 'secret liveness verification is disabled',
    };
  }
  if (input.secret.trim() === '') {
    return {
      provider: input.provider,
      ...id,
      status: 'refused',
      reason: 'empty secret candidate',
    };
  }
  const spec = PROVIDER_ENDPOINTS[input.provider];
  const url = input.endpointOverride ?? spec.url;
  try {
    const res = await safeFetch(url, {
      allowlist: input.allowlist,
      method: 'GET',
      headers: spec.header(input.secret),
      signal: input.signal,
      timeoutMs: 10_000,
      maxBytes: 8 * 1024,
      ...(input.fetch === undefined ? {} : { fetch: input.fetch }),
      ...(input.resolve === undefined ? {} : { resolve: input.resolve }),
    });
    if (res.status === 200) {
      if (input.provider === 'cloudflare') {
        let parsed: unknown;
        try {
          parsed = JSON.parse(res.text);
        } catch {
          return {
            provider: input.provider,
            ...id,
            status: 'unknown',
            http_status: res.status,
            reason: 'cloudflare verify endpoint returned non-JSON body',
          };
        }
        const obj =
          typeof parsed === 'object' && parsed !== null
            ? (parsed as { success?: unknown; result?: { status?: unknown } })
            : undefined;
        const tokenStatus =
          typeof obj?.result?.status === 'string' ? obj.result.status.toLowerCase() : undefined;
        if (obj?.success === true && tokenStatus === 'active') {
          return {
            provider: input.provider,
            ...id,
            status: 'active',
            http_status: res.status,
            reason: 'cloudflare token verify reported active status',
          };
        }
        if (
          obj?.success === false ||
          tokenStatus === 'disabled' ||
          tokenStatus === 'expired' ||
          tokenStatus === 'revoked'
        ) {
          return {
            provider: input.provider,
            ...id,
            status: 'revoked',
            http_status: res.status,
            reason: `cloudflare token verify reported ${tokenStatus ?? 'inactive'} status`,
          };
        }
        return {
          provider: input.provider,
          ...id,
          status: 'unknown',
          http_status: res.status,
          reason: 'cloudflare token verify returned indeterminate status',
        };
      }
      return {
        provider: input.provider,
        ...id,
        status: 'active',
        http_status: res.status,
        reason: 'read-only provider verification accepted the credential',
      };
    }
    if (res.status === 401 || res.status === 403) {
      return {
        provider: input.provider,
        ...id,
        status: 'revoked',
        http_status: res.status,
        reason: `provider rejected the credential with HTTP ${res.status}`,
      };
    }
    return {
      provider: input.provider,
      ...id,
      status: 'unknown',
      http_status: res.status,
      reason: `provider returned indeterminate HTTP ${res.status}`,
    };
  } catch (error) {
    if (error instanceof SsrfRefusedError) {
      return {
        provider: input.provider,
        ...id,
        status: 'refused',
        reason: scrubSecret(
          `outbound guard refused (${error.code}): ${error.message}`,
          input.secret
        ),
      };
    }
    if (input.signal.aborted)
      throw new Error('secret liveness check was stopped', { cause: error });
    return {
      provider: input.provider,
      ...id,
      status: 'unknown',
      reason: 'provider verification request failed',
    };
  }
}

export interface SecretCandidate {
  provider: LivenessProvider;
  /** Resolved out-of-band by a caller-provided callback; never stored in scan_jobs payloads. */
  secret: string;
}

export interface LivenessConfig {
  enabled: boolean;
  allowlist: readonly string[];
  /** Optional out-of-band candidate provider; raw secrets never enter scan_jobs. */
  resolveCandidates?: (findingId?: string) => Promise<readonly SecretCandidate[]>;
  fetch?: FetchFn;
  resolve?: ResolveHost;
}

const payloadSchema = z.object({
  finding_id: z.guid().optional(),
});

export function secretsLiveness(config: LivenessConfig): JobHandler {
  return async (job, ctx) => {
    if (!config.enabled) {
      return { skipped: 1, reason: 'secret liveness engine is disabled' };
    }
    if (config.allowlist.length === 0) {
      return { skipped: 1, reason: 'no liveness hosts are allowlisted' };
    }
    const payload = readPayload(job.payload.text, payloadSchema);
    const candidates = (await config.resolveCandidates?.(payload.finding_id)) ?? [];
    let active = 0;
    let revoked = 0;
    let refused = 0;
    let unknown = 0;
    const checks: LivenessResult[] = [];
    for (const candidate of candidates.slice(0, 20)) {
      const outcome = await verifySecretLiveness({
        enabled: config.enabled,
        provider: candidate.provider,
        secret: candidate.secret,
        allowlist: config.allowlist,
        signal: ctx.signal,
        ...(config.fetch === undefined ? {} : { fetch: config.fetch }),
        ...(config.resolve === undefined ? {} : { resolve: config.resolve }),
      });
      checks.push(outcome);
      if (outcome.status === 'active') active += 1;
      else if (outcome.status === 'revoked') revoked += 1;
      else if (outcome.status === 'refused') refused += 1;
      else unknown += 1;
    }
    return {
      checked: checks.length,
      active,
      revoked,
      refused,
      unknown,
      results: checks,
    };
  };
}
