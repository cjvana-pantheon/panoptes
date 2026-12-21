// Generic JSON Webhook sink with mandatory timestamped HMAC-SHA256 signature headers
// (`X-Panoptes-Timestamp`, `X-Panoptes-Signature: v1=<hex>`, and legacy
// `X-Panoptes-Signature-256: sha256=<hex>`), strict IPv4+IPv6 SSRF blocklist,
// DNS socket pinning, and redirect refusal.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { SinkSsrfError, parseRetryAfterMs, pinnedSinkPost, validateSinkUrl } from './ssrf.js';
import {
  type SinkMessage,
  type SinkSendResult,
  type SinkTransportOptions,
  sanitizePlainText,
} from './types.js';

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
const HEX_SHA256_PATTERN = /^[0-9a-f]{64}$/;
const INTEGER_TIMESTAMP_PATTERN = /^\d{1,12}$/;

const webhookConfigSchema = z.object({
  url: z.string().min(10).max(2048),
});

function computeWebhookHmacHex(
  signingSecret: string,
  timestampSeconds: number,
  rawBody: string | Uint8Array
): string {
  const hmac = createHmac('sha256', signingSecret);
  hmac.update(`${String(timestampSeconds)}.`, 'utf8');
  if (typeof rawBody === 'string') {
    hmac.update(rawBody, 'utf8');
  } else {
    hmac.update(rawBody);
  }
  return hmac.digest('hex');
}

/**
 * Computes `v1=<hex>` over `${timestampSeconds}.${rawBody}` with HMAC-SHA256.
 */
export function signWebhookPayloadV1(
  signingSecret: string,
  timestampSeconds: number,
  rawBody: string | Uint8Array
): string {
  return `v1=${computeWebhookHmacHex(signingSecret, timestampSeconds, rawBody)}`;
}

/**
 * Computes `sha256=<hex>` over `${timestampSeconds}.${rawBody}` with HMAC-SHA256.
 */
export function signWebhookPayload(
  signingSecret: string,
  timestampSeconds: number,
  rawBody: string | Uint8Array
): string {
  return `sha256=${computeWebhookHmacHex(signingSecret, timestampSeconds, rawBody)}`;
}

/**
 * Builds the canonical signed webhook HTTP headers (`X-Panoptes-Timestamp`,
 * `X-Panoptes-Signature: v1=<hex>`, and `X-Panoptes-Signature-256: sha256=<hex>`).
 */
export function buildWebhookSignatureHeaders(
  signingSecret: string,
  timestampSeconds: number,
  rawBody: string | Uint8Array
): Readonly<Record<string, string>> {
  const mac = computeWebhookHmacHex(signingSecret, timestampSeconds, rawBody);
  return {
    'x-panoptes-timestamp': String(timestampSeconds),
    'x-panoptes-signature': `v1=${mac}`,
    'x-panoptes-signature-256': `sha256=${mac}`,
  };
}

export interface VerifyWebhookSignatureInput {
  readonly payload: string | Uint8Array;
  readonly timestamp: number | string;
  readonly signature: string;
  readonly secret: string;
  readonly toleranceSeconds?: number;
  readonly now?: Date | number;
}

export interface VerifyWebhookSignatureOptions {
  readonly toleranceSeconds?: number;
  readonly now?: Date | number;
}

function parseTimestampSeconds(raw: number | string): number | null {
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw >= 0 ? raw : null;
  }
  const trimmed = raw.trim();
  if (!INTEGER_TIMESTAMP_PATTERN.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
}

function resolveNowSeconds(now: Date | number | undefined): number | null {
  if (now === undefined) return Math.floor(Date.now() / 1000);
  if (now instanceof Date) {
    const ms = now.getTime();
    return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
  }
  return Number.isFinite(now) ? Math.floor(now) : null;
}

function extractCandidateDigests(signatureHeader: string): string[] {
  const trimmed = signatureHeader.trim();
  if (trimmed === '' || trimmed.length > 2048) return [];
  const digests: string[] = [];
  for (const part of trimmed.split(',')) {
    const token = part.trim();
    if (token === '') continue;
    let hex: string | null = null;
    if (token.startsWith('v1=')) {
      hex = token.slice(3);
    } else if (token.startsWith('sha256=')) {
      hex = token.slice(7);
    }
    if (hex !== null && HEX_SHA256_PATTERN.test(hex)) {
      digests.push(hex);
    }
  }
  return digests;
}

/**
 * Constant-time verification helper for Panoptes webhook receivers and tests.
 *
 * Accepts either the options-object form (which enforces the replay window using
 * `toleranceSeconds`, defaulting to 300 seconds) or the legacy 4-argument positional form.
 * Supports both `X-Panoptes-Signature: v1=<hex>` (including comma-separated key rotation
 * signatures) and `X-Panoptes-Signature-256: sha256=<hex>`.
 */
export function verifyWebhookSignature(input: VerifyWebhookSignatureInput): boolean;
export function verifyWebhookSignature(
  signingSecret: string,
  timestampSeconds: number,
  rawBody: string | Uint8Array,
  signatureHeader: string,
  options?: VerifyWebhookSignatureOptions
): boolean;
export function verifyWebhookSignature(
  inputOrSecret: VerifyWebhookSignatureInput | string,
  timestampSeconds?: number,
  rawBody?: string | Uint8Array,
  signatureHeader?: string,
  options?: VerifyWebhookSignatureOptions
): boolean {
  let secret: string;
  let rawTimestamp: number | string;
  let payload: string | Uint8Array;
  let signature: string;
  let toleranceSeconds: number | undefined;
  let now: Date | number | undefined;

  if (typeof inputOrSecret === 'object') {
    secret = inputOrSecret.secret;
    rawTimestamp = inputOrSecret.timestamp;
    payload = inputOrSecret.payload;
    signature = inputOrSecret.signature;
    toleranceSeconds = inputOrSecret.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    now = inputOrSecret.now;
  } else {
    if (timestampSeconds === undefined || rawBody === undefined || signatureHeader === undefined) {
      return false;
    }
    secret = inputOrSecret;
    rawTimestamp = timestampSeconds;
    payload = rawBody;
    signature = signatureHeader;
    toleranceSeconds = options?.toleranceSeconds;
    now = options?.now;
  }

  if (secret === '') return false;

  const ts = parseTimestampSeconds(rawTimestamp);
  if (ts === null) return false;

  if (toleranceSeconds !== undefined) {
    if (!Number.isFinite(toleranceSeconds) || toleranceSeconds < 0) return false;
    const nowSeconds = resolveNowSeconds(now);
    if (nowSeconds === null) return false;
    if (Math.abs(nowSeconds - ts) > toleranceSeconds) return false;
  }

  const candidates = extractCandidateDigests(signature);
  if (candidates.length === 0) return false;

  const expectedHex = computeWebhookHmacHex(secret, ts, payload);
  const expectedBuf = Buffer.from(expectedHex, 'hex');

  let matched = false;
  for (const hex of candidates) {
    const candidateBuf = Buffer.from(hex, 'hex');
    if (
      candidateBuf.byteLength === expectedBuf.byteLength &&
      timingSafeEqual(expectedBuf, candidateBuf)
    ) {
      matched = true;
    }
  }
  return matched;
}

export function buildGenericWebhookEnvelope(message: SinkMessage): Record<string, unknown> {
  return {
    schema: 'panoptes.alert.v1',
    dedup_key: sanitizePlainText(message.dedupKey, 255),
    subject_kind: message.subjectKind,
    subject_id: message.subjectId,
    topic: sanitizePlainText(message.topic, 64),
    severity: message.severity,
    action: message.action ?? 'trigger',
    title: sanitizePlainText(message.title, 200),
    summary: sanitizePlainText(message.summary, 600),
    deep_link: message.deepLink,
    occurred_at: message.occurredAt.toISOString(),
  };
}

export async function sendGenericWebhookNotification(
  signingSecret: string,
  targetConfig: Readonly<Record<string, unknown>>,
  message: SinkMessage,
  now: Date,
  options: SinkTransportOptions = {}
): Promise<SinkSendResult> {
  const cleanSecret = signingSecret.trim();
  if (cleanSecret.length < 16 || cleanSecret.length > 512) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'invalid_secret',
      retryable: false,
    };
  }
  const config = webhookConfigSchema.safeParse(targetConfig);
  if (!config.success) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'invalid_config',
      retryable: false,
    };
  }

  let target;
  try {
    target = await validateSinkUrl(config.data.url, {
      ...(options.webhookAllowedHosts && options.webhookAllowedHosts.length > 0
        ? { allowedHosts: options.webhookAllowedHosts }
        : {}),
      ...(options.resolve ? { resolve: options.resolve } : {}),
    });
  } catch (error) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: error instanceof SinkSsrfError ? error.code : 'invalid_url',
      retryable: false,
    };
  }

  const rawBody = JSON.stringify(buildGenericWebhookEnvelope(message));
  const ts = Math.floor(now.getTime() / 1000);
  const sigHeaders = buildWebhookSignatureHeaders(cleanSecret, ts, rawBody);

  try {
    const res = await pinnedSinkPost(target, {
      headers: {
        'content-type': 'application/json',
        ...sigHeaders,
      },
      body: rawBody,
      timeoutMs: options.timeoutMs ?? 5_000,
      maxResponseBytes: 10 * 1024,
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.fetcher ? { fetcher: options.fetcher } : {}),
    });
    if (res.status >= 300 && res.status < 400) {
      return {
        status: 'failed',
        httpStatus: res.status,
        externalRef: null,
        retryAfterMs: null,
        errorClass: 'redirect_refused',
        retryable: false,
      };
    }
    if (res.status >= 200 && res.status < 300) {
      return {
        status: 'sent',
        httpStatus: res.status,
        externalRef: `webhook:${String(res.status)}`,
        retryAfterMs: null,
        errorClass: null,
        retryable: false,
      };
    }
    if (res.status === 429) {
      return {
        status: 'rate_limited',
        httpStatus: 429,
        externalRef: null,
        retryAfterMs: parseRetryAfterMs(res.headers, now.getTime()) ?? 60_000,
        errorClass: 'rate_limited',
        retryable: true,
      };
    }
    const retryable = res.status === 408 || res.status >= 500;
    return {
      status: 'failed',
      httpStatus: res.status,
      externalRef: null,
      retryAfterMs: null,
      errorClass: retryable ? 'unavailable' : 'refused',
      retryable,
    };
  } catch {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'unreachable',
      retryable: true,
    };
  }
}
