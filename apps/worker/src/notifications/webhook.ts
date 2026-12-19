// Generic JSON Webhook sink with mandatory HMAC-SHA256 signature headers
// (`X-Panoptes-Timestamp` + `X-Panoptes-Signature-256: sha256=<hex>`),
// strict IPv4+IPv6 SSRF blocklist, DNS socket pinning, and redirect refusal.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { SinkSsrfError, parseRetryAfterMs, pinnedSinkPost, validateSinkUrl } from './ssrf.js';
import {
  type SinkMessage,
  type SinkSendResult,
  type SinkTransportOptions,
  sanitizePlainText,
} from './types.js';

const webhookConfigSchema = z.object({
  url: z.string().min(10).max(2048),
});

/**
 * Computes `sha256=<hex>` over `${timestampSeconds}.${rawBody}` with HMAC-SHA256.
 */
export function signWebhookPayload(
  signingSecret: string,
  timestampSeconds: number,
  rawBody: string
): string {
  const mac = createHmac('sha256', signingSecret)
    .update(`${String(timestampSeconds)}.${rawBody}`, 'utf8')
    .digest('hex');
  return `sha256=${mac}`;
}

/** Constant-time verification helper for Panoptes webhook receivers and tests. */
export function verifyWebhookSignature(
  signingSecret: string,
  timestampSeconds: number,
  rawBody: string,
  signatureHeader: string
): boolean {
  const expected = signWebhookPayload(signingSecret, timestampSeconds, rawBody);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(signatureHeader, 'utf8');
  return a.byteLength === b.byteLength && timingSafeEqual(a, b);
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
  const signature = signWebhookPayload(cleanSecret, ts, rawBody);

  try {
    const res = await pinnedSinkPost(target, {
      headers: {
        'content-type': 'application/json',
        'x-panoptes-timestamp': String(ts),
        'x-panoptes-signature-256': signature,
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
