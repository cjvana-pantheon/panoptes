// Opsgenie Alert API v2 sink (US and EU endpoints) with deterministic alias deduplication,
// P1-P5 severity mapping, safe tags/entity formatting, close-on-resolve support, and SSRF pinning.
import type { Severity } from '@panoptes/core';
import { z } from 'zod';
import { SinkSsrfError, parseRetryAfterMs, pinnedSinkPost, validateSinkUrl } from './ssrf.js';
import {
  type SinkMessage,
  type SinkSendResult,
  type SinkTransportOptions,
  sanitizePlainText,
  sanitizeSafeHttpsLink,
  severityLabel,
} from './types.js';

export const OPSGENIE_US_ALERTS_URL = 'https://api.opsgenie.com/v2/alerts';
export const OPSGENIE_EU_ALERTS_URL = 'https://api.eu.opsgenie.com/v2/alerts';
export const OPSGENIE_ALLOWED_HOSTS: readonly string[] = Object.freeze([
  'api.opsgenie.com',
  'api.eu.opsgenie.com',
]);

export type OpsgeniePriority = 'P1' | 'P2' | 'P3' | 'P4' | 'P5';

const OPSGENIE_KEY_PATTERN = /^[A-Za-z0-9._-]{16,256}$/;
const OPSGENIE_TAG_PATTERN = /^[A-Za-z0-9._:-]{1,50}$/;

const opsgenieResponderSchema = z
  .object({
    type: z.enum(['team', 'user', 'escalation', 'schedule']),
    id: z.string().min(1).max(128).optional(),
    name: z.string().min(1).max(128).optional(),
  })
  .refine((r) => r.id !== undefined || r.name !== undefined, {
    message: 'Opsgenie responder requires id or name',
  });

const opsgenieConfigSchema = z.object({
  region: z.enum(['us', 'eu']).default('us'),
  entity: z.string().min(1).max(512).optional(),
  tags: z.array(z.string().regex(OPSGENIE_TAG_PATTERN)).max(20).optional(),
  responders: z.array(opsgenieResponderSchema).max(10).optional(),
});

const opsgenieReplySchema = z.object({
  result: z.string().max(200).optional(),
  requestId: z.string().max(128).optional(),
});

export type OpsgenieTargetConfig = z.output<typeof opsgenieConfigSchema>;

/** Maps Panoptes severity levels to Opsgenie P1-P5 alert priorities. */
export function mapOpsgeniePriority(severity: Severity): OpsgeniePriority {
  switch (severity) {
    case 'critical':
      return 'P1';
    case 'high':
      return 'P2';
    case 'medium':
      return 'P3';
    case 'low':
      return 'P4';
    case 'info':
      return 'P5';
  }
}

/** Sanitizes an Opsgenie deduplication alias (max 512 chars, no control chars or path slashes). */
export function sanitizeOpsgenieAlias(dedupKey: string): string {
  const cleaned = sanitizePlainText(dedupKey, 512)
    .replace(/[\r\n\t/\\]+/g, '_')
    .trim();
  return cleaned === '' ? 'panoptes:alert' : cleaned.slice(0, 512);
}

/** Sanitizes a single Opsgenie tag value to safe ASCII tokens (max 50 chars). */
export function sanitizeOpsgenieTag(raw: string): string | null {
  const cleaned = raw
    .trim()
    .replace(/[^A-Za-z0-9._:-]/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 50);
  return cleaned === '' ? null : cleaned;
}

/**
 * Builds an Opsgenie Alert API v2 create-alert payload with deduplicated `alias`,
 * P1-P5 priority mapping, safe tags, entity identifier, and flat string details.
 */
export function buildOpsgenieAlertPayload(
  message: SinkMessage,
  config: Partial<OpsgenieTargetConfig> = {}
): Record<string, unknown> {
  const alias = sanitizeOpsgenieAlias(message.dedupKey);
  const safeDeepLink = sanitizeSafeHttpsLink(message.deepLink);
  const entity = sanitizePlainText(
    config.entity ?? `panoptes:${message.subjectKind}:${message.subjectId ?? message.topic}`,
    512
  );

  const rawTags = [
    'panoptes',
    `severity:${message.severity}`,
    `topic:${message.topic}`,
    `subject:${message.subjectKind}`,
    ...(config.tags ?? []),
  ];
  const tags: string[] = [];
  for (const rawTag of rawTags) {
    const clean = sanitizeOpsgenieTag(rawTag);
    if (clean && !tags.includes(clean)) {
      tags.push(clean);
      if (tags.length >= 20) break;
    }
  }

  const descriptionParts = [
    sanitizePlainText(message.summary, 1800),
    ...(safeDeepLink ? [`Evidence link: ${safeDeepLink}`] : []),
  ];

  const details: Record<string, string> = {
    subject_kind: message.subjectKind,
    topic: sanitizePlainText(message.topic, 64),
    severity: message.severity,
    occurred_at: message.occurredAt.toISOString(),
  };
  if (message.subjectId) {
    details.subject_id = sanitizePlainText(message.subjectId, 128);
  }
  if (message.noticeId) {
    details.notice_id = sanitizePlainText(message.noticeId, 128);
  }
  if (safeDeepLink) {
    details.deep_link = safeDeepLink;
  }

  return {
    message: sanitizePlainText(`[${severityLabel(message.severity)}] ${message.title}`, 130),
    alias,
    description: descriptionParts.join('\n\n').slice(0, 2000),
    priority: mapOpsgeniePriority(message.severity),
    source: 'panoptes',
    entity,
    tags,
    details,
    ...(config.responders && config.responders.length > 0 ? { responders: config.responders } : {}),
  };
}

/** Builds an Opsgenie Alert API v2 close-alert payload for `action: 'resolve'`. */
export function buildOpsgenieClosePayload(message: SinkMessage): Record<string, unknown> {
  return {
    source: 'panoptes',
    note: sanitizePlainText(message.summary, 2000),
  };
}

/**
 * Delivers a create or close alert request to Opsgenie Alert API v2 (US or EU)
 * through Panoptes's SSRF-hardened DNS-pinned HTTPS transport (`ssrf.ts`).
 */
export async function sendOpsgenieNotification(
  apiKey: string,
  targetConfig: Readonly<Record<string, unknown>>,
  message: SinkMessage,
  now: Date,
  options: SinkTransportOptions = {}
): Promise<SinkSendResult> {
  const cleanKey = apiKey.trim();
  if (!OPSGENIE_KEY_PATTERN.test(cleanKey)) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'invalid_secret',
      retryable: false,
    };
  }

  const config = opsgenieConfigSchema.safeParse(targetConfig);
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

  const baseEndpoint =
    config.data.region === 'eu' ? OPSGENIE_EU_ALERTS_URL : OPSGENIE_US_ALERTS_URL;
  const alias = sanitizeOpsgenieAlias(message.dedupKey);
  const isResolve = message.action === 'resolve';
  const endpointUrl = isResolve
    ? `${baseEndpoint}/${encodeURIComponent(alias)}/close?identifierType=alias`
    : baseEndpoint;

  let target;
  try {
    target = await validateSinkUrl(endpointUrl, {
      allowedHosts: OPSGENIE_ALLOWED_HOSTS,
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

  const body = JSON.stringify(
    isResolve ? buildOpsgenieClosePayload(message) : buildOpsgenieAlertPayload(message, config.data)
  );

  try {
    const res = await pinnedSinkPost(target, {
      headers: {
        'content-type': 'application/json',
        authorization: `GenieKey ${cleanKey}`,
      },
      body,
      timeoutMs: options.timeoutMs ?? 6_000,
      maxResponseBytes: 16 * 1024,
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
    if (res.status === 200 || res.status === 202) {
      let externalRef = alias.slice(0, 300);
      try {
        const parsed = opsgenieReplySchema.safeParse(JSON.parse(res.body));
        if (parsed.success && parsed.data.requestId) {
          externalRef = parsed.data.requestId.slice(0, 300);
        }
      } catch {
        // Keep deterministic alias reference when response body has no requestId.
      }
      return {
        status: 'sent',
        httpStatus: res.status,
        externalRef,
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
