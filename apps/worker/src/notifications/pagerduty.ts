// PagerDuty Events API v2 sink (https://events.pagerduty.com/v2/enqueue).
// Supports trigger and resolve actions with deterministic dedup_key per case/finding/notice.
import type { Severity } from '@panoptes/core';
import { z } from 'zod';
import { SinkSsrfError, parseRetryAfterMs, pinnedSinkPost, validateSinkUrl } from './ssrf.js';
import {
  type SinkMessage,
  type SinkSendResult,
  type SinkTransportOptions,
  headline,
  sanitizePlainText,
} from './types.js';

export const PAGERDUTY_EVENTS_URL = 'https://events.pagerduty.com/v2/enqueue';

function mapPagerDutySeverity(severity: Severity): 'critical' | 'error' | 'warning' | 'info' {
  switch (severity) {
    case 'critical':
      return 'critical';
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
    case 'info':
      return 'info';
  }
}

export function buildPagerDutyPayload(
  routingKey: string,
  message: SinkMessage
): Record<string, unknown> {
  const eventAction = message.action ?? 'trigger';
  const dedupKey = sanitizePlainText(message.dedupKey, 255);
  if (eventAction === 'resolve') {
    return {
      routing_key: routingKey,
      event_action: 'resolve',
      dedup_key: dedupKey,
    };
  }
  return {
    routing_key: routingKey,
    event_action: 'trigger',
    dedup_key: dedupKey,
    payload: {
      summary: sanitizePlainText(headline(message.title, message.summary), 1024),
      source: 'panoptes',
      severity: mapPagerDutySeverity(message.severity),
      timestamp: message.occurredAt.toISOString(),
      component: sanitizePlainText(message.subjectKind, 64),
      group: sanitizePlainText(message.topic, 64),
      custom_details: {
        subject_kind: message.subjectKind,
        subject_id: message.subjectId,
        topic: message.topic,
        severity: message.severity,
      },
    },
    ...(message.deepLink ? { links: [{ href: message.deepLink, text: 'View in Panoptes' }] } : {}),
  };
}

const pagerDutyReplySchema = z.object({
  status: z.string().optional(),
  dedup_key: z.string().max(255).optional(),
});

export async function sendPagerDutyNotification(
  routingKey: string,
  message: SinkMessage,
  now: Date,
  options: SinkTransportOptions = {}
): Promise<SinkSendResult> {
  const cleanKey = routingKey.trim();
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(cleanKey)) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'invalid_secret',
      retryable: false,
    };
  }

  let target;
  try {
    target = await validateSinkUrl(PAGERDUTY_EVENTS_URL, {
      allowedHosts: ['events.pagerduty.com'],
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

  const body = JSON.stringify(buildPagerDutyPayload(cleanKey, message));
  try {
    const res = await pinnedSinkPost(target, {
      headers: { 'content-type': 'application/json' },
      body,
      timeoutMs: options.timeoutMs ?? 5_000,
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
      let dedup = message.dedupKey.slice(0, 255);
      try {
        const parsed = pagerDutyReplySchema.safeParse(JSON.parse(res.body));
        if (parsed.success && parsed.data.dedup_key) dedup = parsed.data.dedup_key;
      } catch {
        // Keep deterministic dedup key.
      }
      return {
        status: 'sent',
        httpStatus: res.status,
        externalRef: dedup,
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
