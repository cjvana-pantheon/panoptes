// Microsoft Teams Adaptive Card v1.4 webhook sink with strict HTML/Markdown escaping,
// severity badges, safe HTTPS deep links, Microsoft host allowlist, and SSRF socket pinning.
import type { Severity } from '@panoptes/core';
import { SinkSsrfError, parseRetryAfterMs, pinnedSinkPost, validateSinkUrl } from './ssrf.js';
import {
  type SinkMessage,
  type SinkSendResult,
  type SinkTransportOptions,
  sanitizeSafeHttpsLink,
  severityLabel,
} from './types.js';

export const TEAMS_ALLOWED_HOSTS: readonly string[] = Object.freeze([
  '*.webhook.office.com',
  '*.logic.azure.com',
  '*.api.powerplatform.com',
]);

interface TeamsSeverityPresentation {
  readonly containerStyle: 'attention' | 'warning' | 'accent' | 'good' | 'default';
  readonly textColor: 'Attention' | 'Warning' | 'Accent' | 'Good' | 'Default';
}

function teamsSeverityPresentation(
  severity: Severity,
  action: 'trigger' | 'resolve' | undefined
): TeamsSeverityPresentation {
  if (action === 'resolve') {
    return { containerStyle: 'good', textColor: 'Good' };
  }
  switch (severity) {
    case 'critical':
    case 'high':
      return { containerStyle: 'attention', textColor: 'Attention' };
    case 'medium':
      return { containerStyle: 'warning', textColor: 'Warning' };
    case 'low':
      return { containerStyle: 'accent', textColor: 'Accent' };
    case 'info':
      return { containerStyle: 'default', textColor: 'Default' };
  }
}

/**
 * Strips control/format characters and escapes HTML tags and Markdown tokens so untrusted
 * alert text can never execute HTML or inject clickable links/images inside Adaptive Cards.
 */
export function escapeTeamsAdaptiveText(input: string, maxLength = 400): string {
  const cleaned = input
    .replace(/[\p{Cc}\p{Cf}]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const escaped = cleaned
    .replaceAll('\\', '\\\\')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('[', '\\[')
    .replaceAll(']', '\\]')
    .replaceAll('(', '\\(')
    .replaceAll(')', '\\)')
    .replaceAll('*', '\\*')
    .replaceAll('_', '\\_')
    .replaceAll('`', '\\`')
    .replaceAll('~', '\\~');
  return escaped.length > maxLength
    ? escaped.slice(0, Math.max(0, maxLength - 3)) + '...'
    : escaped;
}

/**
 * Builds a Microsoft Teams Adaptive Card v1.4 message payload with severity styling,
 * structured FactSet metadata, escaped untrusted text, and a validated HTTPS deep link.
 */
export function buildTeamsAdaptiveCardPayload(message: SinkMessage): Record<string, unknown> {
  const pill = `[${severityLabel(message.severity)}]`;
  const presentation = teamsSeverityPresentation(message.severity, message.action);
  const title = escapeTeamsAdaptiveText(message.title, 180);
  const summary = escapeTeamsAdaptiveText(message.summary, 600);
  const topic = escapeTeamsAdaptiveText(message.topic, 64);
  const subject = `${escapeTeamsAdaptiveText(message.subjectKind, 32)}${
    message.subjectId ? ` (${escapeTeamsAdaptiveText(message.subjectId.slice(0, 12), 24)})` : ''
  }`;
  const dedupKey = escapeTeamsAdaptiveText(message.dedupKey, 200);
  const safeDeepLink = sanitizeSafeHttpsLink(message.deepLink);
  const actionLabel = (message.action ?? 'trigger').toUpperCase();

  const card: Record<string, unknown> = {
    $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
    type: 'AdaptiveCard',
    version: '1.4',
    msteams: {
      width: 'Full',
    },
    body: [
      {
        type: 'Container',
        style: presentation.containerStyle,
        bleed: true,
        items: [
          {
            type: 'TextBlock',
            text: `${pill} Panoptes: ${title}`.slice(0, 220),
            weight: 'Bolder',
            size: 'Medium',
            color: presentation.textColor,
            wrap: true,
          },
        ],
      },
      {
        type: 'TextBlock',
        text: summary,
        wrap: true,
        spacing: 'Medium',
      },
      {
        type: 'FactSet',
        facts: [
          { title: 'Severity', value: severityLabel(message.severity) },
          { title: 'Action', value: actionLabel },
          { title: 'Topic', value: topic },
          { title: 'Subject', value: subject },
          { title: 'Reference', value: dedupKey },
          { title: 'Occurred At', value: message.occurredAt.toISOString() },
        ],
      },
    ],
  };

  if (safeDeepLink) {
    card.actions = [
      {
        type: 'Action.OpenUrl',
        title: 'Open evidence in Panoptes',
        url: safeDeepLink,
      },
    ];
  }

  return {
    type: 'message',
    attachments: [
      {
        contentType: 'application/vnd.microsoft.card.adaptive',
        contentUrl: null,
        content: card,
      },
    ],
  };
}

/**
 * Delivers an Adaptive Card v1.4 alert to a Microsoft Teams / Power Automate webhook URL
 * through Panoptes's SSRF-hardened DNS-pinned HTTPS transport (`ssrf.ts`).
 */
export async function sendTeamsNotification(
  webhookUrl: string,
  message: SinkMessage,
  now: Date,
  options: SinkTransportOptions = {}
): Promise<SinkSendResult> {
  let target;
  try {
    target = await validateSinkUrl(webhookUrl, {
      allowedHosts: TEAMS_ALLOWED_HOSTS,
      ...(options.resolve ? { resolve: options.resolve } : {}),
    });
    if (target.url.pathname === '/' || target.url.pathname === '') {
      throw new SinkSsrfError('invalid_path', 'Microsoft Teams webhook path is missing');
    }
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

  const body = JSON.stringify(buildTeamsAdaptiveCardPayload(message));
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
      return {
        status: 'sent',
        httpStatus: res.status,
        externalRef: `teams:${String(res.status)}`,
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
