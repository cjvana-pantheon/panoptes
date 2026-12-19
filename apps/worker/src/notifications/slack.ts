// Slack Incoming Webhook sink with Block Kit formatting, safe mrkdwn escaping,
// fixed hooks.slack.com HTTPS allowlist, and SSRF socket pinning.
import { SinkSsrfError, parseRetryAfterMs, pinnedSinkPost, validateSinkUrl } from './ssrf.js';
import {
  type SinkMessage,
  type SinkSendResult,
  type SinkTransportOptions,
  escapeSlackMrkdwn,
  severityLabel,
} from './types.js';

const SLACK_WEBHOOK_PATH = /^\/services\/[A-Z0-9]{6,32}\/[A-Z0-9]{6,32}\/[A-Za-z0-9]{16,64}$/;

export function buildSlackBlockKitPayload(message: SinkMessage): Record<string, unknown> {
  const pill = `[${severityLabel(message.severity)}]`;
  const title = escapeSlackMrkdwn(message.title, 140);
  const summary = escapeSlackMrkdwn(message.summary, 400);
  const subjectMeta = [
    `*Topic:* ${escapeSlackMrkdwn(message.topic, 40)}`,
    `*Subject:* ${escapeSlackMrkdwn(message.subjectKind, 32)}${message.subjectId ? ` (${message.subjectId.slice(0, 8)})` : ''}`,
    `*Time:* ${message.occurredAt.toISOString()}`,
  ].join('   |   ');

  const blocks: Record<string, unknown>[] = [
    {
      type: 'header',
      text: {
        type: 'plain_text',
        text: `${pill} Panoptes: ${title}`.slice(0, 150),
        emoji: false,
      },
    },
    {
      type: 'section',
      text: {
        type: 'mrkdwn',
        text: summary,
      },
    },
    {
      type: 'context',
      elements: [{ type: 'mrkdwn', text: subjectMeta }],
    },
  ];

  if (message.deepLink) {
    blocks.push({
      type: 'section',
      text: {
        type: 'mrkdwn',
        text: `<${message.deepLink}|Open evidence in Panoptes>`,
      },
    });
  }

  return {
    text: `${pill} Panoptes: ${title}`,
    blocks,
  };
}

export async function sendSlackNotification(
  webhookUrl: string,
  message: SinkMessage,
  now: Date,
  options: SinkTransportOptions = {}
): Promise<SinkSendResult> {
  let target;
  try {
    target = await validateSinkUrl(webhookUrl, {
      allowedHosts: ['hooks.slack.com'],
      ...(options.resolve ? { resolve: options.resolve } : {}),
    });
    if (!SLACK_WEBHOOK_PATH.test(target.url.pathname)) {
      throw new SinkSsrfError('invalid_path', 'Slack webhook path is malformed');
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

  const body = JSON.stringify(buildSlackBlockKitPayload(message));
  try {
    const res = await pinnedSinkPost(target, {
      headers: { 'content-type': 'application/json' },
      body,
      timeoutMs: options.timeoutMs ?? 5_000,
      maxResponseBytes: 8 * 1024,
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
    if (res.status === 200) {
      return {
        status: 'sent',
        httpStatus: 200,
        externalRef: 'slack:ok',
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
