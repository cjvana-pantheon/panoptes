// Jira Cloud REST API v3 ticketing sink (POST https://<site>.atlassian.net/rest/api/3/issue).
// Authenticates with Basic auth (email + encrypted API token) or Bearer PAT, sends Atlassian
// Document Format (ADF) descriptions, SSRF-validates the Jira site URL, and records issue key.
import type { Severity } from '@panoptes/core';
import { z } from 'zod';
import {
  SinkSsrfError,
  neverSent,
  parseRetryAfterMs,
  pinnedSinkPost,
  validateSinkUrl,
} from './ssrf.js';
import {
  type SinkMessage,
  type SinkSendResult,
  type SinkTransportOptions,
  sanitizePlainText,
  severityLabel,
  ticketTitle,
} from './types.js';

const jiraConfigSchema = z.object({
  site_url: z.string().min(10).max(260),
  project_key: z.string().regex(/^[A-Z][A-Z0-9_]{1,15}$/),
  issue_type: z.string().min(1).max(64).default('Task'),
  email: z.string().email().max(254).optional(),
  labels: z
    .array(z.string().regex(/^[A-Za-z0-9._-]{1,64}$/))
    .max(10)
    .optional(),
});

const jiraReplySchema = z.object({
  id: z.string().max(64).optional(),
  key: z.string().max(64).optional(),
});

function mapJiraPriority(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return 'Highest';
    case 'high':
      return 'High';
    case 'medium':
      return 'Medium';
    case 'low':
      return 'Low';
    case 'info':
      return 'Lowest';
  }
}

export function buildJiraAdfIssuePayload(
  config: z.output<typeof jiraConfigSchema>,
  message: SinkMessage
): Record<string, unknown> {
  const paragraphs: Record<string, unknown>[] = [
    {
      type: 'paragraph',
      content: [{ type: 'text', text: sanitizePlainText(message.summary, 1000) }],
    },
    {
      type: 'paragraph',
      content: [
        {
          type: 'text',
          text: `Severity: ${severityLabel(message.severity)} | Topic: ${sanitizePlainText(message.topic, 64)} | Subject: ${message.subjectKind}${message.subjectId ? ` (${message.subjectId})` : ''} | Reference: ${sanitizePlainText(message.dedupKey, 200)}`,
        },
      ],
    },
  ];
  if (message.deepLink) {
    paragraphs.push({
      type: 'paragraph',
      content: [
        {
          type: 'text',
          text: 'Open evidence in Panoptes',
          marks: [{ type: 'link', attrs: { href: message.deepLink } }],
        },
      ],
    });
  }

  return {
    fields: {
      project: { key: config.project_key },
      issuetype: { name: config.issue_type },
      summary: ticketTitle(message, 240),
      priority: { name: mapJiraPriority(message.severity) },
      labels: config.labels && config.labels.length > 0 ? config.labels : ['panoptes'],
      description: {
        type: 'doc',
        version: 1,
        content: paragraphs,
      },
    },
  };
}

function buildJiraAuthHeader(secret: string, email: string | undefined): string {
  const trimmed = secret.trim();
  if (email) {
    return 'Basic ' + Buffer.from(`${email}:${trimmed}`, 'utf8').toString('base64');
  }
  if (trimmed.includes(':')) {
    return 'Basic ' + Buffer.from(trimmed, 'utf8').toString('base64');
  }
  return 'Bearer ' + trimmed;
}

export async function sendJiraNotification(
  secret: string,
  targetConfig: Readonly<Record<string, unknown>>,
  message: SinkMessage,
  now: Date,
  options: SinkTransportOptions = {}
): Promise<SinkSendResult> {
  if (secret.trim().length < 8 || secret.trim().length > 1024) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'invalid_secret',
      retryable: false,
    };
  }
  const config = jiraConfigSchema.safeParse(targetConfig);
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

  const allowedHosts =
    options.webhookAllowedHosts && options.webhookAllowedHosts.length > 0
      ? ['*.atlassian.net', ...options.webhookAllowedHosts]
      : ['*.atlassian.net'];

  let target;
  try {
    const base = await validateSinkUrl(config.data.site_url, {
      allowedHosts,
      ...(options.resolve ? { resolve: options.resolve } : {}),
    });
    if (base.url.pathname !== '/' && base.url.pathname !== '') {
      throw new SinkSsrfError('invalid_path', 'Jira site URL must be an origin without a path');
    }
    target = {
      ...base,
      url: new URL('/rest/api/3/issue', base.url.origin),
    };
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

  const body = JSON.stringify(buildJiraAdfIssuePayload(config.data, message));
  try {
    const res = await pinnedSinkPost(target, {
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
        authorization: buildJiraAuthHeader(secret, config.data.email),
      },
      body,
      timeoutMs: options.timeoutMs ?? 8_000,
      maxResponseBytes: 32 * 1024,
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
    if (res.status === 200 || res.status === 201) {
      let issueKey: string | null = null;
      try {
        const parsed = jiraReplySchema.safeParse(JSON.parse(res.body));
        if (parsed.success) issueKey = parsed.data.key ?? parsed.data.id ?? null;
      } catch {
        // Response succeeded even if body omitted key.
      }
      return {
        status: 'sent',
        httpStatus: res.status,
        externalRef: issueKey ? issueKey.slice(0, 300) : null,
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
  } catch (error) {
    // Once the request went out, Jira may have created the issue before the connection broke.
    const retryable = neverSent(error);
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: retryable ? 'not_connected' : 'unreachable',
      retryable,
    };
  }
}
