// Linear GraphQL ticketing sink (https://api.linear.app/graphql).
// Executes issueCreate with severity-to-priority mapping, configured teamId/labelIds,
// and persists the created issue identifier/URL in external_ref.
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

export const LINEAR_GRAPHQL_URL = 'https://api.linear.app/graphql';

const LINEAR_ISSUE_CREATE_MUTATION = `mutation PanoptesIssueCreate($input: IssueCreateInput!) {
  issueCreate(input: $input) {
    success
    issue {
      id
      identifier
      url
    }
  }
}`;

const linearConfigSchema = z.object({
  team_id: z.string().min(1).max(120),
  label_ids: z.array(z.string().min(1).max(120)).max(10).optional(),
  project_id: z.string().min(1).max(120).optional(),
});

const linearResponseSchema = z.object({
  data: z
    .object({
      issueCreate: z
        .object({
          success: z.boolean(),
          issue: z
            .object({
              id: z.string().optional(),
              identifier: z.string().max(64).optional(),
              url: z.string().max(300).optional(),
            })
            .nullish(),
        })
        .nullish(),
    })
    .nullish(),
  errors: z.array(z.unknown()).optional(),
});

export function mapLinearPriority(severity: Severity): 1 | 2 | 3 | 4 {
  switch (severity) {
    case 'critical':
      return 1;
    case 'high':
      return 2;
    case 'medium':
      return 3;
    case 'low':
    case 'info':
      return 4;
  }
}

export async function sendLinearNotification(
  apiKey: string,
  targetConfig: Readonly<Record<string, unknown>>,
  message: SinkMessage,
  now: Date,
  options: SinkTransportOptions = {}
): Promise<SinkSendResult> {
  const cleanKey = apiKey.trim();
  if (cleanKey.length < 8 || cleanKey.length > 512) {
    return {
      status: 'failed',
      httpStatus: null,
      externalRef: null,
      retryAfterMs: null,
      errorClass: 'invalid_secret',
      retryable: false,
    };
  }
  const config = linearConfigSchema.safeParse(targetConfig);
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
    target = await validateSinkUrl(LINEAR_GRAPHQL_URL, {
      allowedHosts: ['api.linear.app'],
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

  const descriptionLines = [
    sanitizePlainText(message.summary, 800),
    '',
    `- Severity: ${severityLabel(message.severity)}`,
    `- Topic: ${sanitizePlainText(message.topic, 64)}`,
    `- Subject: ${message.subjectKind}${message.subjectId ? ` (${message.subjectId})` : ''}`,
    `- Reference: ${sanitizePlainText(message.dedupKey, 200)}`,
    ...(message.deepLink ? [`- Panoptes link: ${message.deepLink}`] : []),
  ];

  const input: Record<string, unknown> = {
    teamId: config.data.team_id,
    title: ticketTitle(message, 200),
    description: descriptionLines.join('\n'),
    priority: mapLinearPriority(message.severity),
    ...(config.data.label_ids && config.data.label_ids.length > 0
      ? { labelIds: config.data.label_ids }
      : {}),
    ...(config.data.project_id ? { projectId: config.data.project_id } : {}),
  };

  const body = JSON.stringify({
    query: LINEAR_ISSUE_CREATE_MUTATION,
    variables: { input },
  });

  try {
    const res = await pinnedSinkPost(target, {
      headers: {
        'content-type': 'application/json',
        authorization: cleanKey,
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
    if (res.status === 200) {
      let parsedBody: unknown;
      try {
        parsedBody = JSON.parse(res.body);
      } catch {
        parsedBody = null;
      }
      const reply = linearResponseSchema.safeParse(parsedBody).data;
      const created = reply?.data?.issueCreate;
      if (created?.success !== true) {
        const refused = created?.success === false || Boolean(reply?.errors?.length);
        return {
          status: 'failed',
          httpStatus: 200,
          externalRef: null,
          retryAfterMs: null,
          // Without a clear refusal the issue may exist, and later cycles don't retry `malformed`.
          errorClass: refused ? 'graphql_error' : 'malformed',
          retryable: false,
        };
      }
      const issue = created.issue;
      const ref = issue?.url ?? issue?.identifier ?? issue?.id ?? null;
      return {
        status: 'sent',
        httpStatus: 200,
        externalRef: ref ? ref.slice(0, 300) : null,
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
    // Once the request went out, Linear may have created the issue before the connection broke.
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
