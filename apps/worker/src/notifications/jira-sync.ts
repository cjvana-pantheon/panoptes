// The Jira Cloud REST API v3 calls the ticketing sync makes, over the DNS-pinned sink transport.
// Every answer is sorted by what it says about the request: done, not done, or not known. Only a
// request that can't have been acted on, or that can be repeated safely, is sent again.
import { randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import {
  type AdfDocument,
  type JiraFieldMetadata,
  jiraFieldMetadataSchema,
  plainLine,
} from '@panoptes/core';
import { z } from 'zod';
import {
  type PinnedPostResult,
  SinkSsrfError,
  parseRetryAfterMs,
  pinnedSinkRequest,
  validateSinkUrl,
} from './ssrf.js';
import type { SinkTransportOptions } from './types.js';

const ISSUE_REF = /^(?:[A-Z][A-Z0-9_]{1,15}-[0-9]{1,10}|[0-9]{1,20})$/;
const MARKER = /^panoptes-[0-9a-f]{24}$/;
const MAX_ATTEMPTS = 3;
const BACKOFF_MS = 500;
/** The longest a run waits when Jira asks it to slow down. Past it, the run ends. */
const MAX_WAIT_MS = 10_000;
const READ_TIMEOUT_MS = 20_000;
/** Under the worker's 15-second shutdown, so a write that was sent gets its answer. */
const WRITE_TIMEOUT_MS = 10_000;
const READ_MAX_BYTES = 4 * 1024 * 1024;
const WRITE_MAX_BYTES = 64 * 1024;
const MAX_PAGES = 20;
const HISTORY_MAX_PAGES = 100;
export const JIRA_BULK_ISSUES = 100;

export interface JiraEndpoint {
  readonly siteUrl: string;
  readonly secret: string;
  readonly email?: string | undefined;
}

/**
 * `denied`: 401 or 403. `not_found`: 404 or 410. `rate_limited`: 429. `refused`: any other answer
 * that says nothing was done. `unsent`: the connection failed before the request went out. `lost`:
 * it may have been acted on (a timeout, a dropped connection, a 5xx, an answer that can't be read).
 */
export type JiraFailureKind =
  'denied' | 'not_found' | 'rate_limited' | 'refused' | 'unsent' | 'lost';

export interface JiraFailure {
  readonly ok: false;
  readonly kind: JiraFailureKind;
  readonly status: number | null;
  readonly retryAfterMs: number | null;
  /** What Jira said, on one line, with the sink's credentials taken out. */
  readonly message: string;
}
export type JiraResult<T> = { readonly ok: true; readonly value: T } | JiraFailure;

/** The worker is stopping, or the run no longer holds its policy. */
export class JiraSyncStopped extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'JiraSyncStopped';
  }
}

export interface JiraClientOptions extends SinkTransportOptions {
  /** Runs right before each write is sent, and throws to stop it. */
  readonly beforeWrite?: () => Promise<void>;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly now?: () => Date;
}

export interface JiraIssue {
  readonly id: string;
  readonly key: string;
  readonly labels: readonly string[];
  readonly status: string;
  /** In Jira's done category, whatever the status is called. */
  readonly done: boolean;
  readonly creator: string | null;
  readonly description: unknown;
  readonly attachments: readonly string[];
  readonly fields: Readonly<Record<string, unknown>>;
}

export interface JiraChange {
  readonly field: string;
  readonly by: string | null;
  readonly at: Date;
}

export interface JiraTransition {
  readonly id: string;
  readonly name: string;
  readonly to: string;
  readonly done: boolean;
}

const account = z.object({ accountId: z.string() }).nullish().catch(null);
const statusShape = z.object({
  name: z.string(),
  statusCategory: z.object({ key: z.string() }),
});
const issueShape = z
  .object({
    id: z.string().regex(/^[0-9]{1,20}$/),
    key: z.string().regex(/^[A-Z][A-Z0-9_]{1,15}-[0-9]{1,10}$/),
    fields: z.looseObject({
      status: statusShape,
      labels: z.array(z.string()).default([]),
      creator: account,
      attachment: z.array(z.object({ filename: z.string() })).default([]),
    }),
  })
  .transform(({ id, key, fields }): JiraIssue => ({
    id,
    key,
    labels: fields.labels,
    status: fields.status.name,
    done: fields.status.statusCategory.key === 'done',
    creator: fields.creator?.accountId ?? null,
    description: fields['description'] ?? null,
    attachments: fields.attachment.map(({ filename }) => filename),
    fields,
  }));

const pageShape = z.object({ total: z.number().optional(), isLast: z.boolean().optional() });
const errorShape = z.object({
  errorMessages: z.array(z.string()).catch([]),
  errors: z.record(z.string(), z.string()).catch({}),
});

const READ_FIELDS = ['status', 'labels'];
const FULL_FIELDS = [...READ_FIELDS, 'creator', 'description', 'attachment'];

/** A connection that failed before any byte of the request went out. */
function neverSent(error: unknown): boolean {
  if (error instanceof SinkSsrfError) return true;
  // A host with several addresses fails with one error for each.
  if (error instanceof AggregateError) {
    return error.errors.length > 0 && error.errors.every(neverSent);
  }
  if (typeof error !== 'object' || error === null || !('syscall' in error)) return false;
  return error.syscall === 'connect' || error.syscall === 'getaddrinfo';
}

/** An empty body reads as null. Undefined when the text is not JSON, such as a sign-in page. */
function readJson(text: string): { readonly json: unknown } | undefined {
  if (text.trim() === '') return { json: null };
  try {
    return { json: JSON.parse(text) as unknown };
  } catch {
    return undefined;
  }
}

function siteOrigin(siteUrl: string): string {
  const url = URL.canParse(siteUrl) ? new URL(siteUrl) : null;
  if (url === null || url.protocol !== 'https:' || siteUrl.replace(/\/$/, '') !== url.origin) {
    throw new Error('The Jira site must be a plain https origin.');
  }
  return url.origin;
}

export class JiraClient {
  private readonly origin: string;
  private readonly authorization: string;
  private readonly secrets: readonly string[];

  constructor(
    endpoint: JiraEndpoint,
    private readonly options: JiraClientOptions = {}
  ) {
    this.origin = siteOrigin(endpoint.siteUrl);
    const secret = endpoint.secret.trim();
    const basic = endpoint.email
      ? `${endpoint.email}:${secret}`
      : secret.includes(':')
        ? secret
        : null;
    const encoded = basic === null ? secret : Buffer.from(basic, 'utf8').toString('base64');
    this.authorization = `${basic === null ? 'Bearer' : 'Basic'} ${encoded}`;
    this.secrets = [
      ...new Set(
        [
          encoded,
          basic ?? '',
          secret,
          (basic ?? '').slice((basic ?? '').indexOf(':') + 1),
          (basic ?? '').split(':', 1)[0]!,
        ].filter((text) => text.length > 3)
      ),
    ].sort((a, b) => b.length - a.length);
  }

  private say(text: string): string {
    let clean = text;
    for (const secret of this.secrets) clean = clean.replaceAll(secret, '[redacted]');
    return plainLine(clean).slice(0, 400).toWellFormed();
  }

  private failure(result: PinnedPostResult, now: number): JiraFailure {
    const { status } = result;
    const kind: JiraFailureKind =
      status === 401 || status === 403
        ? 'denied'
        : status === 404 || status === 410
          ? 'not_found'
          : status === 429
            ? 'rate_limited'
            : status === 408 || status >= 500 || status < 300
              ? 'lost'
              : 'refused';
    // A proxy's page is not Jira's error format. Its status is all it says.
    const body = errorShape.safeParse(readJson(result.body)?.json);
    const said = body.success
      ? [
          ...body.data.errorMessages,
          ...Object.entries(body.data.errors).map(([field, text]) => `${field}: ${text}`),
        ].join(' ')
      : '';
    return {
      ok: false,
      kind,
      status,
      retryAfterMs: parseRetryAfterMs(result.headers, now),
      message: this.say(
        `Jira answered ${status}${status < 300 ? ', which could not be read' : ''}${said === '' ? '' : `: ${said}`}`
      ),
    };
  }

  private async pause(ms: number): Promise<void> {
    if (this.options.sleep) await this.options.sleep(ms);
    else {
      await delay(ms, undefined, {
        ...(this.options.signal ? { signal: this.options.signal } : {}),
      }).catch(() => undefined);
    }
  }

  /**
   * `read` and `repeatable` requests are sent again after a lost answer. `once` is not: its first
   * copy may have worked.
   */
  private async send<T>(
    method: 'GET' | 'POST' | 'PUT',
    path: string,
    shape: z.ZodType<T>,
    request: {
      readonly kind: 'read' | 'repeatable' | 'once';
      readonly body?: unknown;
      readonly multipart?: { readonly type: string; readonly bytes: Buffer };
    }
  ): Promise<JiraResult<T>> {
    const { options } = this;
    const write = request.kind !== 'read';
    const body =
      request.multipart?.bytes ??
      (request.body === undefined ? undefined : JSON.stringify(request.body));
    for (let attempt = 1; ; attempt += 1) {
      if (options.signal?.aborted) throw new JiraSyncStopped('The worker is stopping.');
      if (write) await options.beforeWrite?.();
      const now = (options.now?.() ?? new Date()).getTime();
      let failure: JiraFailure;
      try {
        const target = await validateSinkUrl(`${this.origin}${path}`, {
          allowedHosts: ['*.atlassian.net', ...(options.webhookAllowedHosts ?? [])],
          ...(options.resolve ? { resolve: options.resolve } : {}),
        });
        const result = await pinnedSinkRequest(target, {
          method,
          headers: {
            Authorization: this.authorization,
            Accept: 'application/json',
            ...(request.multipart
              ? { 'Content-Type': request.multipart.type, 'X-Atlassian-Token': 'no-check' }
              : body === undefined
                ? {}
                : { 'Content-Type': 'application/json' }),
          },
          ...(body === undefined ? {} : { body }),
          timeoutMs: options.timeoutMs ?? (write ? WRITE_TIMEOUT_MS : READ_TIMEOUT_MS),
          maxResponseBytes: write ? WRITE_MAX_BYTES : READ_MAX_BYTES,
          ...(options.fetcher ? { fetcher: options.fetcher } : {}),
          // A write already sent is left to finish, so its outcome is known.
          ...(options.signal && !write ? { signal: options.signal } : {}),
        });
        if (result.status >= 200 && result.status < 300 && result.truncated !== true) {
          const answer = readJson(result.body);
          const value = answer === undefined ? undefined : shape.safeParse(answer.json);
          if (value?.success) return { ok: true, value: value.data };
        }
        failure = this.failure(result, now);
      } catch (error) {
        if (options.signal?.aborted && !write) throw new JiraSyncStopped('The worker is stopping.');
        const unsent = neverSent(error);
        failure = {
          ok: false,
          kind: unsent ? 'unsent' : 'lost',
          status: null,
          retryAfterMs: null,
          message: unsent
            ? `Jira could not be reached${error instanceof SinkSsrfError ? ` (${error.message})` : ''}.`
            : 'Jira did not answer in time, or the connection was dropped.',
        };
      }
      const again =
        attempt < MAX_ATTEMPTS &&
        (failure.kind === 'rate_limited'
          ? failure.retryAfterMs !== null && failure.retryAfterMs <= MAX_WAIT_MS
          : failure.kind === 'unsent' || (failure.kind === 'lost' && request.kind !== 'once'));
      if (!again) return failure;
      await this.pause(failure.retryAfterMs ?? BACKOFF_MS * 2 ** (attempt - 1));
    }
  }

  private issuePath(ref: string, rest = ''): string {
    if (!ISSUE_REF.test(ref)) throw new Error('Expected a Jira issue key or id.');
    return `/rest/api/3/issue/${ref}${rest}`;
  }

  /** Reads every page of a list, or fails. A list that was cut short is never returned as whole. */
  private async pages<T>(
    path: string,
    shape: z.ZodType<readonly T[]>,
    maxPages = MAX_PAGES
  ): Promise<JiraResult<readonly T[]>> {
    const all: T[] = [];
    for (let page = 0; page < maxPages; page += 1) {
      const result = await this.send(
        'GET',
        `${path}?startAt=${all.length}&maxResults=100`,
        z.unknown().transform((raw, ctx) => {
          const rows = shape.safeParse(raw);
          const info = pageShape.safeParse(raw);
          if (rows.success && info.success) return { rows: rows.data, ...info.data };
          ctx.addIssue({ code: 'custom', message: 'not a page' });
          return z.NEVER;
        }),
        { kind: 'read' }
      );
      if (!result.ok) return result;
      const { rows, total, isLast } = result.value;
      all.push(...rows);
      if (isLast === true || rows.length === 0 || (total !== undefined && all.length >= total)) {
        return total !== undefined && all.length < total ? this.cut() : { ok: true, value: all };
      }
    }
    return this.cut();
  }

  private cut(): JiraFailure {
    return {
      ok: false,
      kind: 'refused',
      status: null,
      retryAfterMs: null,
      message: 'Jira returned an incomplete list.',
    };
  }

  /** The account the sink signs in as. An expired token fails here, where some reads would not. */
  async myself(): Promise<JiraResult<string>> {
    return this.send(
      'GET',
      '/rest/api/3/myself',
      z.object({ accountId: z.string().min(1) }).transform(({ accountId }) => accountId),
      { kind: 'read' }
    );
  }

  /** The create-screen fields of an issue type, or null when the project has no such type. */
  async createFields(
    projectKey: string,
    issueType: string
  ): Promise<JiraResult<{ id: string; fields: readonly JiraFieldMetadata[] } | null>> {
    const base = `/rest/api/3/issue/createmeta/${encodeURIComponent(projectKey)}/issuetypes`;
    const type = z.object({ id: z.string().regex(/^[0-9]{1,20}$/), name: z.string() });
    const types = await this.pages(
      base,
      z.union([
        z.object({ issueTypes: z.array(type) }).transform((page) => page.issueTypes),
        z.object({ values: z.array(type) }).transform((page) => page.values),
      ])
    );
    if (!types.ok) return types;
    const found = types.value.find(({ name }) => name === issueType);
    if (found === undefined) return { ok: true, value: null };
    const fields = await this.pages(
      `${base}/${found.id}`,
      z.union([
        z.object({ fields: z.array(jiraFieldMetadataSchema) }).transform((page) => page.fields),
        z.object({ values: z.array(jiraFieldMetadataSchema) }).transform((page) => page.values),
      ])
    );
    return fields.ok ? { ok: true, value: { id: found.id, fields: fields.value } } : fields;
  }

  /** Every issue with a marker label. Jira's search index can be behind by seconds or minutes. */
  async byMarker(marker: string): Promise<JiraResult<readonly JiraIssue[]>> {
    if (!MARKER.test(marker)) throw new Error('Expected a ticket marker.');
    const found: JiraIssue[] = [];
    let nextPageToken: string | undefined;
    for (let page = 0; page < MAX_PAGES; page += 1) {
      const result = await this.send(
        'POST',
        '/rest/api/3/search/jql',
        z.object({
          issues: z.array(issueShape),
          nextPageToken: z.string().nullish(),
          isLast: z.boolean().optional(),
        }),
        {
          kind: 'read',
          body: {
            jql: `labels = "${marker}"`,
            fields: FULL_FIELDS,
            maxResults: 50,
            ...(nextPageToken === undefined ? {} : { nextPageToken }),
          },
        }
      );
      if (!result.ok) return result;
      found.push(...result.value.issues.filter((issue) => issue.labels.includes(marker)));
      if (result.value.isLast === true || !result.value.nextPageToken) {
        return { ok: true, value: found };
      }
      nextPageToken = result.value.nextPageToken;
    }
    return this.cut();
  }

  /** Up to JIRA_BULK_ISSUES issues. One Jira does not show to this account is left out. */
  async issues(
    refs: readonly string[],
    fieldIds: readonly string[]
  ): Promise<JiraResult<readonly JiraIssue[]>> {
    refs.forEach((ref) => this.issuePath(ref));
    return this.send(
      'POST',
      '/rest/api/3/issue/bulkfetch',
      z.object({ issues: z.array(issueShape) }).transform((page) => page.issues),
      { kind: 'read', body: { issueIdsOrKeys: refs, fields: [...READ_FIELDS, ...fieldIds] } }
    );
  }

  async issue(ref: string, fieldIds: readonly string[]): Promise<JiraResult<JiraIssue>> {
    const fields = encodeURIComponent([...FULL_FIELDS, ...fieldIds].join(','));
    return this.send('GET', this.issuePath(ref, `?fields=${fields}`), issueShape, {
      kind: 'read',
    });
  }

  /** Every change to an issue, oldest first. */
  async history(ref: string): Promise<JiraResult<readonly JiraChange[]>> {
    const result = await this.pages(
      this.issuePath(ref, '/changelog'),
      z
        .object({
          values: z.array(
            z.object({
              author: account,
              created: z.coerce.date(),
              items: z.array(z.object({ fieldId: z.string().optional(), field: z.string() })),
            })
          ),
        })
        .transform(({ values }) => values),
      HISTORY_MAX_PAGES
    );
    if (!result.ok) return result;
    const changes = result.value.flatMap(({ author, created, items }) =>
      items.map((item): JiraChange => ({
        field: item.fieldId ?? item.field,
        by: author?.accountId ?? null,
        at: created,
      }))
    );
    return { ok: true, value: changes.sort((a, b) => a.at.getTime() - b.at.getTime()) };
  }

  async create(
    fields: Readonly<Record<string, unknown>>
  ): Promise<JiraResult<{ readonly id: string; readonly key: string }>> {
    return this.send('POST', '/rest/api/3/issue', issueShape.in.pick({ id: true, key: true }), {
      kind: 'once',
      body: { fields },
    });
  }

  async setFields(
    ref: string,
    fields: Readonly<Record<string, unknown>>
  ): Promise<JiraResult<unknown>> {
    return this.send('PUT', this.issuePath(ref), z.unknown(), {
      kind: 'repeatable',
      body: { fields },
    });
  }

  async transitions(ref: string): Promise<JiraResult<readonly JiraTransition[]>> {
    return this.send(
      'GET',
      this.issuePath(ref, '/transitions'),
      z
        .object({
          transitions: z.array(z.object({ id: z.string(), name: z.string(), to: statusShape })),
        })
        .transform(({ transitions }) =>
          transitions.map(({ id, name, to }) => ({
            id,
            name,
            to: to.name,
            done: to.statusCategory.key === 'done',
          }))
        ),
      { kind: 'read' }
    );
  }

  async transition(ref: string, transitionId: string): Promise<JiraResult<unknown>> {
    return this.send('POST', this.issuePath(ref, '/transitions'), z.unknown(), {
      kind: 'once',
      body: { transition: { id: transitionId } },
    });
  }

  /** The newest comments, with who wrote each. */
  async comments(
    ref: string
  ): Promise<JiraResult<readonly { readonly by: string | null; readonly body: unknown }[]>> {
    return this.send(
      'GET',
      this.issuePath(ref, '/comment?orderBy=-created&maxResults=100'),
      z
        .object({ comments: z.array(z.object({ author: account, body: z.unknown() })) })
        .transform(({ comments }) =>
          comments.map(({ author, body }) => ({ by: author?.accountId ?? null, body }))
        ),
      { kind: 'read' }
    );
  }

  async comment(ref: string, body: AdfDocument): Promise<JiraResult<unknown>> {
    return this.send('POST', this.issuePath(ref, '/comment'), z.unknown(), {
      kind: 'once',
      body: { body },
    });
  }

  async attach(ref: string, filename: string, csv: string): Promise<JiraResult<unknown>> {
    if (!/^[A-Za-z0-9._-]{1,120}$/.test(filename)) throw new Error('Expected a plain file name.');
    const boundary = `----panoptes-${randomBytes(12).toString('hex')}`;
    return this.send('POST', this.issuePath(ref, '/attachments'), z.unknown(), {
      kind: 'once',
      multipart: {
        type: `multipart/form-data; boundary=${boundary}`,
        bytes: Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\n` +
            `Content-Type: text/csv; charset=utf-8\r\n\r\n${csv}\r\n--${boundary}--\r\n`,
          'utf8'
        ),
      },
    });
  }
}
