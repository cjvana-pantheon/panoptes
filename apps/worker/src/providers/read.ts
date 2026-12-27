// This is the complete set of managed activity endpoints. Credentials never leave
// their respective origin. Paging links supplied by a service are not followed.
import { isIP } from 'node:net';
import type { ProviderError } from '@panoptes/core';
import { z } from 'zod';
import type { RemoteFeed } from './settings.js';

const ORIGINS: Partial<Record<RemoteFeed['provider'], string>> = {
  github: 'https://api.github.com',
  netlify: 'https://api.netlify.com',
  stripe: 'https://api.stripe.com',
  cloudflare: 'https://api.cloudflare.com',
  supabase: 'https://api.supabase.com',
  vercel: 'https://api.vercel.com',
};
const MAX_BYTES = 4 * 1024 * 1024;
const MAX_ERROR_BYTES = 64 * 1024;
const MAX_REQUESTS = 12;
const TIMEOUT_MS = 8_000;
const MINUTE = 60_000;

export class ReadError extends Error {
  constructor(
    readonly kind: ProviderError,
    readonly retryMs = 0,
    /** The HTTP status, where `kind` covers several. */
    readonly status?: number
  ) {
    super(kind);
  }
}

export async function readBoundedText(response: Response, limit = MAX_BYTES): Promise<string> {
  if (Number(response.headers.get('content-length')) > limit) {
    await response.body?.cancel().catch(() => undefined);
    throw new ReadError('too_large');
  }
  if (!response.body) throw new ReadError('malformed');
  const stream: ReadableStreamDefaultReader<Uint8Array> = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let size = 0;
  let input = '';
  try {
    while (true) {
      const chunk = await stream.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > limit) throw new ReadError('too_large');
      input += decoder.decode(chunk.value, { stream: true });
    }
    return input + decoder.decode();
  } finally {
    await stream.cancel().catch(() => undefined);
    stream.releaseLock();
  }
}

async function readBody(response: Response): Promise<unknown> {
  const text = await readBoundedText(response, MAX_BYTES);
  return JSON.parse(text) as unknown;
}

export function responseError(response: Response, now: Date): ReadError {
  const status = response.status;
  const limited =
    status === 429 ||
    (status === 403 &&
      (response.headers.get('x-ratelimit-remaining') === '0' ||
        response.headers.has('retry-after')));
  if (limited) {
    const after = response.headers.get('retry-after');
    const reset = Number(response.headers.get('x-ratelimit-reset')) * 1000 - now.getTime();
    const wait =
      after === null
        ? reset
        : /^\d+$/.test(after)
          ? Number(after) * 1000
          : Date.parse(after) - now.getTime();
    return new ReadError(
      'rate_limited',
      Number.isFinite(wait) && wait > 0 ? Math.min(wait, 86_400_000) : 900_000
    );
  }
  if (status === 401 || status === 403) return new ReadError('not_permitted');
  if (status === 402) return new ReadError('plan_required');
  if (status === 404) return new ReadError('not_found');
  return new ReadError('http_error', 0, status);
}

/**
 * Validates that a provider origin URL is a strict public HTTPS origin without credentials,
 * path, query string, fragment, IP literal, or local/internal hostname.
 */
export function validateHttpsOrigin(
  raw: string,
  allowedHostSuffixes?: readonly string[]
): string | null {
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed.length > 260 || trimmed.includes('\0') || trimmed.includes('#')) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  if (
    url.protocol !== 'https:' ||
    (url.port !== '' && url.port !== '443') ||
    url.username !== '' ||
    url.password !== '' ||
    url.search !== '' ||
    url.hash !== '' ||
    (url.pathname !== '/' && url.pathname !== '')
  ) {
    return null;
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (
    bare === '' ||
    isIP(bare) !== 0 ||
    !bare.includes('.') ||
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal') ||
    bare.endsWith('.lan')
  ) {
    return null;
  }
  if (allowedHostSuffixes !== undefined && allowedHostSuffixes.length > 0) {
    const matches = allowedHostSuffixes.some((suffix) =>
      suffix.startsWith('.')
        ? bare.endsWith(suffix) && bare.length > suffix.length
        : bare === suffix
    );
    if (!matches) return null;
  }
  return url.origin;
}

export interface CollectionWindow {
  readonly from: Date;
  readonly until: Date;
  readonly empty: boolean;
}

/**
 * Computes the standard Panoptes collection window: 1h initial lookback (ending 2 min before now),
 * 10 min overlap on subsequent cycles, capped at 6h per cycle.
 */
export function collectionWindow(
  now: Date,
  cursor: Date | null,
  createdAt: Date
): CollectionWindow {
  const end = Math.floor(now.getTime() / MINUTE) * MINUTE - 2 * MINUTE;
  const start =
    cursor?.getTime() ?? Math.floor(createdAt.getTime() / MINUTE) * MINUTE - 62 * MINUTE;
  if (end === start && cursor !== null) {
    return { from: cursor, until: cursor, empty: true };
  }
  if (end <= start) throw new ReadError('malformed');
  const from = cursor === null ? start : start - 10 * MINUTE;
  const to = Math.min(end, start + 360 * MINUTE);
  return { from: new Date(from), until: new Date(to), empty: false };
}

export interface ProviderRequestInit {
  readonly method?: 'GET' | 'POST';
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
}

export interface ProviderHttpClient {
  requestJson<S extends z.ZodType>(
    url: string | URL,
    init: ProviderRequestInit,
    schema: S
  ): Promise<z.output<S>>;
  requestText(url: string | URL, init: ProviderRequestInit): Promise<string>;
}

/**
 * Bounded HTTPS client for read-only provider collectors. Enforces an explicit allowed-origins
 * set, `redirect: 'manual'`, 8s per-cycle timeout, 12-request budget, and 4 MiB response cap.
 */
export function createProviderHttpClient(options: {
  readonly allowedOrigins: readonly string[];
  readonly now: Date;
  readonly fetcher: typeof fetch;
  readonly signal?: AbortSignal;
  readonly maxRequests?: number;
  readonly timeoutMs?: number;
  /** Reads the body of a 403, which is otherwise dropped, to tell one cause from another. */
  readonly explain?: (body: string) => ReadError | null;
}): ProviderHttpClient {
  const allowed = new Set(options.allowedOrigins);
  const timeout = AbortSignal.timeout(options.timeoutMs ?? TIMEOUT_MS);
  const deadline = options.signal ? AbortSignal.any([timeout, options.signal]) : timeout;
  let remaining = options.maxRequests ?? MAX_REQUESTS;

  async function send(rawUrl: string | URL, init: ProviderRequestInit): Promise<Response> {
    if (remaining-- <= 0) throw new ReadError('window_full');
    let url: URL;
    try {
      url = rawUrl instanceof URL ? rawUrl : new URL(rawUrl);
    } catch {
      throw new ReadError('invalid_setting');
    }
    if (url.protocol !== 'https:' || !allowed.has(url.origin)) {
      throw new ReadError('invalid_setting');
    }
    if (url.pathname.includes('..')) throw new ReadError('invalid_setting');
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'User-Agent': 'panoptes-worker/1',
      ...init.headers,
    };
    let response: Response;
    try {
      deadline.throwIfAborted();
      response = await options.fetcher(url, {
        method: init.method ?? 'GET',
        headers,
        ...(init.body !== undefined ? { body: init.body } : {}),
        redirect: 'manual',
        signal: deadline,
      });
    } catch {
      throw new ReadError('unreachable');
    }
    if (response.status !== 200) {
      const failure = responseError(response, options.now);
      if (options.explain && response.status === 403 && failure.kind === 'not_permitted') {
        const body = await readBoundedText(response, MAX_ERROR_BYTES).catch(() => null);
        throw (body === null ? null : options.explain(body)) ?? failure;
      }
      await response.body?.cancel().catch(() => undefined);
      throw failure;
    }
    return response;
  }

  return {
    async requestJson<S extends z.ZodType>(
      rawUrl: string | URL,
      init: ProviderRequestInit,
      schema: S
    ): Promise<z.output<S>> {
      const response = await send(rawUrl, init);
      try {
        const raw = await readBody(response);
        return schema.parse(raw);
      } catch (error) {
        if (deadline.aborted) throw new ReadError('unreachable');
        throw error instanceof ReadError ? error : new ReadError('malformed');
      }
    },
    async requestText(rawUrl: string | URL, init: ProviderRequestInit): Promise<string> {
      const response = await send(rawUrl, init);
      try {
        return await readBoundedText(response, MAX_BYTES);
      } catch (error) {
        if (deadline.aborted) throw new ReadError('unreachable');
        throw error instanceof ReadError ? error : new ReadError('malformed');
      }
    },
  };
}

export type Read = <S extends z.ZodType>(
  path: string,
  params: URLSearchParams,
  schema: S
) => Promise<z.output<S>>;

export function reader(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Read {
  const origin = feed.origin ?? ORIGINS[feed.provider];
  const timeout = AbortSignal.timeout(TIMEOUT_MS);
  const deadline = signal ? AbortSignal.any([timeout, signal]) : timeout;
  let remaining = MAX_REQUESTS;
  return async (path, params, schema) => {
    if (!origin) throw new ReadError('invalid_setting');
    if (remaining-- <= 0) throw new ReadError('window_full');
    if (!/^\/[A-Za-z0-9./_:%-]+$/.test(path) || path.includes('..') || path.includes('//'))
      throw new ReadError('invalid_setting');
    const url = new URL(path, origin);
    url.search = params.toString();
    if (url.origin !== origin) throw new ReadError('invalid_setting');
    const headers: Record<string, string> = {
      Authorization: 'Bearer ' + feed.credential,
      Accept: 'application/json',
      'User-Agent': 'panoptes/1',
    };
    if (feed.provider === 'github') {
      headers.Accept = 'application/vnd.github+json';
      headers['X-GitHub-Api-Version'] = '2026-03-10';
    } else if (feed.provider === 'gitlab') {
      delete headers.Authorization;
      headers['PRIVATE-TOKEN'] = feed.credential;
    } else if (feed.provider === 'okta' && !feed.credential.startsWith('Bearer ')) {
      headers.Authorization = 'SSWS ' + feed.credential;
    }
    let response: Response;
    try {
      deadline.throwIfAborted();
      response = await fetcher(url, {
        method: 'GET',
        headers,
        redirect: 'manual',
        signal: deadline,
      });
    } catch {
      throw new ReadError('unreachable');
    }
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => undefined);
      throw responseError(response, now);
    }
    try {
      const raw = await readBody(response);
      return schema.parse(raw);
    } catch (error) {
      if (deadline.aborted) throw new ReadError('unreachable');
      throw error instanceof ReadError ? error : new ReadError('malformed');
    }
  };
}
