// Read-only GitHub REST API client shared by scanner engines (GET only, redirects refused so the
// token only ever goes to the configured API host).

import { FeedTooLarge, type Fetch, readJsonWithin } from './intel/feeds.js';
import { GITHUB_API_VERSION } from './intel/github.js';

export interface GithubReader {
  apiUrl: string;
  /** Optional read-only GitHub token; absent, the API is read anonymously (60 requests/hour). */
  token?: string;
  fetch: Fetch;
  timeoutMs?: number;
}

export type GithubClass =
  | 'unreachable'
  | 'http_error'
  | 'too_large'
  | 'malformed'
  | 'not_found'
  | 'rate_limited'
  | 'not_permitted';

const REFUSAL_BYTES = 16 * 1024;

async function refusalClass(response: Response): Promise<GithubClass> {
  try {
    const value = await readJsonWithin(response, REFUSAL_BYTES, 'GitHub');
    const message =
      typeof value === 'object' && value !== null && 'message' in value
        ? String(value.message)
        : '';
    if (/^Resource not accessible by (?:integration|personal access token)\b/i.test(message))
      return 'not_permitted';
    if (/secondary rate limit/i.test(message)) return 'rate_limited';
  } catch {
    // Not GitHub's JSON, or too long: read as any other refusal.
  }
  return 'http_error';
}

export type GithubAnswer =
  { ok: true; value: unknown; link: string | null } | { ok: false; class: GithubClass };

const TIMEOUT_MS = 30_000;

/**
 * One GET of `path` (starting with `/`, query included) on the API, as JSON within `maxBytes`, or
 * the class of why it was not read. The job's own stop is thrown.
 */
export async function githubGet(
  reader: GithubReader,
  path: string,
  maxBytes: number,
  signal: AbortSignal
): Promise<GithubAnswer> {
  if (!path.startsWith('/') || path.includes('..')) {
    throw new Error('a GitHub path starts with a slash and never climbs');
  }
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': GITHUB_API_VERSION,
    'User-Agent': 'panoptes',
  };
  if (reader.token !== undefined) headers.Authorization = `Bearer ${reader.token}`;
  let response: Response;
  try {
    response = await reader.fetch(`${reader.apiUrl.replace(/\/+$/, '')}${path}`, {
      method: 'GET',
      headers,
      signal: AbortSignal.any([signal, AbortSignal.timeout(reader.timeoutMs ?? TIMEOUT_MS)]),
      redirect: 'manual',
    });
  } catch (error) {
    if (signal.aborted) throw error;
    return { ok: false, class: 'unreachable' };
  }
  if (response.status !== 200) {
    const spent = response.headers.get('x-ratelimit-remaining') === '0';
    if (response.status === 403 && !spent) {
      return { ok: false, class: await refusalClass(response) };
    }
    await response.body?.cancel().catch(() => undefined);
    if (response.status === 429 || (response.status === 403 && spent)) {
      return { ok: false, class: 'rate_limited' };
    }
    return { ok: false, class: response.status === 404 ? 'not_found' : 'http_error' };
  }
  try {
    return {
      ok: true,
      value: await readJsonWithin(response, maxBytes, 'GitHub'),
      link: response.headers.get('link'),
    };
  } catch (error) {
    if (signal.aborted) throw error;
    return { ok: false, class: error instanceof FeedTooLarge ? 'too_large' : 'malformed' };
  }
}

/** The `next` page of a Link header, as a path on the reader's API, or undefined. */
export function nextPath(link: string | null, apiUrl: string): string | undefined {
  const base = apiUrl.replace(/\/+$/, '');
  for (const part of (link ?? '').split(',')) {
    const match = /<([^>]+)>;\s*rel="next"/.exec(part);
    if (match?.[1] !== undefined && match[1].startsWith(`${base}/`)) {
      return match[1].slice(base.length);
    }
  }
  return undefined;
}
