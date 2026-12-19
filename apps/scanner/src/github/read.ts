// The scanner's one way to read GitHub's REST API for repository discovery: GET only, with the
// token read from the scanner's token file (when held), never following a redirect (a 3xx is an
// error, so the token only ever goes to the API host it was given for). Nothing in this module or
// its callers can write to GitHub: the method is fixed here.
//
// Rate limits, as GitHub documents them (docs.github.com, "Rate limits for the REST API"): a 403
// or 429 with x-ratelimit-remaining 0 means the limit is used up until x-ratelimit-reset. Such an
// answer is not run, class rate_limited, and the caller stops asking.

export type Fetch = typeof fetch;
export const GITHUB_API_VERSION = '2022-11-28';

export class BodyTooLarge extends Error {
  constructor(maxBytes: number) {
    super(`GitHub answered with a body larger than ${maxBytes} bytes`);
    this.name = 'BodyTooLarge';
  }
}

/**
 * Reads `response`'s body as JSON up to `maxBytes`: refused at once when Content-Length says more,
 * and cancelled as soon as bytes read pass the limit.
 */
async function readJsonWithin(response: Response, maxBytes: number): Promise<unknown> {
  const stated = Number(response.headers.get('content-length') ?? Number.NaN);
  if (Number.isFinite(stated) && stated > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw new BodyTooLarge(maxBytes);
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  if (response.body !== null) {
    const reader: ReadableStreamDefaultReader<Uint8Array> = response.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new BodyTooLarge(maxBytes);
      }
      chunks.push(value);
    }
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
}

export interface GithubReader {
  apiUrl: string;
  /** The scanner's read-only token; absent, the API is read anonymously. */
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

/** How much of a 403's body is read for GitHub's message (it is a short JSON object). */
const REFUSAL_BYTES = 16 * 1024;

/**
 * What a 403 means, from GitHub's own message: "Resource not accessible by integration" or
 * "... by personal access token" is a token whose permissions do not reach the resource; a message
 * naming a secondary rate limit is a rate limit; anything else stays http_error.
 */
async function refusalClass(response: Response): Promise<GithubClass> {
  try {
    const value = await readJsonWithin(response, REFUSAL_BYTES);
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
      value: await readJsonWithin(response, maxBytes),
      link: response.headers.get('link'),
    };
  } catch (error) {
    if (signal.aborted) throw error;
    return { ok: false, class: error instanceof BodyTooLarge ? 'too_large' : 'malformed' };
  }
}

/** The `next` page of a Link header, as a path on the reader's API, or undefined. */
export function nextPath(link: string | null, apiUrl: string): string | undefined {
  const base = apiUrl.replace(/\/+$/, '');
  for (const part of (link ?? '').split(',')) {
    const match = /<([^>]+)>;\s*rel="next"/.exec(part);
    if (match?.[1] !== undefined && match[1].startsWith(`${base}/`)) {
      const next = match[1].slice(base.length);
      if (!next.startsWith('/') || next.includes('..')) continue;
      return next;
    }
  }
  return undefined;
}
