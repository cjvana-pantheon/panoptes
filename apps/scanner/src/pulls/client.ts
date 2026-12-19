// Read-only GitHub REST API client for pull request scanning: GET only, with the scanner's
// token read on demand (when present), never following a redirect (a 3xx is an error, so the token
// only ever goes to the API host it was configured for). Nothing in this module or its callers can
// write to GitHub: the method is fixed here, and pulls/get-only.test.ts enforces it.

export type Fetch = typeof fetch;

export const GITHUB_API_VERSION = '2022-11-28';

export interface GithubReader {
  apiUrl: string;
  /** The scanner's read-only token, read on demand; absent reads anonymously. */
  token?: () => Promise<string | undefined>;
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

export type GithubAnswer =
  { ok: true; value: unknown; link: string | null } | { ok: false; class: GithubClass };

const TIMEOUT_MS = 30_000;
const REFUSAL_BYTES = 16 * 1024;

class BodyTooLarge extends Error {}

async function readJsonWithin(response: Response, maxBytes: number): Promise<unknown> {
  const declared = Number(response.headers.get('content-length') ?? '');
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw new BodyTooLarge();
  }
  if (response.body === null) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) throw new BodyTooLarge();
    return JSON.parse(text) as unknown;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const result: { done: boolean; value?: unknown } = await reader.read();
      if (result.done) break;
      if (!(result.value instanceof Uint8Array)) continue;
      total += result.value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new BodyTooLarge();
      }
      chunks.push(result.value);
    }
  } finally {
    reader.releaseLock();
  }
  const text = Buffer.concat(chunks, total).toString('utf8');
  return JSON.parse(text) as unknown;
}

/**
 * Classifies a 403 answer from GitHub's JSON message: permission errors vs secondary rate limits.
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

/**
 * One GET of `apiPath` (starting with `/`, query included) on the API, as JSON within `maxBytes`,
 * or the class of why it was not read. The job's own abort is thrown.
 */
export async function githubGet(
  reader: GithubReader,
  apiPath: string,
  maxBytes: number,
  signal: AbortSignal
): Promise<GithubAnswer> {
  if (!apiPath.startsWith('/') || apiPath.includes('..')) {
    throw new Error('a GitHub path starts with a slash and never climbs');
  }
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': GITHUB_API_VERSION,
    'User-Agent': 'panoptes',
  };
  const token = await reader.token?.();
  if (token !== undefined && token !== '') headers.Authorization = `Bearer ${token}`;
  let response: Response;
  try {
    response = await reader.fetch(`${reader.apiUrl.replace(/\/+$/, '')}${apiPath}`, {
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
