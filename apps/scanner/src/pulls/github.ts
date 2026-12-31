// What the pull request scan reads from GitHub's REST API, every call through githubGet (GET only,
// redirects refused):
//   GET /repos/{owner}/{repo}/pulls?state=open&sort=created&direction=desc&per_page=100
//                                                                     the open pull requests
//   GET /repos/{owner}/{repo}/pulls/{number}/files?per_page=100       what one changes (up to 3000)
//   GET /repos/{owner}/{repo}/git/blobs/{sha}                         one changed file's content
//   GET /repos/{owner}/{repo}/contents/{path}?ref={sha}               one base-commit file's content
//   GET /repos/{owner}/{repo}/pulls/{number}/comments, .../reviews and
//   GET /repos/{owner}/{repo}/issues/{number}/comments                one reviewer's comments
// Everything read is outside text: titles, refs, paths, patches, contents and comments. None of it
// is executed: contents become plain files the scanners read as data.

import { z } from 'zod';
import { cutText } from '../close.js';
import {
  type GithubAnswer,
  type GithubClass,
  type GithubReader,
  githubGet,
  nextPath,
} from './client.js';

const LIST_MAX_BYTES = 16 * 1024 * 1024;
/** GitHub's own limit on a pull request's file list. */
export const PULL_FILES_MAX = 3_000;
const PAGES_MAX = 30;

export type NotRead = { ok: false; class: GithubClass };

function repoPath(slug: string): string {
  const [owner = '', name = ''] = slug.split('/');
  return `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
}

/** Every page of a list, up to `pages`, as one array; the first page that fails ends it. */
async function pagesOf(
  reader: GithubReader,
  first: string,
  pages: number,
  signal: AbortSignal
): Promise<{ ok: true; items: unknown[]; truncated: boolean } | NotRead> {
  const items: unknown[] = [];
  let next: string | undefined = first;
  for (let page = 0; next !== undefined; page += 1) {
    if (page >= pages) return { ok: true, items, truncated: true };
    const answer: GithubAnswer = await githubGet(reader, next, LIST_MAX_BYTES, signal);
    if (!answer.ok) return answer;
    const list = z.array(z.unknown()).safeParse(answer.value);
    if (!list.success) return { ok: false, class: 'malformed' };
    items.push(...list.data);
    next = nextPath(answer.link, reader.apiUrl);
  }
  return { ok: true, items, truncated: false };
}

export interface PullSummary {
  number: number;
  title: string;
  author: string | null;
  url: string | null;
  baseRef: string;
  baseSha: string | null;
  headRef: string;
  headSha: string;
  fromFork: boolean;
  draft: boolean;
  openedAt: Date | null;
  updatedAt: Date | null;
}

const pullSchema = z.object({
  number: z.int().positive(),
  title: z.string(),
  user: z.object({ login: z.string() }).nullish(),
  html_url: z.string().nullish(),
  draft: z.boolean().optional(),
  created_at: z.string().nullish(),
  updated_at: z.string().nullish(),
  head: z.object({
    ref: z.string().min(1),
    sha: z.string().regex(/^[0-9a-f]{7,64}$/),
    repo: z.object({ full_name: z.string() }).nullish(),
  }),
  base: z.object({
    ref: z.string().min(1),
    sha: z
      .string()
      .regex(/^[0-9a-f]{7,64}$/)
      .nullish(),
    repo: z.object({ full_name: z.string() }).nullish(),
  }),
});

function dateOf(text: string | null | undefined): Date | null {
  if (text === null || text === undefined) return null;
  const at = new Date(text);
  return Number.isNaN(at.getTime()) ? null : at;
}

/**
 * The open pull requests of `slug`, newest first (at most five pages of 100). `truncated` says that
 * older ones are open too and were not read.
 */
export async function listOpenPulls(
  reader: GithubReader,
  slug: string,
  signal: AbortSignal
): Promise<{ ok: true; pulls: PullSummary[]; truncated: boolean } | NotRead> {
  const read = await pagesOf(
    reader,
    `${repoPath(slug)}/pulls?state=open&sort=created&direction=desc&per_page=100`,
    5,
    signal
  );
  if (!read.ok) return read;
  const pulls: PullSummary[] = [];
  for (const raw of read.items) {
    const parsed = pullSchema.safeParse(raw);
    if (!parsed.success) continue;
    const pull = parsed.data;
    const headRepo = pull.head.repo?.full_name;
    const baseRepo = pull.base.repo?.full_name;
    pulls.push({
      number: pull.number,
      title: cutText(pull.title, 1_000),
      author: pull.user?.login === undefined ? null : cutText(pull.user.login, 200),
      url:
        pull.html_url === undefined || pull.html_url === null
          ? null
          : cutText(pull.html_url, 2_000),
      baseRef: cutText(pull.base.ref, 300),
      baseSha: pull.base.sha ?? null,
      headRef: cutText(pull.head.ref, 300),
      headSha: pull.head.sha,
      fromFork: headRepo === undefined || baseRepo === undefined || headRepo !== baseRepo,
      draft: pull.draft === true,
      openedAt: dateOf(pull.created_at),
      updatedAt: dateOf(pull.updated_at),
    });
  }
  return { ok: true, pulls, truncated: read.truncated };
}

export interface ChangedFile {
  path: string;
  previousPath: string | null;
  status: string;
  blobSha: string | null;
  /** The unified diff of the file; null when GitHub left it out (a large diff or a binary). */
  patch: string | null;
}

const fileSchema = z.object({
  filename: z.string(),
  previous_filename: z.string().nullish(),
  status: z.string(),
  sha: z.string().nullish(),
  patch: z.string().nullish(),
});

/** What pull request `number` changes, as GitHub lists it (at most 3,000 files). */
export async function pullFiles(
  reader: GithubReader,
  slug: string,
  number: number,
  signal: AbortSignal
): Promise<{ ok: true; files: ChangedFile[]; truncated: boolean } | NotRead> {
  const read = await pagesOf(
    reader,
    `${repoPath(slug)}/pulls/${String(number)}/files?per_page=100`,
    PAGES_MAX,
    signal
  );
  if (!read.ok) return read;
  const files: ChangedFile[] = [];
  for (const raw of read.items) {
    const parsed = fileSchema.safeParse(raw);
    if (!parsed.success) continue;
    files.push({
      path: parsed.data.filename,
      previousPath: parsed.data.previous_filename ?? null,
      status: parsed.data.status,
      blobSha: /^[0-9a-f]{40,64}$/.test(parsed.data.sha ?? '') ? (parsed.data.sha ?? null) : null,
      patch: parsed.data.patch ?? null,
    });
  }
  return { ok: true, files, truncated: read.truncated || files.length >= PULL_FILES_MAX };
}

const blobSchema = z.object({ content: z.string(), encoding: z.string(), size: z.int().min(0) });

/** One file's content by its blob id, at most `maxBytes` of it. */
export async function readBlob(
  reader: GithubReader,
  slug: string,
  sha: string,
  maxBytes: number,
  signal: AbortSignal
): Promise<{ ok: true; bytes: Buffer } | NotRead | { ok: false; class: 'too_large' }> {
  // base64 grows a file by a third, and the answer carries a little JSON beside it.
  const answer = await githubGet(
    reader,
    `${repoPath(slug)}/git/blobs/${encodeURIComponent(sha)}`,
    Math.ceil((maxBytes * 4) / 3) + 64 * 1024,
    signal
  );
  if (!answer.ok) return answer;
  const parsed = blobSchema.safeParse(answer.value);
  if (!parsed.success || parsed.data.encoding !== 'base64')
    return { ok: false, class: 'malformed' };
  if (parsed.data.size > maxBytes) return { ok: false, class: 'too_large' };
  return { ok: true, bytes: Buffer.from(parsed.data.content, 'base64') };
}

const contentFileSchema = z.object({
  type: z.literal('file'),
  size: z.int().min(0),
  encoding: z.string().optional(),
  content: z.string().optional(),
  sha: z
    .string()
    .regex(/^[0-9a-f]{40,64}$/)
    .optional(),
});

function encodeRepoFilePath(filePath: string): string | null {
  if (filePath.length === 0 || filePath.includes('\0') || !filePath.isWellFormed()) return null;
  const normalized = filePath.replaceAll('\\', '/');
  if (normalized.startsWith('/')) return null;
  const segments = normalized.split('/');
  if (segments.some((seg) => seg === '' || seg === '.' || seg === '..')) return null;
  return segments.map((seg) => encodeURIComponent(seg)).join('/');
}

/**
 * Reads one file's content at commit `ref` via GitHub's Contents API, falling back to `readBlob`
 * when GitHub omits inline content for files over 1 MB. Enforces `maxBytes` strictly.
 */
export async function readFileAtRef(
  reader: GithubReader,
  slug: string,
  filePath: string,
  ref: string,
  maxBytes: number,
  signal: AbortSignal
): Promise<{ ok: true; bytes: Buffer } | NotRead | { ok: false; class: 'too_large' }> {
  const encodedPath = encodeRepoFilePath(filePath);
  if (encodedPath === null || !/^[0-9a-f]{7,64}$/.test(ref)) {
    return { ok: false, class: 'malformed' };
  }
  const answer = await githubGet(
    reader,
    `${repoPath(slug)}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`,
    Math.ceil((maxBytes * 4) / 3) + 64 * 1024,
    signal
  );
  if (!answer.ok) return answer;
  const parsed = contentFileSchema.safeParse(answer.value);
  if (!parsed.success) return { ok: false, class: 'malformed' };
  if (parsed.data.size > maxBytes) return { ok: false, class: 'too_large' };
  if (parsed.data.encoding === 'base64' && parsed.data.content !== undefined) {
    return { ok: true, bytes: Buffer.from(parsed.data.content, 'base64') };
  }
  if (parsed.data.sha !== undefined) {
    return readBlob(reader, slug, parsed.data.sha, maxBytes, signal);
  }
  return { ok: false, class: 'malformed' };
}

export interface ReviewComment {
  kind: 'review' | 'review_comment' | 'comment';
  body: string;
  path: string | null;
  line: number | null;
  url: string | null;
  at: string | null;
}

const commentSchema = z.object({
  user: z.object({ login: z.string() }).nullish(),
  body: z.string().nullish(),
  path: z.string().nullish(),
  line: z.int().nullish(),
  html_url: z.string().nullish(),
  created_at: z.string().nullish(),
  submitted_at: z.string().nullish(),
});

/** What one reviewer (`login`) left on pull request `number`: reviews, line comments, comments. */
export async function reviewerComments(
  reader: GithubReader,
  slug: string,
  number: number,
  login: string,
  signal: AbortSignal
): Promise<{ ok: true; comments: ReviewComment[] } | NotRead> {
  const base = repoPath(slug);
  const sources = [
    ['review', `${base}/pulls/${String(number)}/reviews?per_page=100`],
    ['review_comment', `${base}/pulls/${String(number)}/comments?per_page=100`],
    ['comment', `${base}/issues/${String(number)}/comments?per_page=100`],
  ] as const;
  const comments: ReviewComment[] = [];
  for (const [kind, first] of sources) {
    const read = await pagesOf(reader, first, 3, signal);
    if (!read.ok) return read;
    for (const raw of read.items) {
      const parsed = commentSchema.safeParse(raw);
      if (!parsed.success || parsed.data.user?.login !== login) continue;
      const body = (parsed.data.body ?? '').trim();
      if (body === '') continue;
      const rawAt = parsed.data.submitted_at ?? parsed.data.created_at ?? null;
      comments.push({
        kind,
        body: cutText(body, 4_000),
        path:
          parsed.data.path === undefined || parsed.data.path === null
            ? null
            : cutText(parsed.data.path, 1_000),
        line: parsed.data.line ?? null,
        url:
          parsed.data.html_url === undefined || parsed.data.html_url === null
            ? null
            : cutText(parsed.data.html_url, 2_000),
        at: rawAt === null ? null : cutText(rawAt, 100),
      });
    }
  }
  return { ok: true, comments: comments.slice(0, 50) };
}
