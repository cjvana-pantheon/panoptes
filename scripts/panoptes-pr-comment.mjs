#!/usr/bin/env node
// Zero-dependency idempotent sticky PR comment upsert helper for Panoptes GitHub Action.
// Uses the GitHub REST API with strict secret redaction and fail-open error handling so
// missing `pull-requests: write` permissions NEVER mask the actual security gate verdict.

import { readFileSync } from 'node:fs';
import { isCommand } from './entrypoint.mjs';
import { PR_GATE_STICKY_MARKER, redactPrGateSecrets } from './panoptes-pr-gate.mjs';

export const MAX_GITHUB_COMMENT_CHARS = 65_000;
const REPO_SLUG_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const POSITIVE_INT_RE = /^[1-9][0-9]{0,9}$/;

function sanitizeWarningDetail(raw) {
  const redacted = redactPrGateSecrets(String(raw ?? ''))
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return redacted.length > 220 ? `${redacted.slice(0, 217)}...` : redacted;
}

function validateApiBase(rawApiUrl) {
  const value = String(rawApiUrl || 'https://api.github.com').trim();
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error('Invalid GitHub API URL.');
  }
  const isLoopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (
    (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new Error('Refusing non-HTTPS GitHub API URL.');
  }
  return parsed.toString().replace(/\/+$/, '');
}

export function prepareStickyCommentBody(rawBody) {
  const scrubbed = redactPrGateSecrets(String(rawBody ?? ''));
  let body = scrubbed.startsWith(PR_GATE_STICKY_MARKER)
    ? scrubbed
    : `${PR_GATE_STICKY_MARKER}\n\n${scrubbed}`;
  if (body.length > MAX_GITHUB_COMMENT_CHARS) {
    const suffix =
      '\n\n_Report truncated to fit GitHub PR comment limits. Inspect the SARIF 2.1.0 artifact for complete findings._\n';
    body = `${body.slice(0, MAX_GITHUB_COMMENT_CHARS - suffix.length).trimEnd()}${suffix}`;
  }
  return body;
}

function parseNextLinkHeader(linkHeader, expectedOrigin) {
  if (typeof linkHeader !== 'string' || !linkHeader.trim()) return null;
  for (const part of linkHeader.split(',')) {
    const match = /<([^>]+)>;\s*rel="next"/.exec(part.trim());
    if (!match || !match[1]) continue;
    try {
      const nextUrl = new URL(match[1]);
      if (nextUrl.origin === expectedOrigin) {
        return nextUrl.toString();
      }
    } catch {
      return null;
    }
  }
  return null;
}

export function parsePrCommentArgs(argv = []) {
  const options = {
    bodyFile: '',
    repo: '',
    prNumber: '',
    apiUrl: '',
  };

  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${flag}`);
      i += 1;
      return argv[i];
    };
    switch (flag) {
      case '--body-file':
        options.bodyFile = next();
        break;
      case '--repo':
        options.repo = next();
        break;
      case '--pr-number':
        options.prNumber = next();
        break;
      case '--api-url':
        options.apiUrl = next();
        break;
      default:
        throw new Error(`Unknown option: ${flag}`);
    }
  }
  return options;
}

/**
 * Posts or updates the single sticky `<!-- panoptes-pr-gate -->` comment on a pull request.
 * Never throws on permission or network errors when invoked via runPrCommentCli (fail-open).
 */
export async function upsertStickyPrComment(options, deps = {}) {
  const fetchImpl = deps.fetch ?? fetch;
  const token = String(options.token ?? '').trim();
  if (!token) {
    return {
      ok: false,
      action: 'skipped',
      warning: 'Missing GITHUB_TOKEN; skipping PR comment.',
    };
  }

  const repo = String(options.repo ?? '').trim();
  if (!REPO_SLUG_RE.test(repo)) {
    return {
      ok: false,
      action: 'skipped',
      warning: 'Invalid repository slug; skipping PR comment.',
    };
  }

  const prStr = String(options.prNumber ?? '').trim();
  if (!POSITIVE_INT_RE.test(prStr)) {
    return {
      ok: false,
      action: 'skipped',
      warning: 'Missing or invalid pull request number; skipping PR comment.',
    };
  }

  let apiBase;
  try {
    apiBase = validateApiBase(options.apiUrl);
  } catch (error) {
    return {
      ok: false,
      action: 'skipped',
      warning: sanitizeWarningDetail(error instanceof Error ? error.message : 'Invalid API URL'),
    };
  }

  const body = prepareStickyCommentBody(options.body);
  const [owner, name] = repo.split('/');
  const encodedRepo = `${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
    'User-Agent': 'panoptes-pr-security-gate',
    'X-GitHub-Api-Version': '2022-11-28',
  };

  try {
    const apiOrigin = new URL(apiBase).origin;
    let existingCommentId = null;
    let listUrl = `${apiBase}/repos/${encodedRepo}/issues/${prStr}/comments?per_page=100`;

    for (let page = 0; page < 10 && listUrl; page += 1) {
      const listRes = await fetchImpl(listUrl, {
        method: 'GET',
        redirect: 'error',
        signal: globalThis.AbortSignal.timeout(15_000),
        headers,
      });
      if (!listRes.ok) {
        return {
          ok: false,
          action: 'skipped',
          status: listRes.status,
          warning: `GitHub API returned HTTP ${listRes.status} when listing PR comments (verify pull-requests: write permission).`,
        };
      }
      const comments = await listRes.json();
      if (Array.isArray(comments)) {
        for (const item of comments) {
          if (
            item &&
            typeof item === 'object' &&
            typeof item.id === 'number' &&
            Number.isSafeInteger(item.id) &&
            item.id > 0 &&
            typeof item.body === 'string' &&
            item.body.includes(PR_GATE_STICKY_MARKER)
          ) {
            existingCommentId = item.id;
            break;
          }
        }
      }
      if (existingCommentId !== null) break;
      listUrl = parseNextLinkHeader(listRes.headers?.get?.('link') ?? null, apiOrigin);
    }

    if (existingCommentId !== null) {
      const patchRes = await fetchImpl(
        `${apiBase}/repos/${encodedRepo}/issues/comments/${existingCommentId}`,
        {
          method: 'PATCH',
          redirect: 'error',
          signal: globalThis.AbortSignal.timeout(15_000),
          headers,
          body: JSON.stringify({ body }),
        }
      );
      if (!patchRes.ok) {
        return {
          ok: false,
          action: 'skipped',
          status: patchRes.status,
          warning: `GitHub API returned HTTP ${patchRes.status} when updating sticky PR comment (verify pull-requests: write permission).`,
        };
      }
      return {
        ok: true,
        action: 'updated',
        commentId: existingCommentId,
      };
    }

    const postRes = await fetchImpl(`${apiBase}/repos/${encodedRepo}/issues/${prStr}/comments`, {
      method: 'POST',
      redirect: 'error',
      signal: globalThis.AbortSignal.timeout(15_000),
      headers,
      body: JSON.stringify({ body }),
    });
    if (!postRes.ok) {
      return {
        ok: false,
        action: 'skipped',
        status: postRes.status,
        warning: `GitHub API returned HTTP ${postRes.status} when posting PR comment (verify pull-requests: write permission).`,
      };
    }
    let createdId = null;
    try {
      const created = await postRes.json();
      if (
        created &&
        typeof created === 'object' &&
        typeof created.id === 'number' &&
        Number.isSafeInteger(created.id) &&
        created.id > 0
      ) {
        createdId = created.id;
      }
    } catch {
      // Ignore optional response parse errors after HTTP 201.
    }
    return {
      ok: true,
      action: 'created',
      ...(createdId !== null ? { commentId: createdId } : {}),
    };
  } catch (error) {
    return {
      ok: false,
      action: 'skipped',
      warning: `PR comment request failed: ${sanitizeWarningDetail(error instanceof Error ? error.message : 'network error')}`,
    };
  }
}

/**
 * CLI runner that ALWAYS fails open (exit 0 with ::warning::) when PR commenting cannot complete,
 * so missing pull-requests: write permissions never mask the actual security gate verdict.
 */
export async function runPrCommentCli(argv = process.argv.slice(2), io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const env = io.env ?? process.env;
  const fetchImpl = io.fetch ?? fetch;

  try {
    const parsed = parsePrCommentArgs(argv);
    const bodyFile = parsed.bodyFile.trim();
    if (!bodyFile) {
      stdout.write('::warning::Panoptes PR comment skipped: --body-file was not provided.\n');
      return 0;
    }
    const rawBody = readFileSync(bodyFile, 'utf8');
    const result = await upsertStickyPrComment(
      {
        token: env.GITHUB_TOKEN || '',
        repo: parsed.repo || env.GITHUB_REPOSITORY || '',
        prNumber: parsed.prNumber || env.PANOPTES_PR_NUMBER || '',
        apiUrl: parsed.apiUrl || env.GITHUB_API_URL || 'https://api.github.com',
        body: rawBody,
      },
      { fetch: fetchImpl }
    );
    if (!result.ok) {
      stdout.write(
        `::warning::Panoptes could not post or update PR comment (${sanitizeWarningDetail(result.warning || 'unknown error')}). Gate verdict is unaffected.\n`
      );
      return 0;
    }
    stdout.write(
      `Panoptes PR security gate comment ${result.action}${result.commentId ? ` (#${result.commentId})` : ''}.\n`
    );
    return 0;
  } catch (error) {
    stdout.write(
      `::warning::Panoptes PR comment failed open (${sanitizeWarningDetail(error instanceof Error ? error.message : 'unexpected error')}). Gate verdict is unaffected.\n`
    );
    return 0;
  }
}

if (isCommand(import.meta)) {
  process.exitCode = await runPrCommentCli(process.argv.slice(2));
}
