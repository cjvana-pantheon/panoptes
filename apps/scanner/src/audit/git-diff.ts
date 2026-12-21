// Read-only git diff fetcher for PR diff reviews. Uses the same minimal git environment and
// bare-repository isolation as inventory/git.ts: no checkout, no submodules, no tags, literal
// pathspecs, bounded output, risk-prioritized classification before capping, batched blob reads
// and token redaction.
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import path from 'node:path';
import { branchSchema } from '@panoptes/capabilities';
import { classifyAuditFile, rankAuditUnits } from '@panoptes/core';
import {
  BRANCH_TOO_LARGE,
  GIT_TIMEOUT_MS,
  GitFailed,
  directoryBytes,
  gitEnvironment,
} from '../inventory/git.js';

const COMMIT_RE = /^[0-9a-f]{40,64}$/;
const EMPTY_TREE_SHA1 = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
const EMPTY_TREE_SHA256 = '6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321';
const MAX_DIFF_RAW_BYTES = 16 * 1024 * 1024;
const MAX_HEAD_FILE_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_HEAD_BYTES = 16 * 1024 * 1024;
const MAX_REVIEWABLE_FILES = 200;
const PATHSPEC_BATCH_SIZE = 100;
const STDERR_TAIL_KEEP = 64 * 1024;
const LF = 0x0a;

export interface ChangedDiffFile {
  readonly path: string;
  readonly status: 'A' | 'M' | 'R' | 'T';
  readonly oid: string;
  readonly bytes: number;
  readonly content: string;
}

export interface FetchedDiff {
  readonly baseCommit: string;
  readonly headCommit: string;
  readonly changedFiles: readonly ChangedDiffFile[];
  readonly unifiedDiff: string;
  readonly truncated?: boolean;
  readonly totalReviewableFiles?: number;
  readonly cleanup: () => Promise<void>;
}

/** Scrubs token material from git stderr BEFORE extracting and bounding the final line. */
function scrubStderr(stderr: string, token: string | undefined): string {
  let text = stderr;
  if (token !== undefined && token !== '') {
    text = text.replaceAll(token, '[redacted]');
    for (const sent of [`x-access-token:${token}`, token])
      text = text.replaceAll(Buffer.from(sent, 'utf8').toString('base64'), '[redacted]');
  }
  return text.replace(/authorization:\s*\S+(\s+\S+)?/gi, 'authorization: [redacted]');
}

/** The last non-empty line of git's stderr, scrubbed before truncation. */
function stderrLine(stderr: string, token: string | undefined): string {
  const scrubbed = scrubStderr(stderr, token);
  const line =
    scrubbed
      .split(/\r?\n/)
      .map((text) => text.trim())
      .filter((text) => text !== '')
      .at(-1) ?? '';
  return line.slice(0, 300);
}

function runGit(
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  options: { signal: AbortSignal; token?: string; what: string; maxBytes?: number }
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    if (options.signal.aborted) {
      reject(new GitFailed(`git ${options.what} could not run`));
      return;
    }
    const useProcessGroup = process.platform !== 'win32';
    const child = spawn('git', args, {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: useProcessGroup,
    });
    const killTree = () => {
      if (useProcessGroup && child.pid !== undefined) {
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch {
          // Process group already exited.
        }
      }
      child.kill('SIGKILL');
    };
    const chunks: Buffer[] = [];
    let size = 0;
    let stderr = '';
    let tooLarge = false;
    let settled = false;
    const timer = setTimeout(killTree, GIT_TIMEOUT_MS);
    timer.unref();
    const onAbort = () => {
      killTree();
    };
    options.signal.addEventListener('abort', onAbort, { once: true });
    const disarm = () => {
      clearTimeout(timer);
      options.signal.removeEventListener('abort', onAbort);
    };
    child.stdout.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (options.maxBytes !== undefined && size > options.maxBytes) {
        tooLarge = true;
        killTree();
        return;
      }
      chunks.push(chunk);
    });
    // Always drain stderr so >64 KiB on stderr can never deadlock git on a full pipe buffer.
    // Retain the tail window and scrub tokens before truncating so a token straddling 4 KiB
    // cannot leak raw.
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
      if (stderr.length > STDERR_TAIL_KEEP * 2) {
        stderr = scrubStderr(stderr, options.token).slice(-STDERR_TAIL_KEEP);
      }
    });
    child.on('error', () => {
      if (settled) return;
      settled = true;
      disarm();
      reject(new GitFailed(`git ${options.what} could not run`));
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      disarm();
      if (tooLarge) reject(new GitFailed(`git ${options.what} exceeded the size bound`));
      else if (code === 0) resolve(Buffer.concat(chunks));
      else {
        const detail = stderrLine(stderr, options.token);
        reject(
          new GitFailed(
            `git ${options.what} failed (exit ${code ?? 'signal'})${detail === '' ? '' : `: ${detail}`}`
          )
        );
      }
    });
  });
}

/**
 * Streams requested blob OIDs through a single `git cat-file --batch` invocation with strict
 * per-blob and total byte bounds.
 */
async function catFileBatch(
  dir: string,
  env: NodeJS.ProcessEnv,
  oids: readonly string[],
  options: { maxBlobBytes: number; maxTotalBytes: number; signal: AbortSignal; token?: string }
): Promise<Map<string, Buffer>> {
  const result = new Map<string, Buffer>();
  if (oids.length === 0) return result;

  const child = spawn('git', ['-C', dir, 'cat-file', '--batch'], {
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
    signal: options.signal,
    timeout: GIT_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  });
  let stderr = '';
  child.stderr.on('data', (chunk: Buffer) => {
    stderr += chunk.toString('utf8');
    if (stderr.length > STDERR_TAIL_KEEP * 2) {
      stderr = scrubStderr(stderr, options.token).slice(-STDERR_TAIL_KEEP);
    }
  });
  const closed = new Promise<number | null>((resolve, reject) => {
    child.on('error', () => reject(new GitFailed('git cat-file could not run')));
    child.on('close', (code) => resolve(code));
  });
  child.stdin.on('error', () => undefined);
  child.stdin.end(`${oids.join('\n')}\n`);

  let pending: Buffer = Buffer.alloc(0);
  let next = 0;
  let totalRead = 0;
  let header: { oid: string; size: number } | null = null;
  try {
    for await (const chunk of child.stdout) {
      if (!Buffer.isBuffer(chunk))
        throw new GitFailed('git cat-file gave output that is not bytes');
      pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);
      for (;;) {
        if (header === null) {
          const end = pending.indexOf(LF);
          if (end < 0) break;
          const line = pending.subarray(0, end).toString('utf8');
          pending = pending.subarray(end + 1);
          const match = /^([0-9a-f]{40,64}) blob (\d+)$/.exec(line);
          const oid = match?.[1];
          const size = Number(match?.[2]);
          if (oid === undefined || oid !== oids[next] || !Number.isSafeInteger(size)) {
            throw new GitFailed('git cat-file gave an answer that is not the blob asked for');
          }
          if (size > options.maxBlobBytes || totalRead + size > options.maxTotalBytes) {
            throw new GitFailed('git cat-file exceeded the size bound');
          }
          header = { oid, size };
        }
        if (pending.length < header.size + 1) break;
        if (pending[header.size] !== LF) {
          throw new GitFailed('git cat-file framing was invalid');
        }
        const blob = Buffer.from(pending.subarray(0, header.size));
        pending = pending.subarray(header.size + 1);
        totalRead += header.size;
        result.set(header.oid, blob);
        header = null;
        next += 1;
      }
    }
  } catch (error) {
    child.kill('SIGKILL');
    await closed.catch(() => undefined);
    throw error;
  }

  const code = await closed;
  if (code !== 0) {
    const detail = stderrLine(stderr, options.token);
    throw new GitFailed(
      `git cat-file failed (exit ${code ?? 'signal'})${detail === '' ? '' : `: ${detail}`}`
    );
  }
  if (next !== oids.length || header !== null) {
    throw new GitFailed('git cat-file ended before returning every requested blob');
  }
  return result;
}

/** Reorders `diff --git` sections so higher-risk security files appear first inside MAX_DIFF_BYTES. */
function reorderDiffByRisk(unifiedDiff: string, orderedPaths: readonly string[]): string {
  if (unifiedDiff === '' || orderedPaths.length <= 1) return unifiedDiff;
  const order = new Map(orderedPaths.map((p, idx) => [p, idx]));
  const sections = unifiedDiff.split(/(?=^diff --git )/m).filter((s) => s !== '');
  if (sections.length <= 1) return unifiedDiff;
  const rankOf = (section: string): number => {
    const firstLine = section.slice(0, section.indexOf('\n'));
    const bIdx = firstLine.indexOf(' b/');
    if (bIdx >= 0) {
      const candidate = firstLine.slice(bIdx + 3).replace(/^"|"$/g, '');
      const rank = order.get(candidate);
      if (rank !== undefined) return rank;
    }
    for (const [filePath, idx] of order) {
      if (firstLine.endsWith(` b/${filePath}`)) return idx;
    }
    return Number.MAX_SAFE_INTEGER;
  };
  return sections
    .map((section, idx) => ({ section, rank: rankOf(section), idx }))
    .sort((a, b) => a.rank - b.rank || a.idx - b.idx)
    .map((entry) => entry.section)
    .join('');
}

/**
 * Fetches `baseBranch` and `headBranch` into a scratch bare repository and computes the scoped
 * unified diff + risk-prioritized reviewable head file blobs between their merge-base and
 * `headBranch`.
 */
export async function fetchBranchDiff(options: {
  scratchDir: string;
  url: string;
  baseBranch: string;
  headBranch: string;
  token?: string;
  maxBytes?: number;
  watchMs?: number;
  signal: AbortSignal;
}): Promise<FetchedDiff> {
  if (
    !branchSchema.safeParse(options.baseBranch).success ||
    !branchSchema.safeParse(options.headBranch).success
  ) {
    throw new GitFailed('invalid branch name');
  }
  const dir = await mkdtemp(path.join(options.scratchDir, 'audit-'));
  const cleanup = (): Promise<void> =>
    rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  try {
    const env: NodeJS.ProcessEnv = {
      ...gitEnvironment({
        home: dir,
        url: options.url,
        ...(options.token === undefined ? {} : { token: options.token }),
      }),
      GIT_LITERAL_PATHSPECS: '1',
    };
    const git = (args: readonly string[], what: string, maxBytes?: number) =>
      runGit(['-C', dir, ...args], env, {
        signal: options.signal,
        ...(options.token === undefined ? {} : { token: options.token }),
        what,
        ...(maxBytes === undefined ? {} : { maxBytes }),
      });

    await runGit(['init', '--quiet', '--bare', dir], env, {
      signal: options.signal,
      ...(options.token === undefined ? {} : { token: options.token }),
      what: 'init',
    });
    const refs =
      options.baseBranch === options.headBranch
        ? [`+refs/heads/${options.headBranch}:refs/panoptes/head`]
        : [
            `+refs/heads/${options.baseBranch}:refs/panoptes/base`,
            `+refs/heads/${options.headBranch}:refs/panoptes/head`,
          ];
    // Watch scratch disk usage during fetch so large or crafted repos cannot exhaust scratch space.
    const limit = options.maxBytes;
    const guard = new AbortController();
    let tooLarge = false;
    const watch =
      limit === undefined
        ? undefined
        : setInterval(() => {
            void directoryBytes(dir).then((bytes) => {
              if (bytes > limit) {
                tooLarge = true;
                guard.abort();
              }
            });
          }, options.watchMs ?? 500);
    try {
      await runGit(
        [
          '-C',
          dir,
          'fetch',
          '--quiet',
          '--no-tags',
          '--no-recurse-submodules',
          '--end-of-options',
          options.url,
          ...refs,
        ],
        env,
        {
          signal: AbortSignal.any([options.signal, guard.signal]),
          ...(options.token === undefined ? {} : { token: options.token }),
          what: 'fetch',
        }
      );
    } catch (error) {
      if (tooLarge) throw new GitFailed(BRANCH_TOO_LARGE);
      throw error;
    } finally {
      clearInterval(watch);
    }
    if (limit !== undefined && (tooLarge || (await directoryBytes(dir)) > limit))
      throw new GitFailed(BRANCH_TOO_LARGE);

    const headCommit = (
      await git(['rev-parse', '--verify', 'refs/panoptes/head^{commit}'], 'rev-parse')
    )
      .toString('utf8')
      .trim();
    if (!COMMIT_RE.test(headCommit)) throw new GitFailed('git rev-parse gave no head commit');

    let baseCommit: string;
    if (options.baseBranch === options.headBranch) {
      try {
        baseCommit = (await git(['rev-parse', '--verify', `${headCommit}^1`], 'rev-parse'))
          .toString('utf8')
          .trim();
      } catch {
        // Root commit with no parent: diff against git's canonical empty tree.
        baseCommit = headCommit.length === 64 ? EMPTY_TREE_SHA256 : EMPTY_TREE_SHA1;
      }
    } else {
      const baseRef = (
        await git(['rev-parse', '--verify', 'refs/panoptes/base^{commit}'], 'rev-parse')
      )
        .toString('utf8')
        .trim();
      try {
        baseCommit = (await git(['merge-base', baseRef, headCommit], 'merge-base'))
          .toString('utf8')
          .trim();
      } catch {
        baseCommit = baseRef;
      }
    }
    if (!COMMIT_RE.test(baseCommit)) throw new GitFailed('git rev-parse gave no base commit');

    const nameStatusRaw = (
      await git(
        ['diff', '--name-status', '-z', '--no-renames', baseCommit, headCommit],
        'diff-names',
        MAX_DIFF_RAW_BYTES
      )
    ).toString('utf8');
    const parts = nameStatusRaw.split('\0').filter((part) => part !== '');
    const changedPaths: { status: 'A' | 'M' | 'R' | 'T'; path: string }[] = [];
    for (let i = 0; i + 1 < parts.length; i += 2) {
      const status = parts[i] ?? '';
      const filePath = parts[i + 1] ?? '';
      if (status === 'D' || filePath === '') continue;
      if (status === 'A' || status === 'M' || status === 'T') {
        changedPaths.push({ status, path: filePath });
      } else if (status.startsWith('R')) {
        changedPaths.push({ status: 'R', path: filePath });
      }
    }

    // Classify paths BEFORE applying the file cap so lockfiles, assets, snapshots and tests
    // sorting before src/ can never crowd out security-critical source files.
    const reviewableCandidates = changedPaths.filter(
      (entry) => classifyAuditFile({ path: entry.path, bytes: 1 }).review
    );
    const totalReviewableFiles = reviewableCandidates.length;
    if (reviewableCandidates.length === 0) {
      return {
        baseCommit,
        headCommit,
        changedFiles: [],
        unifiedDiff: '',
        truncated: false,
        totalReviewableFiles: 0,
        cleanup,
      };
    }

    // Order reviewable paths by security risk score before capping at MAX_REVIEWABLE_FILES.
    const rankedCandidates = rankAuditUnits(
      reviewableCandidates.map((entry, idx) => ({
        unitId: `f${idx}`,
        files: [
          {
            path: entry.path,
            bytes: 1,
            oid: '0'.repeat(40),
            kind: 'code',
          },
        ],
        bytes: 1,
        blobHash: '0'.repeat(64),
        stale: true,
      })),
      { changedFiles: new Set(reviewableCandidates.map((e) => e.path)) }
    );
    const statusByPath = new Map(reviewableCandidates.map((e) => [e.path, e.status]));
    const prioritized = rankedCandidates
      .map((u) => u.files[0]?.path)
      .filter((p): p is string => p !== undefined)
      .map((p) => ({ path: p, status: statusByPath.get(p) ?? ('M' as const) }));

    let truncated = prioritized.length > MAX_REVIEWABLE_FILES;
    const selectedEntries = prioritized.slice(0, MAX_REVIEWABLE_FILES);

    // Inspect head tree entries in batched `ls-tree -l -z` calls (literal pathspecs active).
    const treeEntries = new Map<string, { oid: string; bytes: number }>();
    for (let offset = 0; offset < selectedEntries.length; offset += PATHSPEC_BATCH_SIZE) {
      const slice = selectedEntries.slice(offset, offset + PATHSPEC_BATCH_SIZE);
      const listing = await git(
        ['ls-tree', '-l', '-z', headCommit, '--', ...slice.map((e) => e.path)],
        'ls-tree',
        MAX_DIFF_RAW_BYTES
      );
      for (let start = 0; start < listing.length;) {
        const end = listing.indexOf(0, start);
        const stop = end < 0 ? listing.length : end;
        const entry = listing.subarray(start, stop).toString('utf8');
        start = end < 0 ? listing.length : end + 1;
        const match = /^(\d{6}) (\w+) ([0-9a-f]{40,64}) +(\d+|-)\t(.+)$/s.exec(entry);
        if (!match?.[1] || !match[2] || !match[3] || !match[4] || !match[5]) continue;
        if (match[2] !== 'blob' || (match[1] !== '100644' && match[1] !== '100755')) continue;
        const bytes = Number(match[4]);
        if (!Number.isSafeInteger(bytes) || bytes <= 0 || bytes > MAX_HEAD_FILE_BYTES) continue;
        treeEntries.set(match[5], { oid: match[3], bytes });
      }
    }

    // Re-check size-dependent classification and enforce MAX_TOTAL_HEAD_BYTES cumulative cap.
    const plannedReads: {
      path: string;
      status: 'A' | 'M' | 'R' | 'T';
      oid: string;
      bytes: number;
    }[] = [];
    const uniqueOids: string[] = [];
    const seenOids = new Set<string>();
    let totalQueuedBytes = 0;
    for (const entry of selectedEntries) {
      const meta = treeEntries.get(entry.path);
      if (!meta) continue;
      if (!classifyAuditFile({ path: entry.path, bytes: meta.bytes }).review) continue;
      if (totalQueuedBytes + meta.bytes > MAX_TOTAL_HEAD_BYTES) {
        truncated = true;
        continue;
      }
      totalQueuedBytes += meta.bytes;
      plannedReads.push({ ...entry, oid: meta.oid, bytes: meta.bytes });
      if (!seenOids.has(meta.oid)) {
        seenOids.add(meta.oid);
        uniqueOids.push(meta.oid);
      }
    }

    const blobs = await catFileBatch(dir, env, uniqueOids, {
      maxBlobBytes: MAX_HEAD_FILE_BYTES,
      maxTotalBytes: MAX_TOTAL_HEAD_BYTES,
      signal: options.signal,
      ...(options.token === undefined ? {} : { token: options.token }),
    });

    const changedFiles: ChangedDiffFile[] = [];
    for (const item of plannedReads) {
      const buf = blobs.get(item.oid);
      if (!buf) continue;
      changedFiles.push({
        path: item.path,
        status: item.status,
        oid: item.oid,
        bytes: item.bytes,
        content: buf.toString('utf8'),
      });
    }

    // Scope `git diff` strictly to the kept reviewable paths so non-code diffs (lockfiles,
    // bundles, snapshots) never crowd out security-critical diffs or blow MAX_DIFF_RAW_BYTES.
    let unifiedDiff = '';
    if (changedFiles.length > 0) {
      const diffParts: string[] = [];
      let diffBytes = 0;
      for (let offset = 0; offset < changedFiles.length; offset += PATHSPEC_BATCH_SIZE) {
        const remaining = MAX_DIFF_RAW_BYTES - diffBytes;
        if (remaining <= 0) {
          truncated = true;
          break;
        }
        const batchPaths = changedFiles
          .slice(offset, offset + PATHSPEC_BATCH_SIZE)
          .map((f) => f.path);
        const chunk = await git(
          [
            'diff',
            '--unified=6',
            '--no-ext-diff',
            '--no-textconv',
            '--src-prefix=a/',
            '--dst-prefix=b/',
            baseCommit,
            headCommit,
            '--',
            ...batchPaths,
          ],
          'diff',
          remaining
        );
        diffBytes += chunk.length;
        if (chunk.length > 0) diffParts.push(chunk.toString('utf8'));
      }
      unifiedDiff = reorderDiffByRisk(
        diffParts.join(''),
        changedFiles.map((f) => f.path)
      );
    }

    return {
      baseCommit,
      headCommit,
      changedFiles,
      unifiedDiff,
      truncated,
      totalReviewableFiles,
      cleanup,
    };
  } catch (error) {
    await cleanup();
    throw error;
  }
}
