// Reads one branch of a repository with the git command line: a shallow fetch (one commit, no tags,
// no submodules) into a bare repository in the scratch directory, then the file list and the blobs
// the inventory wants, without ever checking files out.
//
// Git runs with a small environment built here, never the scanner's own: no database URL, no trace
// variables, no system or user configuration, no terminal prompt, and only the https and file
// transports. A GitHub token reaches git as an Authorization header set through GIT_CONFIG_COUNT,
// for https://github.com/ only; it is never in an argument, a URL, a log line or an error. A fetch
// is bounded in time (GIT_TIMEOUT_MS a command) and in size (`maxBytes` on the scratch volume).

import { spawn } from 'node:child_process';
import { lstat, mkdtemp, readdir, rm } from 'node:fs/promises';
import path from 'node:path';

/** The largest file the inventory reads; a larger lockfile is skipped. */
export const BLOB_MAX_BYTES = 20 * 1024 * 1024;
/** The largest `git ls-tree` listing read for one branch, in bytes. */
export const TREE_LISTING_MAX_BYTES = 32 * 1024 * 1024;
/** The most regular files one branch tree may hold for the inventory. */
export const TREE_FILES_MAX = 200_000;
/** What a fetch fails with when the tree listing passes TREE_LISTING_MAX_BYTES or TREE_FILES_MAX. */
export const TREE_TOO_LARGE = 'the branch has more files than the scanner lists';
/** How long one git command may run. */
export const GIT_TIMEOUT_MS = 10 * 60_000;
const STDERR_KEEP = 4_096;

export interface FetchOptions {
  scratchDir: string;
  url: string;
  branch: string;
  /** A GitHub token, sent only to https://github.com/. */
  token?: string;
  signal: AbortSignal;
  /** The name the scratch directory starts with: `sync-` unless given. */
  prefix?: string;
  /** The most the fetched branch may hold on the scratch volume; unbounded unless given. */
  maxBytes?: number;
  /** The largest `ls-tree` listing read, in bytes; TREE_LISTING_MAX_BYTES unless given. */
  maxTreeBytes?: number;
  /** The most regular files kept from `ls-tree`; TREE_FILES_MAX unless given. */
  maxTreeFiles?: number;
  /** How often the size is looked at while the fetch runs; 500 ms unless given. */
  watchMs?: number;
}

export interface TreeFile {
  path: string;
  oid: string;
  size: number;
}

export interface FetchedBranch {
  /** The controlled bare repository; exposed read-only to an isolated build runner. */
  directory?: string;
  commit: string;
  files: TreeFile[];
  read: (oid: string) => Promise<Buffer>;
  /**
   * Reads many blobs through one `git cat-file --batch`, handing each to `onBlob` in the order
   * asked (each awaited before the next is read). A blob larger than `maxBytes` fails the read.
   */
  readBlobs: (
    oids: readonly string[],
    maxBytes: number,
    onBlob: (oid: string, data: Buffer) => Promise<void>
  ) => Promise<void>;
  /** Materializes the fetched commit in a separate worktree for an explicitly authorized build. */
  checkout: (destination: string) => Promise<void>;
  cleanup: () => Promise<void>;
}

/** A git command that failed, with a message that never holds the token. */
export class GitFailed extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GitFailed';
  }
}

const GITHUB = 'https://github.com/';

/** The environment every git command runs with; see the file comment. */
export function gitEnvironment(options: {
  home: string;
  url: string;
  token?: string;
}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: options.home,
    LANG: 'C',
    LC_ALL: 'C',
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_ALLOW_PROTOCOL: options.url.startsWith('/') ? 'file' : 'https',
    GIT_ASKPASS: '/bin/false',
  };
  const config: [string, string][] = [];
  if (options.url.startsWith('/')) {
    // A local repository is owned by whoever made it; git checks the owner of the repository it
    // reads from, so this one path (and its .git) is named safe, and nothing else.
    config.push(['safe.directory', options.url], ['safe.directory', `${options.url}/.git`]);
  }
  if (options.token !== undefined && options.token !== '' && options.url.startsWith(GITHUB)) {
    // The header actions/checkout sends: basic credentials of x-access-token and the token.
    const basic = Buffer.from(`x-access-token:${options.token}`, 'utf8').toString('base64');
    config.push(['http.https://github.com/.extraheader', `AUTHORIZATION: basic ${basic}`]);
  }
  env.GIT_CONFIG_COUNT = String(config.length);
  config.forEach(([key, value], index) => {
    env[`GIT_CONFIG_KEY_${index}`] = key;
    env[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  return env;
}

/** The last non-empty line of git's stderr, cut short and with the token taken out. */
function stderrLine(stderr: string, token: string | undefined): string {
  let line =
    stderr
      .split(/\r?\n/)
      .map((text) => text.trim())
      .filter((text) => text !== '')
      .at(-1) ?? '';
  if (token !== undefined && token !== '') {
    line = line.replaceAll(token, '[redacted]');
    // The header carries the token as base64; a server or proxy may quote either form back.
    for (const sent of [`x-access-token:${token}`, token])
      line = line.replaceAll(Buffer.from(sent, 'utf8').toString('base64'), '[redacted]');
  }
  return line.replace(/authorization:\s*\S+(\s+\S+)?/gi, 'authorization: [redacted]').slice(0, 300);
}

/** Runs git with `args` and resolves its stdout, or rejects with GitFailed. */
function git(
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  options: {
    signal: AbortSignal;
    token?: string;
    what: string;
    maxBytes?: number;
    tooLargeMessage?: string;
  }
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
    child.stderr.on('data', (chunk: Buffer) => {
      if (stderr.length < STDERR_KEEP) stderr += chunk.toString('utf8');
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
      if (tooLarge) {
        reject(
          new GitFailed(
            options.tooLargeMessage ?? `git ${options.what} returned more than the size limit`
          )
        );
      } else if (code === 0) {
        resolve(Buffer.concat(chunks));
      } else {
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

const LF = 0x0a;

/**
 * Streams blobs out of the repository in `dir` with one `git cat-file --batch`: each object id is
 * written to its standard input, and each answer (`<oid> blob <size>`, a line feed, the bytes, a
 * line feed) is handed to `onBlob` before the next is read, so at most one blob is held at once.
 */
async function catFileBatch(
  dir: string,
  env: NodeJS.ProcessEnv,
  oids: readonly string[],
  maxBytes: number,
  onBlob: (oid: string, data: Buffer) => Promise<void>,
  signal: AbortSignal
): Promise<void> {
  if (oids.length === 0) return;
  const child = spawn('git', ['-C', dir, 'cat-file', '--batch'], {
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
    signal,
    timeout: GIT_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  });
  let stderr = '';
  child.stderr.on('data', (chunk: Buffer) => {
    if (stderr.length < STDERR_KEEP) stderr += chunk.toString('utf8');
  });
  const closed = new Promise<number | null>((resolve, reject) => {
    child.on('error', () => reject(new GitFailed('git cat-file could not run')));
    child.on('close', (code) => resolve(code));
  });
  // A child that dies early closes its input; the write error is the close's to report.
  child.stdin.on('error', () => undefined);
  child.stdin.end(`${oids.join('\n')}\n`);

  let pending: Buffer = Buffer.alloc(0);
  let next = 0;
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
          if (size > maxBytes)
            throw new GitFailed('git cat-file returned more than the size limit');
          header = { oid, size };
        }
        const current: { oid: string; size: number } = header;
        if (pending.length < current.size + 1) break;
        const data = Buffer.from(pending.subarray(0, current.size));
        pending = pending.subarray(current.size + 1);
        await onBlob(current.oid, data);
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
  if (code !== 0 || next !== oids.length) {
    const detail = stderrLine(stderr, undefined);
    throw new GitFailed(
      `git cat-file failed (exit ${code ?? 'signal'})${detail === '' ? '' : `: ${detail}`}`
    );
  }
}

export interface FetchedHistory {
  /** The bare repository the branches were fetched into, each at `refs/panoptes/<branch>`. */
  dir: string;
  /** Each fetched branch's head commit. */
  heads: Map<string, string>;
  /** The commits `git rev-list --topo-order --reverse` lists for `revisions`, oldest first. */
  revList: (revisions: readonly string[]) => Promise<string[]>;
  /** Same as `revList`, including each commit's direct parent hashes for DAG frontier tracking. */
  revListWithParents: (
    revisions: readonly string[]
  ) => Promise<{ commit: string; parents: string[] }[]>;
  /** Whether `commit` is a commit in the repository. */
  hasCommit: (commit: string) => Promise<boolean>;
  /** Whether `ancestor` is `commit` or one of its ancestors. */
  isAncestor: (ancestor: string, commit: string) => Promise<boolean>;
  /** The file at `filePath` in `commit`, or undefined when there is none (or it is too large). */
  readFile: (commit: string, filePath: string) => Promise<Buffer | undefined>;
  /** Removes the repository. */
  cleanup: () => Promise<void>;
}

const COMMIT_ID = /^[0-9a-f]{40,64}$/;

/**
 * Fetches the whole history of each of `branches` from `url` into one new bare repository under the
 * scratch directory (no tags, no submodules), for the history scan. The token is handled as in
 * fetchBranch. The caller must call cleanup, which removes the directory, whatever happens.
 */
export async function fetchHistory(options: {
  scratchDir: string;
  url: string;
  branches: readonly string[];
  token?: string;
  signal: AbortSignal;
  maxBytes?: number;
  watchMs?: number;
}): Promise<FetchedHistory> {
  const dir = await mkdtemp(path.join(options.scratchDir, 'history-'));
  const cleanup = (): Promise<void> =>
    rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  try {
    const env = gitEnvironment({
      home: dir,
      url: options.url,
      ...(options.token === undefined ? {} : { token: options.token }),
    });
    const run = (args: string[], what: string, maxBytes?: number): Promise<Buffer> =>
      git(['-C', dir, ...args], env, {
        signal: options.signal,
        what,
        ...(options.token === undefined ? {} : { token: options.token }),
        ...(maxBytes === undefined ? {} : { maxBytes }),
      });
    await git(['init', '--quiet', '--bare', dir], env, { signal: options.signal, what: 'init' });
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
      await git(
        [
          '-C',
          dir,
          'fetch',
          '--quiet',
          '--no-tags',
          '--no-recurse-submodules',
          '--end-of-options',
          options.url,
          ...options.branches.map((branch) => `+refs/heads/${branch}:refs/panoptes/${branch}`),
        ],
        env,
        {
          signal: AbortSignal.any([options.signal, guard.signal]),
          what: 'fetch',
          ...(options.token === undefined ? {} : { token: options.token }),
        }
      );
    } catch (error) {
      if (tooLarge) throw new GitFailed(BRANCH_TOO_LARGE);
      throw error;
    } finally {
      clearInterval(watch);
    }
    if (limit !== undefined && (tooLarge || (await directoryBytes(dir)) > limit)) {
      throw new GitFailed(BRANCH_TOO_LARGE);
    }
    const heads = new Map<string, string>();
    for (const branch of options.branches) {
      const commit = (
        await run(['rev-parse', '--verify', `refs/panoptes/${branch}^{commit}`], 'rev-parse')
      )
        .toString('utf8')
        .trim();
      if (!COMMIT_ID.test(commit)) throw new GitFailed('git rev-parse gave no commit');
      heads.set(branch, commit);
    }
    const succeeds = async (args: string[], what: string): Promise<boolean> => {
      try {
        await run(args, what);
        return true;
      } catch (error) {
        if (error instanceof GitFailed) return false;
        throw error;
      }
    };
    return {
      dir,
      heads,
      revList: async (revisions) =>
        (
          await run(
            ['rev-list', '--topo-order', '--reverse', '--end-of-options', ...revisions, '--'],
            'rev-list',
            256 * 1024 * 1024
          )
        )
          .toString('utf8')
          .split('\n')
          .filter((line) => COMMIT_ID.test(line)),
      revListWithParents: async (revisions) =>
        (
          await run(
            [
              'rev-list',
              '--topo-order',
              '--reverse',
              '--parents',
              '--end-of-options',
              ...revisions,
              '--',
            ],
            'rev-list',
            256 * 1024 * 1024
          )
        )
          .toString('utf8')
          .split('\n')
          .map((line) =>
            line
              .trim()
              .split(' ')
              .filter((tok) => COMMIT_ID.test(tok))
          )
          .filter((parts) => parts.length >= 1)
          .map(([commit, ...parents]) => ({ commit: commit!, parents })),
      hasCommit: (commit) =>
        COMMIT_ID.test(commit)
          ? succeeds(['cat-file', '-e', `${commit}^{commit}`], 'cat-file')
          : Promise.resolve(false),
      isAncestor: (ancestor, commit) =>
        COMMIT_ID.test(ancestor) && COMMIT_ID.test(commit)
          ? succeeds(['merge-base', '--is-ancestor', ancestor, commit], 'merge-base')
          : Promise.resolve(false),
      readFile: async (commit, filePath) => {
        if (!COMMIT_ID.test(commit) || filePath.includes('\0')) return undefined;
        try {
          return await run(
            ['cat-file', 'blob', `${commit}:${filePath}`],
            'cat-file',
            BLOB_MAX_BYTES
          );
        } catch (error) {
          if (error instanceof GitFailed) return undefined;
          throw error;
        }
      },
      cleanup,
    };
  } catch (error) {
    await cleanup();
    throw error;
  }
}

/** What a fetch that outgrew `maxBytes` fails with. */
export const BRANCH_TOO_LARGE = 'the branch is larger than the scanner fetches';

/** The bytes of every file under `dir`. A file that goes away while it is read counts nothing. */
export async function directoryBytes(dir: string): Promise<number> {
  let total = 0;
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return 0;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) total += await directoryBytes(full);
    else {
      try {
        total += (await lstat(full)).size;
      } catch {
        // git renames its temporary pack while it works.
      }
    }
  }
  return total;
}

/**
 * Fetches the tip of `branch` from `url` into a new directory under the scratch directory and
 * lists its regular files (symbolic links and submodules are left out). The caller reads the blobs
 * it wants and must call cleanup, which removes the directory, whatever happens.
 */
export async function fetchBranch(options: FetchOptions): Promise<FetchedBranch> {
  const dir = await mkdtemp(path.join(options.scratchDir, options.prefix ?? 'sync-'));
  const cleanup = (): Promise<void> =>
    rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  try {
    const env = gitEnvironment({
      home: dir,
      url: options.url,
      ...(options.token === undefined ? {} : { token: options.token }),
    });
    const run = (args: string[], what: string, maxBytes?: number): Promise<Buffer> =>
      git(['-C', dir, ...args], env, {
        signal: options.signal,
        what,
        ...(options.token === undefined ? {} : { token: options.token }),
        ...(maxBytes === undefined ? {} : { maxBytes }),
      });
    await git(['init', '--quiet', '--bare', dir], env, { signal: options.signal, what: 'init' });
    // The fetch is watched: once the directory passes the bound, git is stopped.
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
      await git(
        [
          '-C',
          dir,
          'fetch',
          '--quiet',
          '--depth=1',
          '--no-tags',
          '--no-recurse-submodules',
          '--end-of-options',
          options.url,
          `+refs/heads/${options.branch}:refs/panoptes/fetched`,
        ],
        env,
        {
          signal: AbortSignal.any([options.signal, guard.signal]),
          what: 'fetch',
          ...(options.token === undefined ? {} : { token: options.token }),
        }
      );
    } catch (error) {
      if (tooLarge) throw new GitFailed(BRANCH_TOO_LARGE);
      throw error;
    } finally {
      clearInterval(watch);
    }
    // A fetch that finished between two looks is held to the same bound.
    if (limit !== undefined && (tooLarge || (await directoryBytes(dir)) > limit))
      throw new GitFailed(BRANCH_TOO_LARGE);
    const commit = (
      await run(['rev-parse', '--verify', 'refs/panoptes/fetched^{commit}'], 'rev-parse')
    )
      .toString('utf8')
      .trim();
    if (!/^[0-9a-f]{40,64}$/.test(commit)) throw new GitFailed('git rev-parse gave no commit');
    const maxTreeBytes = options.maxTreeBytes ?? TREE_LISTING_MAX_BYTES;
    const maxTreeFiles = options.maxTreeFiles ?? TREE_FILES_MAX;
    const listing = await git(
      ['-C', dir, 'ls-tree', '-r', '-z', '-l', '--full-tree', 'refs/panoptes/fetched'],
      env,
      {
        signal: options.signal,
        what: 'ls-tree',
        maxBytes: maxTreeBytes,
        tooLargeMessage: TREE_TOO_LARGE,
        ...(options.token === undefined ? {} : { token: options.token }),
      }
    );
    const files: TreeFile[] = [];
    for (let start = 0; start < listing.length;) {
      const end = listing.indexOf(0, start);
      const stop = end < 0 ? listing.length : end;
      const entry = listing.subarray(start, stop).toString('utf8');
      start = end < 0 ? listing.length : end + 1;
      // "<mode> SP <type> SP <oid> SP+ <size> TAB <path>"
      const match = /^(\d{6}) (\w+) ([0-9a-f]{40,64}) +(\d+|-)\t(.+)$/s.exec(entry);
      if (match === null) continue;
      const [, mode, type, oid, size, filePath] = match;
      if (type !== 'blob' || (mode !== '100644' && mode !== '100755')) continue;
      if (oid === undefined || filePath === undefined || size === undefined) continue;
      const bytes = Number(size);
      if (!Number.isSafeInteger(bytes)) continue;
      if (files.length >= maxTreeFiles) throw new GitFailed(TREE_TOO_LARGE);
      files.push({ path: filePath, oid, size: bytes });
    }
    return {
      directory: dir,
      commit,
      files,
      read: (oid) => run(['cat-file', 'blob', oid], 'cat-file', BLOB_MAX_BYTES),
      readBlobs: (oids, maxBytes, onBlob) =>
        catFileBatch(dir, env, oids, maxBytes, onBlob, options.signal),
      checkout: (destination) =>
        run(['worktree', 'add', '--detach', destination, commit], 'checkout').then(() => undefined),
      cleanup,
    };
  } catch (error) {
    await cleanup();
    throw error;
  }
}
