// Writes the regular files of a fetched branch into a fresh directory for the engines to read. It
// is not a checkout: no work tree, no .git, no hooks, no attributes or filters, no submodules, and
// no symbolic link is written (the file list holds regular files only). Every path comes from the
// repository, so each is checked before anything is created: no absolute path, no `..`, `.` or
// empty segment, and no `.git` segment. Files are written 0600 in directories made 0700.
//
// Left out on purpose:
// - files that steer an engine (its ignore lists, its own configuration, its rules), because they
//   are the scanned repository's to write: .semgrepignore, .opengrepignore, .gitleaks.toml,
//   .gitleaksignore, the platform's own opengrep ignore file name, and anything under .semgrep/ or
//   .opengrep/;
// - dependency and fixture directories, as the inventory leaves them out (node_modules, vendor,
//   fixtures, __fixtures__, testdata);
// - files whose content is an engine's rules or rule-test cases (classification.ts);
// - files over SCAN_FILE_MAX_BYTES.
// The files left out for their size or content are listed in `unread`, as are the ones written that
// opengrep and gitleaks pass over for their size: a run that did not read a file closes no finding
// in it.
// Past SCAN_TREE_MAX_FILES files or SCAN_TREE_MAX_BYTES bytes the rest is not written and the
// tree is marked truncated, so the scan that reads it is not complete.

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import type { FetchedBranch, TreeFile } from '../inventory/git.js';
import { isStaticAnalysisRuleBuffer, isStaticAnalysisRulePath } from './classification.js';

/** The largest file written for the engines; a larger one is skipped. */
export const SCAN_FILE_MAX_BYTES = 2 * 1024 * 1024;
/**
 * The largest file opengrep and gitleaks read, by the limits they are run with. They pass over a
 * larger one without saying so.
 */
export const ENGINE_FILE_MAX_BYTES = 2_000_000;
/** The most files one tree holds. */
export const SCAN_TREE_MAX_FILES = 100_000;
/** The most bytes one tree holds. */
export const SCAN_TREE_MAX_BYTES = 1024 * 1024 * 1024;
/** The longest path written. */
const PATH_MAX = 1_000;

/** The name of the opengrep ignore file the platform writes at the root of the tree. */
export const OPENGREP_IGNORE_FILE = '.panoptes-opengrep-ignore';

/** File names a repository may not place in the tree, because an engine would obey them. */
const ENGINE_CONTROL_FILES: ReadonlySet<string> = new Set([
  '.semgrepignore',
  '.opengrepignore',
  OPENGREP_IGNORE_FILE,
  '.gitleaks.toml',
  '.gitleaksignore',
]);
/** Directory names whose files are not written. */
const SKIPPED_DIRECTORIES: ReadonlySet<string> = new Set([
  '.git',
  '.semgrep',
  '.opengrep',
  'opengrep-rules',
  'semgrep-rules',
  'rule-cases',
  'node_modules',
  'vendor',
  'fixtures',
  '__fixtures__',
  'testdata',
]);

/**
 * The relative path `filePath` names under the tree, or undefined when it may not be written: an
 * absolute path, an empty, `.` or `..` segment, a `.git` segment, a NUL, a malformed string, or
 * more than PATH_MAX characters.
 */
export function writablePath(filePath: string): string | undefined {
  if (filePath.length === 0 || filePath.length > PATH_MAX || !filePath.isWellFormed()) {
    return undefined;
  }
  if (filePath.startsWith('/') || filePath.includes(String.fromCharCode(0))) return undefined;
  const segments = filePath.split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    return undefined;
  }
  if (segments.some((segment) => segment.toLowerCase() === '.git')) return undefined;
  return segments.join('/');
}

/** Why a file of the branch is not written, or undefined when it is. */
export function skipReason(
  file: TreeFile
): 'path' | 'engine_control' | 'directory' | 'size' | undefined {
  const relative = writablePath(file.path);
  if (relative === undefined) return 'path';
  const segments = relative.split('/').map((segment) => segment.toLowerCase());
  if (segments.some((segment) => ENGINE_CONTROL_FILES.has(segment))) return 'engine_control';
  if (segments.slice(0, -1).some((segment) => SKIPPED_DIRECTORIES.has(segment))) {
    return 'directory';
  }
  if (isStaticAnalysisRulePath(relative)) {
    return 'directory';
  }
  if (file.size > SCAN_FILE_MAX_BYTES) return 'size';
  return undefined;
}

/** The files of a branch, as repository-relative paths, that a run over its tree did not read. */
export interface UnreadFiles {
  /** Left out of the tree for their size or content, so nothing read them. */
  all: string[];
  /** Written, but over ENGINE_FILE_MAX_BYTES, so opengrep and gitleaks did not read them. */
  engines: string[];
}

export interface WrittenTree {
  /** The repository-relative paths written, in the order of the branch's file list. */
  paths: string[];
  /** Files left out, by reason. */
  skipped: { path: number; engine_control: number; directory: number; size: number };
  /** What a run over this tree does not read: a finding in one of these files is not fixed by it. */
  unread: UnreadFiles;
  /** True when the file or byte cap stopped the writing: the tree is not the whole branch. */
  truncated: boolean;
  bytes: number;
}

/**
 * Writes the files of `fetched` that may be written into `dir` (which must exist and be empty),
 * reading the blobs through one cat-file batch. Throws when the read fails or `signal` aborts.
 */
export async function writeTree(
  fetched: FetchedBranch,
  dir: string,
  signal: AbortSignal
): Promise<WrittenTree> {
  const skipped = { path: 0, engine_control: 0, directory: 0, size: 0 };
  const unread: UnreadFiles = { all: [], engines: [] };
  const wanted: { file: TreeFile; relative: string }[] = [];
  let truncated = false;
  let planned = 0;
  for (const file of fetched.files) {
    const reason = skipReason(file);
    if (reason !== undefined) {
      skipped[reason] += 1;
      if (reason === 'size') unread.all.push(file.path);
      continue;
    }
    if (wanted.length >= SCAN_TREE_MAX_FILES || planned + file.size > SCAN_TREE_MAX_BYTES) {
      truncated = true;
      continue;
    }
    planned += file.size;
    wanted.push({ file, relative: writablePath(file.path) ?? '' });
  }

  const root = path.resolve(dir);
  const made = new Set<string>();
  const written: string[] = [];
  let bytes = 0;
  let index = 0;
  await fetched.readBlobs(
    wanted.map((entry) => entry.file.oid),
    SCAN_FILE_MAX_BYTES,
    async (_oid, data) => {
      if (signal.aborted) throw new Error('the scan was stopped');
      const entry = wanted[index];
      index += 1;
      if (entry === undefined) throw new Error('git returned more blobs than were asked for');
      if (isStaticAnalysisRuleBuffer(entry.relative, data)) {
        skipped.engine_control += 1;
        unread.all.push(entry.relative);
        return;
      }
      const target = path.resolve(root, entry.relative);
      // writablePath already refuses every way out; this is the last check before a write.
      if (!target.startsWith(`${root}${path.sep}`)) throw new Error('a path left the tree');
      const parent = path.dirname(target);
      if (!made.has(parent)) {
        await mkdir(parent, { recursive: true, mode: 0o700 });
        made.add(parent);
      }
      // flag wx: a second file at a path already written (two paths that differ only in letter
      // case, on a file system that folds case) is skipped, never written over the first.
      try {
        await writeFile(target, data, { mode: 0o600, flag: 'wx' });
      } catch (error) {
        if (error instanceof Error && 'code' in error && error.code === 'EEXIST') {
          skipped.path += 1;
          return;
        }
        throw error;
      }
      written.push(entry.relative);
      if (data.length > ENGINE_FILE_MAX_BYTES) unread.engines.push(entry.relative);
      bytes += data.length;
    }
  );
  return { paths: written, skipped, unread, truncated, bytes };
}
