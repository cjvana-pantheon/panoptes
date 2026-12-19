// What a sync sees but does not read, so the inventory never reads as covering more than it does:
// a lockfile of a kind the platform has no parser for, a lockfile or manifest that cannot be read,
// a package.json that declares dependencies with no npm lockfile beside or above it, and a
// pyproject.toml whose dependencies are not pinned with no Python lockfile beside or above it.

import path from 'node:path';
import { parse as parseToml } from 'smol-toml';
import { parserFor, skippedPath } from './parse.js';

/** Why a file the sync saw was not read into the inventory. */
export type NotParsedReason =
  'unknown_lockfile' | 'parse_error' | 'too_large' | 'no_lockfile' | 'unpinned' | 'unread_manifest';

export interface NotParsed {
  path: string;
  reason: NotParsedReason;
}

/** Lockfiles of kinds the platform does not read, by exact file name. */
const UNREAD_LOCKFILES: ReadonlySet<string> = new Set([
  'Gemfile.lock',
  'composer.lock',
  'go.sum',
  'Pipfile.lock',
  'pdm.lock',
  'bun.lock',
  'bun.lockb',
  'mix.lock',
  'pubspec.lock',
  'Podfile.lock',
  'Package.resolved',
  'packages.lock.json',
  'gradle.lockfile',
  'flake.lock',
  'conan.lock',
  'Cartfile.resolved',
]);

/** Lockfiles the platform reads, by exact file name (requirements files are matched apart). */
const READ_LOCKFILES: ReadonlySet<string> = new Set([
  'pnpm-lock.yaml',
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'deno.lock',
  'Cargo.lock',
  'uv.lock',
  'poetry.lock',
]);

/** npm-family lockfiles, read or not: one beside or above a package.json pins its dependencies. */
const NPM_LOCKFILES: ReadonlySet<string> = new Set([
  'pnpm-lock.yaml',
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'deno.lock',
]);

/** Python lockfiles, read or not: one beside or above a pyproject.toml pins its dependencies. */
const PYTHON_LOCKFILES: ReadonlySet<string> = new Set([
  'uv.lock',
  'poetry.lock',
  'pdm.lock',
  'Pipfile.lock',
]);

/**
 * Whether `filePath` is a lockfile: one the platform reads, a known kind it does not, or any file
 * whose name ends in `.lock`, `.lockb` or `.lockfile`. A file under a skipped folder is not one.
 */
export function isLockfile(filePath: string): boolean {
  if (skippedPath(filePath)) return false;
  const base = path.posix.basename(filePath);
  return (
    READ_LOCKFILES.has(base) ||
    UNREAD_LOCKFILES.has(base) ||
    /^requirements.*\.lock$/.test(base) ||
    /\.(?:lock|lockb|lockfile)$/.test(base)
  );
}

/** Whether `filePath` is a lockfile the platform has no parser for. */
export function unreadLockfile(filePath: string): boolean {
  return isLockfile(filePath) && parserFor(filePath) === undefined;
}

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? Object.fromEntries(Object.entries(value))
    : {};
}

/** The folders that hold a lockfile named in `names`. */
function lockFolders(lockfiles: readonly string[], names: ReadonlySet<string>): Set<string> {
  return new Set(
    lockfiles
      .filter((file) => names.has(path.posix.basename(file)))
      .map((file) => path.posix.dirname(file))
  );
}

/** Whether `dir` or any folder above it, up to the root, is one of `folders`. */
function lockedFrom(dir: string, folders: ReadonlySet<string>): boolean {
  let current = dir;
  for (;;) {
    if (folders.has(current)) return true;
    if (current === '.' || current === '/' || current === '') return false;
    current = path.posix.dirname(current);
  }
}

/** Whether a package.json declares any dependency. */
function declaresNpmDependencies(text: string): boolean {
  const manifest = asRecord(JSON.parse(text));
  return ['dependencies', 'devDependencies', 'optionalDependencies'].some(
    (group) => Object.keys(asRecord(manifest[group])).length > 0
  );
}

/** A PEP 508 requirement pinned to one version (`name==1.2.3`, `name===1.2.3`, extras allowed). */
const PINNED = /^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*===?\s*[^\s,;*]+\s*(;.*)?$/;

/**
 * Whether a pyproject.toml declares a dependency it does not pin to one version: in
 * `[project] dependencies` (PEP 508 strings), or in `[tool.poetry.dependencies]` beside `python`.
 */
function declaresUnpinnedPython(text: string): boolean {
  const toml = asRecord(parseToml(text));
  const project = asRecord(toml.project);
  const requirements = Array.isArray(project.dependencies) ? project.dependencies : [];
  if (requirements.some((spec) => typeof spec !== 'string' || !PINNED.test(spec.trim()))) {
    return true;
  }
  const poetry = asRecord(asRecord(asRecord(toml.tool).poetry).dependencies);
  return Object.entries(poetry).some(
    ([name, spec]) => name !== 'python' && !(typeof spec === 'string' && /^=?=?\d/.test(spec))
  );
}

/**
 * Manifests of ecosystems the platform reads no file of (phase 6E): each names the lockfile that
 * would pin it, by exact file name beside it (a manifest with its lockfile beside it is not named:
 * the lockfile already is, as a lockfile of a kind not read), or null when it has none. A CMake
 * file is named only when it fetches a dependency at build time (BUILD_FETCH), since one that does
 * not pins nothing; .gitmodules pins each submodule's commit.
 */
const UNREAD_MANIFESTS: ReadonlyMap<string, string | null> = new Map([
  ['.gitmodules', null],
  ['vcpkg.json', null],
  ['conanfile.txt', null],
  ['conanfile.py', null],
  ['pom.xml', null],
  ['go.mod', 'go.sum'],
  ['Gemfile', 'Gemfile.lock'],
  ['composer.json', 'composer.lock'],
  ['Package.swift', 'Package.resolved'],
  ['Podfile', 'Podfile.lock'],
  ['pubspec.yaml', 'pubspec.lock'],
  ['mix.exs', 'mix.lock'],
  ['build.gradle', 'gradle.lockfile'],
  ['build.gradle.kts', 'gradle.lockfile'],
]);

/** A CMake command that fetches a dependency when the project is built. */
const BUILD_FETCH = /\b(?:FetchContent_Declare|ExternalProject_Add|CPMAddPackage)\s*\(/;

/** Whether `filePath` is a CMake file (CMakeLists.txt or a .cmake module). */
export function isCmakeFile(filePath: string): boolean {
  const base = path.posix.basename(filePath);
  return base === 'CMakeLists.txt' || base.endsWith('.cmake');
}

/** Whether a CMake file's text fetches a dependency when the project is built. */
export function cmakeFetches(text: string): boolean {
  return BUILD_FETCH.test(text);
}

/**
 * The manifests among `paths` of ecosystems the platform does not read, each `unread_manifest`,
 * sorted by path. `fetchOf` gives a CMake file's text, or whether it fetches a dependency (see
 * cmakeFetches), or undefined when the file could not be read (such a file is named, never
 * skipped). A file under a skipped folder is not one.
 */
export function unreadManifests(
  paths: readonly string[],
  fetchOf: (filePath: string) => string | boolean | undefined
): NotParsed[] {
  const present = new Set(paths);
  const named: NotParsed[] = [];
  for (const filePath of paths) {
    if (skippedPath(filePath)) continue;
    const base = path.posix.basename(filePath);
    const dir = path.posix.dirname(filePath);
    let unread = false;
    if (isCmakeFile(filePath)) {
      const found = fetchOf(filePath);
      unread = found === undefined || (typeof found === 'string' ? cmakeFetches(found) : found);
    } else if (base.endsWith('.csproj') || base.endsWith('.fsproj')) {
      unread = !present.has(path.posix.join(dir, 'packages.lock.json'));
    } else if (UNREAD_MANIFESTS.has(base)) {
      const lockfile = UNREAD_MANIFESTS.get(base);
      unread =
        lockfile === null || lockfile === undefined || !present.has(path.posix.join(dir, lockfile));
    }
    if (unread) named.push({ path: filePath, reason: 'unread_manifest' });
  }
  return named.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/**
 * Source languages whose dependencies the platform reads no manifest or lockfile of, by file
 * extension. JavaScript, TypeScript, Python and Rust are not here: their lockfiles are read.
 */
const UNREAD_LANGUAGES: readonly { language: string; extensions: readonly string[] }[] = [
  {
    language: 'C and C++',
    extensions: ['c', 'cc', 'cpp', 'cxx', 'h', 'hh', 'hpp', 'hxx', 'm', 'mm'],
  },
  { language: 'C#', extensions: ['cs'] },
  { language: 'Dart', extensions: ['dart'] },
  { language: 'Elixir', extensions: ['ex', 'exs'] },
  { language: 'Go', extensions: ['go'] },
  { language: 'Java and Kotlin', extensions: ['java', 'kt', 'kts'] },
  { language: 'PHP', extensions: ['php'] },
  { language: 'Ruby', extensions: ['rb'] },
  { language: 'Swift', extensions: ['swift'] },
];

export interface LanguageNotRead {
  language: string;
  files: number;
}

/**
 * The languages of UNREAD_LANGUAGES with source files among `paths` (outside skipped folders), each
 * with how many files, by language name.
 */
export function languagesNotRead(paths: readonly string[]): LanguageNotRead[] {
  const counts = new Map<string, number>();
  for (const filePath of paths) {
    if (skippedPath(filePath)) continue;
    const base = path.posix.basename(filePath);
    const dot = base.lastIndexOf('.');
    if (dot <= 0) continue;
    const extension = base.slice(dot + 1);
    const entry = UNREAD_LANGUAGES.find((one) => one.extensions.includes(extension));
    if (entry !== undefined) counts.set(entry.language, (counts.get(entry.language) ?? 0) + 1);
  }
  return [...counts]
    .map(([language, files]) => ({ language, files }))
    .sort((a, b) => (a.language < b.language ? -1 : 1));
}

/**
 * The manifests (package.json and pyproject.toml, with their text) whose dependencies no lockfile
 * pins: a package.json with dependencies and no npm lockfile beside or above it, a pyproject.toml
 * with an unpinned dependency and no Python lockfile beside or above it, and one that does not
 * parse. `lockfiles` lists every lockfile path of the tree, read or not.
 */
export function manifestGaps(
  lockfiles: readonly string[],
  manifests: readonly ({ path: string; text: string } | { path: string; need: ManifestNeed })[]
): NotParsed[] {
  // Worked out once, not once per manifest: a tree can hold very many of both.
  const npmFolders = lockFolders(lockfiles, NPM_LOCKFILES);
  const pythonFolders = lockFolders(lockfiles, PYTHON_LOCKFILES);
  const gaps: NotParsed[] = [];
  for (const manifest of manifests) {
    const dir = path.posix.dirname(manifest.path);
    const python = isPyproject(manifest.path);
    const need = 'need' in manifest ? manifest.need : manifestNeed(manifest.path, manifest.text);
    if (need === 'unreadable') gaps.push({ path: manifest.path, reason: 'parse_error' });
    else if (need === 'lockfile' && !lockedFrom(dir, python ? pythonFolders : npmFolders))
      gaps.push({ path: manifest.path, reason: python ? 'unpinned' : 'no_lockfile' });
  }
  return gaps;
}

function isPyproject(filePath: string): boolean {
  return path.posix.basename(filePath) === 'pyproject.toml';
}

/**
 * What a manifest asks of the lockfiles around it: `lockfile` when a package.json declares a
 * dependency or a pyproject.toml declares one it does not pin, `none` when it declares nothing a
 * lockfile would pin, `unreadable` when it does not parse. The sync keeps this answer and not the
 * manifest's text, so a branch of many large manifests is not held in memory for the whole job.
 */
export type ManifestNeed = 'lockfile' | 'none' | 'unreadable';

export function manifestNeed(filePath: string, text: string): ManifestNeed {
  try {
    const declares = isPyproject(filePath)
      ? declaresUnpinnedPython(text)
      : declaresNpmDependencies(text);
    return declares ? 'lockfile' : 'none';
  } catch {
    return 'unreadable';
  }
}
