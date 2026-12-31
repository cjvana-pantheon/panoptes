// Deterministic multi-ecosystem lockfile and GitHub Actions workflow parser and delta extractor.
// Uses bounded byte/line budgets, spec-compliant YAML/TOML parsers, and treats repository inputs
// strictly as untrusted data.

import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { promisify } from 'node:util';
import { parse as parseToml } from 'smol-toml';
import { LineCounter, isMap, isPair, isScalar, isSeq, parseAllDocuments } from 'yaml';
import { PNPM_5_KEY, npmAlias, yarnClassicName } from '../inventory/parse.js';

const execFileAsync = promisify(execFile);

export type LockfileEcosystem = 'npm' | 'cargo' | 'pypi' | 'github-actions';

export type LockfileKind =
  | 'pnpm-lock'
  | 'pnpm-workspace'
  | 'package-lock'
  | 'yarn-lock'
  | 'cargo-lock'
  | 'uv-lock'
  | 'poetry-lock'
  | 'github-workflow';

export type DeltaKind =
  | 'added'
  | 'removed'
  | 'upgraded'
  | 'downgraded'
  | 'source_changed'
  | 'integrity_changed_same_version';

export type SemverJumpKind =
  'same_version' | 'patch' | 'minor' | 'major' | 'prerelease' | 'git_or_url';

export type ActionRefKind = 'sha' | 'floating_tag' | 'branch_or_mutable' | 'semver_tag';

/** Precision of a trailing GitHub Actions version comment (`# v7` vs `# v7.2.1`). */
export type ActionVersionCommentKind = 'exact_semver' | 'moving_major_minor' | 'none';

export interface ActionPinInfo {
  owner: string;
  repo: string;
  subpath: string | null;
  ref: string;
  pinnedBySha: boolean;
  refKind: ActionRefKind;
  versionComment: string | null;
  versionCommentKind?: ActionVersionCommentKind;
  line: number;
}

export interface LockedPackage {
  ecosystem: LockfileEcosystem;
  name: string;
  version: string;
  /** Primary normalized integrity digest (or joined sorted digests for multi-artifact ecosystems). */
  integrity: string | null;
  /** All normalized integrity digests sorted lexicographically. */
  integrities: readonly string[];
  /**
   * Addresses of the lockfile entries behind this package that have no digest, '' when an entry has
   * no address either. Set where one package stands for several entries: the digest of one entry
   * says nothing about another.
   */
  unverifiedUrls?: readonly string[];
  /** Resolved download/registry/git URL when recorded in the lockfile. */
  resolvedUrl: string | null;
  /** Lowercase hostname parsed from resolvedUrl, or null when local/absent. */
  sourceHost: string | null;
  /** True when sourced from git, direct tarball URL, or non-registry source. */
  isGitOrUrl: boolean;
  /** Install script indicator when recorded by the lockfile (e.g. package-lock hasInstallScript). */
  hasInstallScript: boolean | null;
  dev: boolean;
  optional: boolean;
  direct: boolean;
  /** Sorted peer/transitive dependency signature for detecting transitive graph drift. */
  peerSignature: string | null;
  /** Optional provenance/attestation hint when present in metadata. */
  hasAttestation: boolean | null;
  action?: ActionPinInfo;
  file?: string;
}

export interface DependencyDelta {
  ecosystem: LockfileEcosystem;
  lockfileKind: LockfileKind;
  file: string;
  name: string;
  kind: DeltaKind;
  semverJump: SemverJumpKind;
  before: LockedPackage | null;
  after: LockedPackage | null;
  integrityChanged: boolean;
  sourceChanged: boolean;
  installScriptAddedInLockfile: boolean;
  peerOrTransitiveChanged: boolean;
  actionOwnerChanged?: boolean;
  actionPreviousOwner?: string;
  /** Precision of the GitHub Actions version comment tag when a SHA pin changes. */
  actionTagPrecision?: ActionVersionCommentKind;
}

export const MAX_LOCKFILE_BYTES = 16 * 1024 * 1024;
export const MAX_LOCKFILE_LINES = 500_000;
export const MAX_PACKAGES_PER_LOCKFILE = 50_000;
const MAX_FIELD_LENGTH = 512;
const GIT_MAX_BUFFER = 16 * 1024 * 1024;
const GIT_TIMEOUT_MS = 30_000;

export const CANONICAL_REGISTRY_HOSTS: Readonly<Record<LockfileEcosystem, readonly string[]>> = {
  npm: ['registry.npmjs.org', 'registry.yarnpkg.com'],
  cargo: ['crates.io', 'index.crates.io', 'static.crates.io', 'github.com'],
  pypi: ['pypi.org', 'files.pythonhosted.org', 'pypi.python.org'],
  'github-actions': ['github.com'],
};

const FULL_SHA_RE = /^[0-9a-fA-F]{40}$/;
const FLOATING_MAJOR_OR_MINOR_RE = /^v?[0-9]+(?:\.[0-9]+)?$/;
const SEMVER_TAG_RE = /^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]{1,64})?$/;
const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/@^~-]{1,200}$/;

/**
 * Classifies a trailing GitHub Actions version comment tag (`# v7`, `# v7.2`, `# v7.2.1`).
 * Exact semver tags (`# v7.2.1`) are treated as immutable release pins; coarse major/minor
 * tags (`# v7`, `# v8`, `# v7.2`) are moving tags that routinely receive patch-pin SHA updates.
 */
export function classifyActionVersionComment(
  comment: string | null | undefined
): ActionVersionCommentKind {
  if (comment === null || comment === undefined) return 'none';
  const trimmed = comment.trim();
  if (trimmed === '') return 'none';
  if (SEMVER_TAG_RE.test(trimmed)) return 'exact_semver';
  if (FLOATING_MAJOR_OR_MINOR_RE.test(trimmed)) return 'moving_major_minor';
  return 'none';
}

function clampText(value: string, max = MAX_FIELD_LENGTH): string {
  const cleaned = value.includes('\0') ? value.replaceAll('\0', '') : value;
  let sliced = cleaned.length > max ? cleaned.slice(0, max) : cleaned;
  if (cleaned.length > max && sliced.length > 0) {
    const last = sliced.charCodeAt(sliced.length - 1);
    if (last >= 0xd800 && last <= 0xdbff) {
      sliced = sliced.slice(0, -1);
    }
  }
  return sliced.toWellFormed();
}

function unquoteScalar(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if (first === '"' && last === '"') {
      return trimmed.slice(1, -1).replaceAll('\\"', '"').replaceAll('\\\\', '\\');
    }
    if (first === "'" && last === "'") {
      return trimmed.slice(1, -1).replaceAll("''", "'");
    }
  }
  return trimmed;
}

const SCP_GIT_URL_RE = /^[a-zA-Z0-9._-]+@[^/\s]+:/;

function isUrlOrGitSpec(value: string): boolean {
  const trimmed = value.trim();
  const lower = trimmed.toLowerCase();
  return (
    lower.includes('://') ||
    lower.startsWith('git+') ||
    lower.startsWith('github:') ||
    lower.startsWith('gitlab:') ||
    lower.startsWith('bitbucket:') ||
    lower.startsWith('file:') ||
    lower.startsWith('link:') ||
    lower.startsWith('portal:') ||
    SCP_GIT_URL_RE.test(trimmed)
  );
}

function extractProtocolFromUrl(rawUrl: string): string | null {
  let candidate = rawUrl.trim();
  if (candidate === '') return null;
  if (candidate.startsWith('registry+')) candidate = candidate.slice('registry+'.length);
  else if (candidate.startsWith('sparse+')) candidate = candidate.slice('sparse+'.length);
  try {
    return new URL(candidate).protocol.toLowerCase();
  } catch {
    return null;
  }
}

export function extractHostFromUrl(rawUrl: string | null | undefined): string | null {
  if (rawUrl === null || rawUrl === undefined) return null;
  let candidate = rawUrl.trim();
  if (candidate === '') return null;
  if (candidate.startsWith('registry+')) candidate = candidate.slice('registry+'.length);
  else if (candidate.startsWith('sparse+')) candidate = candidate.slice('sparse+'.length);
  else if (candidate.startsWith('git+')) candidate = candidate.slice('git+'.length);
  try {
    const parsed = new URL(candidate);
    return parsed.hostname.toLowerCase();
  } catch {
    return null;
  }
}

export function isCanonicalSource(
  ecosystem: LockfileEcosystem,
  resolvedUrl: string | null,
  sourceHost: string | null,
  allowedRegistryHosts: readonly string[] = []
): boolean {
  if (resolvedUrl === null && sourceHost === null) return true;
  const allowedSet = new Set(
    allowedRegistryHosts.map((host) => host.trim().toLowerCase()).filter((host) => host !== '')
  );
  let effectiveHost = sourceHost?.trim().toLowerCase() ?? null;
  if (resolvedUrl !== null) {
    const trimmed = resolvedUrl.trim();
    const lower = trimmed.toLowerCase();
    if (
      lower.startsWith('git+') ||
      lower.startsWith('git://') ||
      lower.startsWith('ssh://') ||
      lower.startsWith('github:') ||
      lower.startsWith('gitlab:') ||
      lower.startsWith('bitbucket:') ||
      lower.startsWith('file:') ||
      lower.startsWith('link:') ||
      lower.startsWith('portal:') ||
      SCP_GIT_URL_RE.test(trimmed)
    ) {
      return false;
    }
    if (effectiveHost === null) {
      effectiveHost = extractHostFromUrl(trimmed);
    }
    // Non-empty resolvedUrl with no parsed hostname (e.g. relative tarball path) is non-canonical.
    if (effectiveHost === null) return false;
    // Canonical and allowed registries must use HTTPS (reject plaintext http:// and unknown schemes).
    if (extractProtocolFromUrl(trimmed) !== 'https:') return false;
    if (ecosystem === 'cargo') {
      if (
        lower === 'registry+https://github.com/rust-lang/crates.io-index' ||
        lower === 'sparse+https://index.crates.io/'
      ) {
        return true;
      }
      return allowedSet.has(effectiveHost);
    }
  }
  if (effectiveHost === null) return false;
  const canonical = CANONICAL_REGISTRY_HOSTS[ecosystem];
  if (canonical.includes(effectiveHost)) return true;
  return allowedSet.has(effectiveHost);
}

/** Detects lockfile or workflow kind from a repository-relative path. */
export function detectLockfileKind(filePath: string): LockfileKind | null {
  const normalized = filePath.replaceAll('\\', '/');
  const base = path.posix.basename(normalized);
  if (base === 'pnpm-lock.yaml') return 'pnpm-lock';
  if (base === 'pnpm-workspace.yaml') return 'pnpm-workspace';
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') return 'package-lock';
  if (base === 'yarn.lock') return 'yarn-lock';
  if (base === 'Cargo.lock') return 'cargo-lock';
  if (base === 'uv.lock') return 'uv-lock';
  if (base === 'poetry.lock') return 'poetry-lock';
  if (
    /^\.github\/workflows\/[^/]+\.ya?ml$/.test(normalized) ||
    /\/\.github\/workflows\/[^/]+\.ya?ml$/.test(normalized)
  ) {
    return 'github-workflow';
  }
  return null;
}

export function ecosystemForLockfileKind(kind: LockfileKind): LockfileEcosystem {
  switch (kind) {
    case 'pnpm-lock':
    case 'pnpm-workspace':
    case 'package-lock':
    case 'yarn-lock':
      return 'npm';
    case 'cargo-lock':
      return 'cargo';
    case 'uv-lock':
    case 'poetry-lock':
      return 'pypi';
    case 'github-workflow':
      return 'github-actions';
  }
}

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  fourth: number;
  post: number | null;
  prerelease: string | null;
  build: string | null;
  raw: string;
}

export function parseSemver(version: string): ParsedSemver | null {
  let text = version.trim();
  if (text === '') return null;
  if (text.startsWith('v') || text.startsWith('V')) text = text.slice(1);
  // Capture build metadata (+...)
  let build: string | null = null;
  const plusIdx = text.indexOf('+');
  if (plusIdx >= 0) {
    const rawBuild = text.slice(plusIdx + 1);
    build = rawBuild === '' ? null : rawBuild;
    text = text.slice(0, plusIdx);
  }
  // Split prerelease (-...) or PEP 440 suffix (a/b/rc/dev/post)
  let prerelease: string | null = null;
  let post: number | null = null;
  const dashIdx = text.indexOf('-');
  if (dashIdx >= 0) {
    const suffix = text.slice(dashIdx + 1);
    const postDash = /^post([0-9]*)$/i.exec(suffix);
    if (postDash !== null) {
      post = postDash[1] === '' || postDash[1] === undefined ? 0 : Number.parseInt(postDash[1], 10);
    } else {
      prerelease = suffix;
    }
    text = text.slice(0, dashIdx);
  }
  const parts = text.split('.');
  if (parts.length === 0 || parts.length > 5) return null;
  const nums: number[] = [];
  for (let i = 0; i < parts.length; i += 1) {
    const seg = parts[i] ?? '';
    if (seg === '') return null;
    if (i === parts.length - 1 && !/^[0-9]+$/.test(seg)) {
      const barePost = /^post([0-9]*)$/i.exec(seg);
      if (barePost !== null && nums.length > 0) {
        post =
          barePost[1] === '' || barePost[1] === undefined ? 0 : Number.parseInt(barePost[1], 10);
        continue;
      }
      const barePre = /^(a|b|rc|alpha|beta|dev)([0-9]*)$/i.exec(seg);
      if (barePre !== null && nums.length > 0) {
        prerelease = `${barePre[1] ?? ''}${barePre[2] ?? ''}`;
        continue;
      }
      // Handle PEP 440 suffix on the final numeric segment, e.g., 1.2.3rc1 or 1.2.3post1
      const match = /^([0-9]+)(a|b|rc|alpha|beta|dev|post)([0-9]*)$/i.exec(seg);
      if (match?.[1] === undefined) return null;
      const parsedNum = Number.parseInt(match[1], 10);
      if (!Number.isSafeInteger(parsedNum)) return null;
      nums.push(parsedNum);
      if (match[2]?.toLowerCase() === 'post') {
        post = match[3] === '' || match[3] === undefined ? 0 : Number.parseInt(match[3], 10);
      } else {
        prerelease = `${match[2] ?? ''}${match[3] ?? ''}`;
      }
      continue;
    }
    if (!/^[0-9]+$/.test(seg)) return null;
    const parsed = Number.parseInt(seg, 10);
    if (!Number.isSafeInteger(parsed)) return null;
    nums.push(parsed);
  }
  if (nums.length === 0 || nums.length > 4) return null;
  return {
    major: nums[0] ?? 0,
    minor: nums[1] ?? 0,
    patch: nums[2] ?? 0,
    fourth: nums[3] ?? 0,
    post,
    prerelease,
    build,
    raw: version,
  };
}

function comparePrerelease(a: string | null, b: string | null): -1 | 0 | 1 {
  if (a === null && b === null) return 0;
  if (a === null) return 1; // Release > prerelease
  if (b === null) return -1;
  const aParts = a.split('.');
  const bParts = b.split('.');
  const len = Math.max(aParts.length, bParts.length);
  for (let i = 0; i < len; i += 1) {
    const left = aParts[i];
    const right = bParts[i];
    if (left === undefined) return -1;
    if (right === undefined) return 1;
    if (left === right) continue;
    const leftNum = /^[0-9]+$/.test(left) ? Number.parseInt(left, 10) : null;
    const rightNum = /^[0-9]+$/.test(right) ? Number.parseInt(right, 10) : null;
    if (leftNum !== null && rightNum !== null) return leftNum < rightNum ? -1 : 1;
    if (leftNum !== null) return -1;
    if (rightNum !== null) return 1;
    return left < right ? -1 : 1;
  }
  return 0;
}

export function compareSemver(a: string, b: string): -1 | 0 | 1 | null {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (pa === null || pb === null) return null;
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;
  if (pa.fourth !== pb.fourth) return pa.fourth < pb.fourth ? -1 : 1;
  const preCmp = comparePrerelease(pa.prerelease, pb.prerelease);
  if (preCmp !== 0) return preCmp;
  if (pa.post !== pb.post) {
    if (pa.post === null) return -1;
    if (pb.post === null) return 1;
    return pa.post < pb.post ? -1 : 1;
  }
  return 0;
}

export function classifySemverJump(
  beforeVersion: string | null,
  afterVersion: string | null,
  isGitOrUrl = false
): SemverJumpKind {
  if (isGitOrUrl) return 'git_or_url';
  if (beforeVersion === null || afterVersion === null) return 'git_or_url';
  if (beforeVersion === afterVersion) return 'same_version';
  const pa = parseSemver(beforeVersion);
  const pb = parseSemver(afterVersion);
  if (pa === null || pb === null) return 'git_or_url';
  if (pa.major === pb.major && pa.minor === pb.minor && pa.patch === pb.patch) {
    if (pa.fourth !== pb.fourth) return 'patch';
    if (pa.prerelease !== pb.prerelease) return 'prerelease';
    if (pa.post !== pb.post) return 'patch';
    if (pa.build !== pb.build) return 'patch';
    return 'same_version';
  }
  if (pb.prerelease !== null) return 'prerelease';
  if (pa.major !== pb.major) return 'major';
  if (pa.minor !== pb.minor) return 'minor';
  return 'patch';
}

function normalizePypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

function splitBoundedLines(text: string): string[] {
  if (Buffer.byteLength(text, 'utf8') > MAX_LOCKFILE_BYTES) {
    throw new Error('lockfile exceeds maximum allowed byte budget');
  }
  const lines = text.split(/\r?\n/);
  if (lines.length > MAX_LOCKFILE_LINES) {
    throw new Error('lockfile exceeds maximum allowed line budget');
  }
  return lines;
}

function assertByteBudget(text: string, label = 'lockfile'): void {
  if (Buffer.byteLength(text, 'utf8') > MAX_LOCKFILE_BYTES) {
    throw new Error(`${label} exceeds maximum allowed byte budget`);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
}

function stringOf(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

function parseYamlDocumentsSafe(text: string, label = 'YAML lockfile'): unknown[] {
  assertByteBudget(text, label);
  const documents = parseAllDocuments(text, {
    prettyErrors: false,
    logLevel: 'silent',
    uniqueKeys: false,
  });
  const values: unknown[] = [];
  for (const doc of documents) {
    if (doc.errors.length > 0) throw new Error(`${label} is not valid YAML`);
    values.push(doc.toJS({ maxAliasCount: 50 }));
  }
  return values;
}

function parsePnpmPackageKey(rawKey: string): {
  name: string;
  version: string;
  peerSuffix: string | null;
  isUrlKey: boolean;
} | null {
  let key = rawKey.trim();
  let peerSuffix: string | null = null;
  const parenIdx = key.indexOf('(');
  if (parenIdx > 1) {
    peerSuffix = key.slice(parenIdx);
    key = key.slice(0, parenIdx);
  }
  // Lockfile 5: `/name/1.2.3`, its peers after a `_` (`/react-dom/17.0.2_react@17.0.2`).
  const five = PNPM_5_KEY.exec(key);
  if (five?.[1] !== undefined && five[2] !== undefined) {
    return { name: five[1], version: five[2], peerSuffix: five[3] ?? peerSuffix, isUrlKey: false };
  }
  if (key.startsWith('/')) key = key.slice(1);
  if (key === '') return null;
  const atIdx = key.indexOf('@', 1);
  if (atIdx > 0) {
    const name = key.slice(0, atIdx);
    const version = key.slice(atIdx + 1);
    const isUrlKey =
      version.includes('://') ||
      version.startsWith('github.com/') ||
      version.startsWith('git+') ||
      version.startsWith('file:') ||
      SCP_GIT_URL_RE.test(version);
    return { name, version, peerSuffix, isUrlKey };
  }
  // A lockfile 5 key that starts with a registry's host: `npm.example.com/name/1.2.3`.
  const slashIdx = key.lastIndexOf('/');
  if (slashIdx > 0) {
    return {
      name: key.slice(0, slashIdx),
      version: key.slice(slashIdx + 1),
      peerSuffix,
      isUrlKey: false,
    };
  }
  return null;
}

/**
 * Spec-compliant YAML parser for `pnpm-lock.yaml` (v5, v6, and v9, including multi-document
 * streams and multiline flow-map resolutions). Accumulates integrities across peer-suffixed
 * entries for the same `name@version` so a clean sibling never masks a tampered digest.
 */
export function parsePnpmLockfile(text: string, file = 'pnpm-lock.yaml'): LockedPackage[] {
  const docs = parseYamlDocumentsSafe(text, 'pnpm-lock.yaml');
  const directProd = new Set<string>();
  const directDev = new Set<string>();
  const directOptional = new Set<string>();

  interface RawPnpmPkg {
    name: string;
    version: string;
    integrities: Set<string>;
    unverifiedUrls: Set<string>;
    urls: Set<string>;
    gitUrl: string | null;
    dev: boolean;
    sawNonDev: boolean;
    optional: boolean;
    sawNonOptional: boolean;
    peerSuffixes: Set<string>;
    deps: Set<string>;
    isUrlKey: boolean;
    hasAttestation: boolean | null;
  }

  interface RawSnapshot {
    peerSuffixes: Set<string>;
    deps: Set<string>;
    sawOptionalTrue: boolean;
    sawNonOptional: boolean;
  }

  const pkgMap = new Map<string, RawPnpmPkg>();
  const snapshotDeps = new Map<string, RawSnapshot>();
  const patchedByKey = new Map<string, Set<string>>();
  // Lockfiles 5 and 6 flag each package: `dev: true` or `dev: false`, and no flag on one that both
  // groups install. Lockfile 9 has no flags at all.
  let hasDevFlags = false;

  const ensurePkg = (rawKey: string): RawPnpmPkg | null => {
    const parsed = parsePnpmPackageKey(rawKey);
    if (parsed === null) return null;
    const name = clampText(parsed.name);
    const version = clampText(parsed.version);
    const mapKey = `${name}@${version}`;
    let existing = pkgMap.get(mapKey);
    if (existing === undefined) {
      if (pkgMap.size >= MAX_PACKAGES_PER_LOCKFILE) return null;
      existing = {
        name,
        version,
        integrities: new Set<string>(),
        unverifiedUrls: new Set<string>(),
        urls: new Set<string>(),
        gitUrl: null,
        dev: false,
        sawNonDev: false,
        optional: false,
        sawNonOptional: false,
        peerSuffixes: new Set<string>(),
        deps: new Set<string>(),
        isUrlKey: parsed.isUrlKey,
        hasAttestation: null,
      };
      pkgMap.set(mapKey, existing);
    }
    if (parsed.peerSuffix !== null) existing.peerSuffixes.add(parsed.peerSuffix);
    if (parsed.isUrlKey) existing.isUrlKey = true;
    return existing;
  };

  for (const rawDoc of docs) {
    const doc = asRecord(rawDoc);

    // Root-level direct dependency groups (pnpm v6).
    for (const name of Object.keys(asRecord(doc.dependencies))) directProd.add(name);
    for (const name of Object.keys(asRecord(doc.devDependencies))) directDev.add(name);
    for (const name of Object.keys(asRecord(doc.optionalDependencies))) directOptional.add(name);

    // Workspace importers (pnpm v6/v9).
    for (const rawImporter of Object.values(asRecord(doc.importers))) {
      const importer = asRecord(rawImporter);
      for (const name of Object.keys(asRecord(importer.dependencies))) directProd.add(name);
      for (const name of Object.keys(asRecord(importer.devDependencies))) directDev.add(name);
      for (const name of Object.keys(asRecord(importer.optionalDependencies))) {
        directOptional.add(name);
      }
    }

    // Patched dependencies (pnpm v6/v9).
    for (const [patchKey, patchVal] of Object.entries(asRecord(doc.patchedDependencies))) {
      const patchPath = stringOf(asRecord(patchVal).path) ?? stringOf(patchVal);
      if (patchPath === undefined || patchPath.trim() === '') continue;
      const set = patchedByKey.get(patchKey) ?? new Set<string>();
      set.add(clampText(patchPath.trim()));
      patchedByKey.set(patchKey, set);
    }

    // Packages section.
    for (const [rawKey, rawEntry] of Object.entries(asRecord(doc.packages))) {
      const pkg = ensurePkg(rawKey);
      if (pkg === null) continue;
      const entry = asRecord(rawEntry);
      const resolution = asRecord(entry.resolution);
      const integrity = stringOf(resolution.integrity);
      if (integrity !== undefined && integrity.trim() !== '') {
        pkg.integrities.add(clampText(integrity.trim()));
      } else {
        const address = stringOf(resolution.tarball) ?? stringOf(resolution.repo) ?? '';
        pkg.unverifiedUrls.add(clampText(address.trim()));
      }
      const tarball = stringOf(resolution.tarball);
      if (tarball !== undefined && tarball.trim() !== '') {
        pkg.urls.add(clampText(tarball.trim()));
      }
      const registry = stringOf(resolution.registry);
      if (registry !== undefined && registry.trim() !== '') {
        pkg.urls.add(clampText(registry.trim()));
      }
      const repo = stringOf(resolution.repo);
      if (repo !== undefined && repo.trim() !== '') {
        const gitUrl = repo.trim().startsWith('git+') ? repo.trim() : `git+${repo.trim()}`;
        pkg.gitUrl = clampText(gitUrl);
        pkg.urls.add(pkg.gitUrl);
      } else if (stringOf(resolution.type) === 'git' && pkg.gitUrl === null) {
        pkg.gitUrl = 'git+unknown';
        pkg.urls.add(pkg.gitUrl);
      }
      if (typeof entry.dev === 'boolean') hasDevFlags = true;
      if (entry.dev === true) pkg.dev = true;
      else pkg.sawNonDev = true;
      if (entry.optional === true) pkg.optional = true;
      else pkg.sawNonOptional = true;

      for (const depField of ['dependencies', 'optionalDependencies'] as const) {
        for (const [depName, depVer] of Object.entries(asRecord(entry[depField]))) {
          const ver = stringOf(depVer);
          if (ver !== undefined) pkg.deps.add(`${depName}@${ver}`);
        }
      }
    }

    // Snapshots section (pnpm v9).
    for (const [rawKey, rawSnap] of Object.entries(asRecord(doc.snapshots))) {
      const parsed = parsePnpmPackageKey(rawKey);
      if (parsed === null) continue;
      const snapKey = `${clampText(parsed.name)}@${clampText(parsed.version)}`;
      let snap = snapshotDeps.get(snapKey);
      if (snap === undefined) {
        snap = {
          peerSuffixes: new Set<string>(),
          deps: new Set<string>(),
          sawOptionalTrue: false,
          sawNonOptional: false,
        };
        snapshotDeps.set(snapKey, snap);
      }
      if (parsed.peerSuffix !== null) snap.peerSuffixes.add(parsed.peerSuffix);
      const entry = asRecord(rawSnap);
      if (entry.optional === true) snap.sawOptionalTrue = true;
      else snap.sawNonOptional = true;
      for (const depField of ['dependencies', 'optionalDependencies'] as const) {
        for (const [depName, depVer] of Object.entries(asRecord(entry[depField]))) {
          const ver = stringOf(depVer);
          if (ver !== undefined) snap.deps.add(`${depName}@${ver}`);
        }
      }
    }
  }

  const results: LockedPackage[] = [];
  for (const [key, pkg] of pkgMap) {
    const snap = snapshotDeps.get(key);
    const peerSuffixList = [
      ...new Set([...pkg.peerSuffixes, ...(snap?.peerSuffixes ?? [])]),
    ].sort();
    const allDeps = [...new Set([...pkg.deps, ...(snap?.deps ?? [])])].sort();
    const patches = [
      ...new Set([...(patchedByKey.get(key) ?? []), ...(patchedByKey.get(pkg.name) ?? [])]),
    ].sort();
    const peerSigParts: string[] = [];
    if (peerSuffixList.length > 0) peerSigParts.push(`peers:${peerSuffixList.join(',')}`);
    if (allDeps.length > 0) peerSigParts.push(`deps:${allDeps.join(',')}`);
    if (patches.length > 0) peerSigParts.push(`patches:${patches.join(',')}`);
    const peerSignature = peerSigParts.length > 0 ? clampText(peerSigParts.join('|'), 1024) : null;

    const allUrls = [...pkg.urls];
    if (pkg.isUrlKey && allUrls.length === 0) {
      allUrls.push(pkg.version);
    }
    const nonCanonicalUrl =
      allUrls.find((url) => !isCanonicalSource('npm', url, extractHostFromUrl(url))) ?? null;
    const resolvedUrl = nonCanonicalUrl ?? allUrls[0] ?? null;
    const sourceHost = extractHostFromUrl(resolvedUrl);
    const isGitOrUrl =
      pkg.isUrlKey ||
      pkg.gitUrl !== null ||
      nonCanonicalUrl !== null ||
      (resolvedUrl !== null && !isCanonicalSource('npm', resolvedUrl, sourceHost));

    const sortedIntegrities = [...pkg.integrities].sort();
    const isDirectProd = directProd.has(pkg.name);
    const isDirectDev = directDev.has(pkg.name);
    const isDirectOpt = directOptional.has(pkg.name);
    const direct = isDirectProd || isDirectDev || isDirectOpt;
    // One entry stands for every peer variant, so it is dev only when each of them is.
    const dev = hasDevFlags
      ? pkg.dev && !pkg.sawNonDev
      : isDirectDev && !isDirectProd && !isDirectOpt;
    const optionalFromSnap = snap !== undefined && snap.sawOptionalTrue && !snap.sawNonOptional;
    const optional =
      (pkg.optional && !pkg.sawNonOptional) || optionalFromSnap || (isDirectOpt && !isDirectProd);

    results.push({
      ecosystem: 'npm',
      name: pkg.name,
      version: pkg.version,
      integrity: sortedIntegrities.length > 0 ? clampText(sortedIntegrities.join('|'), 1024) : null,
      integrities: sortedIntegrities,
      unverifiedUrls: [...pkg.unverifiedUrls].sort(),
      resolvedUrl,
      sourceHost,
      isGitOrUrl,
      hasInstallScript: null,
      dev,
      optional,
      direct,
      peerSignature,
      hasAttestation: pkg.hasAttestation,
      file,
    });
  }
  return results;
}

/**
 * Parser for `pnpm-workspace.yaml` capturing `overrides`, `patchedDependencies`, and `catalog` /
 * `catalogs` dependency pins (catching URL/git override hijacks and catalog typosquats).
 */
export function parsePnpmWorkspaceLockfile(
  text: string,
  file = 'pnpm-workspace.yaml'
): LockedPackage[] {
  const docs = parseYamlDocumentsSafe(text, 'pnpm-workspace.yaml');
  const results: LockedPackage[] = [];

  const pushSpec = (rawName: string, rawSpec: string, extraSig: string | null): void => {
    if (results.length >= MAX_PACKAGES_PER_LOCKFILE) return;
    const name = clampText(rawName.trim());
    const spec = clampText(rawSpec.trim());
    if (name === '' || spec === '') return;
    const urlSpec = isUrlOrGitSpec(spec) ? spec : null;
    const sourceHost = extractHostFromUrl(urlSpec);
    const isGitOrUrl = urlSpec !== null && !isCanonicalSource('npm', urlSpec, sourceHost);
    results.push({
      ecosystem: 'npm',
      name,
      version: spec,
      integrity: null,
      integrities: [],
      resolvedUrl: urlSpec,
      sourceHost,
      isGitOrUrl,
      hasInstallScript: null,
      dev: false,
      optional: false,
      direct: true,
      peerSignature: extraSig,
      hasAttestation: null,
      file,
    });
  };

  for (const rawDoc of docs) {
    const doc = asRecord(rawDoc);

    // Overrides: `pkg`, `pkg@selector`, or `parent>pkg@selector` -> target spec/URL.
    for (const [rawKey, rawVal] of Object.entries(asRecord(doc.overrides))) {
      const target = stringOf(rawVal);
      if (target === undefined) continue;
      const chevronIdx = rawKey.lastIndexOf('>');
      const child = chevronIdx >= 0 ? rawKey.slice(chevronIdx + 1).trim() : rawKey.trim();
      const atIdx = child.indexOf('@', 1);
      const pkgName = atIdx > 0 ? child.slice(0, atIdx) : child;
      pushSpec(pkgName, target, clampText(`override:${rawKey}`, 512));
    }

    // Patched dependencies.
    for (const [rawKey, rawVal] of Object.entries(asRecord(doc.patchedDependencies))) {
      const patchPath = stringOf(asRecord(rawVal).path) ?? stringOf(rawVal);
      if (patchPath === undefined) continue;
      const atIdx = rawKey.indexOf('@', 1);
      const pkgName = atIdx > 0 ? rawKey.slice(0, atIdx) : rawKey;
      const ver = atIdx > 0 ? rawKey.slice(atIdx + 1) : '*';
      pushSpec(pkgName, ver, clampText(`patch:${patchPath.trim()}`, 512));
    }

    // Default `catalog` and named `catalogs`.
    for (const [pkgName, rawVal] of Object.entries(asRecord(doc.catalog))) {
      const spec = stringOf(rawVal);
      if (spec !== undefined) pushSpec(pkgName, spec, 'catalog:default');
    }
    for (const [catName, rawCat] of Object.entries(asRecord(doc.catalogs))) {
      for (const [pkgName, rawVal] of Object.entries(asRecord(rawCat))) {
        const spec = stringOf(rawVal);
        if (spec !== undefined) pushSpec(pkgName, spec, clampText(`catalog:${catName}`, 512));
      }
    }
  }

  return results;
}

/**
 * Pure parser for `package-lock.json` (v2 and v3 `packages`, plus v1 `dependencies` fallback).
 */
export function parsePackageLockfile(text: string, file = 'package-lock.json'): LockedPackage[] {
  assertByteBudget(text, 'package-lock.json');
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error('package-lock.json is not valid JSON');
  }
  if (!isRecord(parsed)) return [];
  const packagesRaw = parsed.packages;
  const results: LockedPackage[] = [];

  if (isRecord(packagesRaw) && Object.keys(packagesRaw).length > 0) {
    const rootEntry = isRecord(packagesRaw['']) ? packagesRaw[''] : {};
    const directNames = new Set<string>();
    for (const groupKey of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      const group = rootEntry[groupKey];
      if (isRecord(group)) {
        for (const depName of Object.keys(group)) directNames.add(depName);
      }
    }

    for (const [pkgPath, rawEntry] of Object.entries(packagesRaw)) {
      if (results.length >= MAX_PACKAGES_PER_LOCKFILE) break;
      if (pkgPath === '' || !isRecord(rawEntry)) continue;
      if (rawEntry.link === true) continue;
      // Skip local workspace package definitions (entries outside any `node_modules/`).
      const nmIdx = pkgPath.lastIndexOf('node_modules/');
      if (nmIdx < 0) continue;
      const version = typeof rawEntry.version === 'string' ? clampText(rawEntry.version) : null;
      if (version === null || version === '') continue;
      const inferredName = pkgPath.slice(nmIdx + 'node_modules/'.length);
      const name = clampText(typeof rawEntry.name === 'string' ? rawEntry.name : inferredName);
      if (name === '') continue;

      const resolvedUrl =
        typeof rawEntry.resolved === 'string' && rawEntry.resolved.trim() !== ''
          ? clampText(rawEntry.resolved.trim())
          : null;
      const integrity =
        typeof rawEntry.integrity === 'string' && rawEntry.integrity.trim() !== ''
          ? clampText(rawEntry.integrity.trim())
          : null;
      const hasInstallScript = rawEntry.hasInstallScript === true;
      const dev = rawEntry.dev === true;
      const optional = rawEntry.optional === true || rawEntry.devOptional === true;
      const topLevel =
        pkgPath.startsWith('node_modules/') && !pkgPath.slice(13).includes('node_modules/');
      const direct = topLevel && directNames.has(name);
      const sourceHost = extractHostFromUrl(resolvedUrl);
      const isGitOrUrl = resolvedUrl !== null && !isCanonicalSource('npm', resolvedUrl, sourceHost);

      const depEntries: string[] = [];
      for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
        const sub = rawEntry[field];
        if (isRecord(sub)) {
          for (const [k, v] of Object.entries(sub)) {
            if (typeof v === 'string') depEntries.push(`${k}@${v}`);
          }
        }
      }
      depEntries.sort();
      const peerSignature = depEntries.length > 0 ? clampText(depEntries.join(','), 1024) : null;

      results.push({
        ecosystem: 'npm',
        name,
        version,
        integrity,
        integrities: integrity === null ? [] : [integrity],
        resolvedUrl,
        sourceHost,
        isGitOrUrl,
        hasInstallScript,
        dev,
        optional,
        direct,
        peerSignature,
        hasAttestation: null,
        file,
      });
    }
    return results;
  }

  // Fallback for lockfileVersion 1 (`dependencies` tree)
  const walkV1 = (deps: unknown, depth: number): void => {
    if (depth > 32 || !isRecord(deps)) return;
    for (const [name, rawEntry] of Object.entries(deps)) {
      if (results.length >= MAX_PACKAGES_PER_LOCKFILE) return;
      if (!isRecord(rawEntry)) continue;
      const written = typeof rawEntry.version === 'string' ? clampText(rawEntry.version) : null;
      // An alias keeps the package it installs in its version: `npm:lodash@4.17.20`.
      const alias = written === null ? undefined : npmAlias(written);
      const version = alias?.version ?? written;
      if (version !== null && version !== '') {
        const rawResolved =
          typeof rawEntry.resolved === 'string' && rawEntry.resolved.trim() !== ''
            ? clampText(rawEntry.resolved.trim())
            : null;
        // npm v1 stores git/tarball/file URLs directly in `version` when `resolved` is omitted.
        const resolvedUrl = rawResolved ?? (isUrlOrGitSpec(version) ? version : null);
        const integrity =
          typeof rawEntry.integrity === 'string' && rawEntry.integrity.trim() !== ''
            ? clampText(rawEntry.integrity.trim())
            : null;
        const sourceHost = extractHostFromUrl(resolvedUrl);
        results.push({
          ecosystem: 'npm',
          name: clampText(alias?.name ?? name),
          version,
          integrity,
          integrities: integrity === null ? [] : [integrity],
          resolvedUrl,
          sourceHost,
          isGitOrUrl: resolvedUrl !== null && !isCanonicalSource('npm', resolvedUrl, sourceHost),
          hasInstallScript: null,
          dev: rawEntry.dev === true,
          optional: rawEntry.optional === true,
          direct: depth === 0,
          peerSignature: null,
          hasAttestation: null,
          file,
        });
      }
      walkV1(rawEntry.dependencies, depth + 1);
    }
  };
  walkV1(parsed.dependencies, 0);
  return results;
}

function descriptorName(descriptor: string): string {
  const cleaned = unquoteScalar(descriptor);
  const at = cleaned.indexOf('@', 1);
  return at <= 0 ? cleaned : cleaned.slice(0, at);
}

/**
 * Parser for `yarn.lock` supporting both Yarn Berry (v2+/YAML with `__metadata`) and
 * Yarn Classic (v1). Accumulates integrities per `name@version` and tracks non-canonical sources.
 */
export function parseYarnLockfile(text: string, file = 'yarn.lock'): LockedPackage[] {
  assertByteBudget(text, 'yarn.lock');

  interface RawYarnPkg {
    name: string;
    version: string;
    integrities: Set<string>;
    unverifiedUrls: Set<string>;
    urls: Set<string>;
    deps: Set<string>;
    isGitOrUrl: boolean;
  }

  const pkgMap = new Map<string, RawYarnPkg>();
  const ensurePkg = (rawName: string, rawVersion: string): RawYarnPkg | null => {
    const name = clampText(rawName.trim());
    const version = clampText(rawVersion.trim());
    if (name === '' || version === '') return null;
    const key = `${name}@${version}`;
    let existing = pkgMap.get(key);
    if (existing === undefined) {
      if (pkgMap.size >= MAX_PACKAGES_PER_LOCKFILE) return null;
      existing = {
        name,
        version,
        integrities: new Set<string>(),
        unverifiedUrls: new Set<string>(),
        urls: new Set<string>(),
        deps: new Set<string>(),
        isGitOrUrl: false,
      };
      pkgMap.set(key, existing);
    }
    return existing;
  };

  if (/^__metadata:/m.test(text)) {
    const docs = parseYamlDocumentsSafe(text, 'yarn.lock');
    const doc = asRecord(docs[0]);
    for (const [key, rawVal] of Object.entries(doc)) {
      if (key === '__metadata') continue;
      const entry = asRecord(rawVal);
      const resolution = stringOf(entry.resolution) ?? '';
      if (resolution === '' || /@workspace:/.test(resolution)) continue;
      const version = stringOf(entry.version) ?? '';
      if (version === '') continue;
      const atIdx = resolution.indexOf('@', 1);
      const name = atIdx > 0 ? resolution.slice(0, atIdx) : descriptorName(key.split(',')[0] ?? '');
      const proto = atIdx > 0 ? resolution.slice(atIdx + 1) : '';
      const pkg = ensurePkg(name, version);
      if (pkg === null) continue;

      const checksum = stringOf(entry.checksum);
      if (checksum !== undefined && checksum.trim() !== '') {
        pkg.integrities.add(clampText(`sha512:${checksum.trim()}`));
      }
      if (proto !== '' && !proto.startsWith('npm:') && !proto.startsWith('patch:')) {
        pkg.urls.add(clampText(proto));
        pkg.isGitOrUrl = true;
      } else if (proto.startsWith('patch:')) {
        const innerMatch = /@([^#]+)/.exec(proto.slice('patch:'.length));
        const innerProto = innerMatch?.[1] ?? '';
        if (innerProto !== '' && !innerProto.startsWith('npm:')) {
          pkg.urls.add(clampText(innerProto));
          pkg.isGitOrUrl = true;
        }
        pkg.deps.add(`patch:${clampText(proto, 200)}`);
      }
      for (const depField of ['dependencies', 'optionalDependencies'] as const) {
        for (const [depName, depRange] of Object.entries(asRecord(entry[depField]))) {
          const range = stringOf(depRange);
          if (range !== undefined) pkg.deps.add(`${depName}@${range}`);
        }
      }
    }
  } else {
    // Yarn Classic (v1)
    const lines = splitBoundedLines(text);
    let curName = '';
    let curVersion = '';
    let curResolved: string | null = null;
    let curIntegrity: string | null = null;
    let curDeps: string[] = [];
    let inDeps = false;

    const flushClassic = (): void => {
      if (curName !== '' && curVersion !== '') {
        const pkg = ensurePkg(curName, curVersion);
        if (pkg !== null) {
          if (curIntegrity !== null) pkg.integrities.add(curIntegrity);
          else pkg.unverifiedUrls.add(curResolved ?? '');
          if (curResolved !== null) {
            pkg.urls.add(curResolved);
            if (!isCanonicalSource('npm', curResolved, extractHostFromUrl(curResolved))) {
              pkg.isGitOrUrl = true;
            }
          }
          for (const d of curDeps) pkg.deps.add(d);
        }
      }
      curName = '';
      curVersion = '';
      curResolved = null;
      curIntegrity = null;
      curDeps = [];
      inDeps = false;
    };

    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed === '' || trimmed.startsWith('#')) continue;
      if (!line.startsWith(' ') && !line.startsWith('\t')) {
        if (!trimmed.endsWith(':')) continue;
        flushClassic();
        const firstDesc = trimmed.slice(0, -1).split(',')[0] ?? '';
        curName = yarnClassicName(unquoteScalar(firstDesc));
        continue;
      }
      if (curName === '') continue;
      const indent = line.length - line.trimStart().length;
      if (indent <= 2) {
        inDeps = trimmed === 'dependencies:' || trimmed === 'optionalDependencies:';
        const verMatch = /^version\s+(\S.*)$/.exec(trimmed);
        if (verMatch?.[1] !== undefined) {
          curVersion = clampText(unquoteScalar(verMatch[1]));
          continue;
        }
        const resMatch = /^resolved\s+(\S.*)$/.exec(trimmed);
        if (resMatch?.[1] !== undefined) {
          const full = unquoteScalar(resMatch[1]);
          const hashIdx = full.indexOf('#');
          curResolved = clampText(hashIdx >= 0 ? full.slice(0, hashIdx) : full);
          if (hashIdx >= 0 && curIntegrity === null) {
            const frag = full.slice(hashIdx + 1).trim();
            if (frag !== '') curIntegrity = clampText(`sha1:${frag}`);
          }
          continue;
        }
        const intMatch = /^integrity\s+(\S.*)$/.exec(trimmed);
        if (intMatch?.[1] !== undefined) {
          curIntegrity = clampText(unquoteScalar(intMatch[1]));
        }
        continue;
      }
      if (inDeps) {
        const depMatch = /^("[^"]+"|\S+)\s+(\S.*)$/.exec(trimmed);
        if (depMatch?.[1] !== undefined && depMatch[2] !== undefined) {
          curDeps.push(`${unquoteScalar(depMatch[1])}@${unquoteScalar(depMatch[2])}`);
        }
      }
    }
    flushClassic();
  }

  const results: LockedPackage[] = [];
  for (const pkg of pkgMap.values()) {
    const sortedIntegrities = [...pkg.integrities].sort();
    const urls = [...pkg.urls];
    const nonCanonicalUrl =
      urls.find((url) => !isCanonicalSource('npm', url, extractHostFromUrl(url))) ?? null;
    const resolvedUrl = nonCanonicalUrl ?? urls[0] ?? null;
    const sourceHost = extractHostFromUrl(resolvedUrl);
    const isGitOrUrl =
      pkg.isGitOrUrl ||
      nonCanonicalUrl !== null ||
      (resolvedUrl !== null && !isCanonicalSource('npm', resolvedUrl, sourceHost));
    const sortedDeps = [...pkg.deps].sort();
    results.push({
      ecosystem: 'npm',
      name: pkg.name,
      version: pkg.version,
      integrity: sortedIntegrities.length > 0 ? clampText(sortedIntegrities.join('|'), 1024) : null,
      integrities: sortedIntegrities,
      unverifiedUrls: [...pkg.unverifiedUrls].sort(),
      resolvedUrl,
      sourceHost,
      isGitOrUrl,
      hasInstallScript: null,
      dev: false,
      optional: false,
      direct: false,
      peerSignature: sortedDeps.length > 0 ? clampText(sortedDeps.join(','), 1024) : null,
      hasAttestation: null,
      file,
    });
  }
  return results;
}

/**
 * Spec-compliant TOML parser for `Cargo.lock` (v2/v3/v4, including legacy `[metadata]` checksums,
 * quoted keys containing `=`, and inline comments).
 */
export function parseCargoLockfile(text: string, file = 'Cargo.lock'): LockedPackage[] {
  assertByteBudget(text, 'Cargo.lock');
  const parsed = asRecord(parseToml(text));
  const legacyChecksums = new Map<string, string>();

  for (const [key, val] of Object.entries(asRecord(parsed.metadata))) {
    if (!key.startsWith('checksum ') || typeof val !== 'string') continue;
    const parts = key.split(' ');
    if (parts[1] !== undefined && parts[2] !== undefined) {
      legacyChecksums.set(`${parts[1]}@${parts[2]}`, clampText(val.trim()));
    }
  }

  const rawPkgs = Array.isArray(parsed.package) ? parsed.package : [];
  const results: LockedPackage[] = [];
  for (const rawEntry of rawPkgs) {
    if (results.length >= MAX_PACKAGES_PER_LOCKFILE) break;
    const entry = asRecord(rawEntry);
    const name = stringOf(entry.name);
    const version = stringOf(entry.version);
    const source = stringOf(entry.source);
    // Workspace-local crates carry no source field in Cargo.lock.
    if (name === undefined || version === undefined || source === undefined) continue;
    const cleanName = clampText(name);
    const cleanVersion = clampText(version);
    const cleanSource = clampText(source);
    if (cleanName === '' || cleanVersion === '') continue;

    const rawChecksum = stringOf(entry.checksum);
    const checksum =
      rawChecksum !== undefined && rawChecksum.trim() !== ''
        ? clampText(rawChecksum.trim())
        : (legacyChecksums.get(`${cleanName}@${cleanVersion}`) ?? null);
    const integrity = checksum === null ? null : `sha256:${checksum}`;
    const sourceHost = extractHostFromUrl(cleanSource);
    const isGitOrUrl =
      cleanSource.startsWith('git+') || !isCanonicalSource('cargo', cleanSource, sourceHost);
    const deps = Array.isArray(entry.dependencies)
      ? entry.dependencies
          .filter((d): d is string => typeof d === 'string' && d.trim() !== '')
          .map((d) => clampText(d.trim()))
          .sort()
      : [];

    results.push({
      ecosystem: 'cargo',
      name: cleanName,
      version: cleanVersion,
      integrity,
      integrities: integrity === null ? [] : [integrity],
      resolvedUrl: cleanSource,
      sourceHost,
      isGitOrUrl,
      hasInstallScript: null,
      dev: false,
      optional: false,
      direct: false,
      peerSignature: deps.length > 0 ? clampText(deps.join(','), 1024) : null,
      hasAttestation: null,
      file,
    });
  }
  return results;
}

const UV_LOCAL_SOURCE_KEYS = ['editable', 'virtual', 'path', 'directory'];

/**
 * Spec-compliant TOML parser for `uv.lock` (extracts packages, versions, source registry/git/url,
 * single-line and multiline wheel/sdist arrays, `[[package.dependencies]]`, and full SHA-256 sets).
 */
export function parseUvLockfile(text: string, file = 'uv.lock'): LockedPackage[] {
  assertByteBudget(text, 'uv.lock');
  const parsed = asRecord(parseToml(text));
  const rawPkgs = Array.isArray(parsed.package) ? parsed.package : [];
  const results: LockedPackage[] = [];

  for (const rawEntry of rawPkgs) {
    if (results.length >= MAX_PACKAGES_PER_LOCKFILE) break;
    const entry = asRecord(rawEntry);
    const name = stringOf(entry.name);
    const version = stringOf(entry.version);
    if (name === undefined || version === undefined || name === '' || version === '') continue;

    const source = asRecord(entry.source);
    if (UV_LOCAL_SOURCE_KEYS.some((localKey) => source[localKey] !== undefined)) continue;

    let sourceUrl: string | null = null;
    let sourceIsGitOrUrl = false;
    const git = stringOf(source.git);
    const url = stringOf(source.url);
    const registry = stringOf(source.registry);
    if (git !== undefined && git.trim() !== '') {
      const trimmedGit = git.trim();
      sourceUrl = clampText(trimmedGit.startsWith('git+') ? trimmedGit : `git+${trimmedGit}`);
      sourceIsGitOrUrl = true;
    } else if (url !== undefined && url.trim() !== '') {
      sourceUrl = clampText(url.trim());
      sourceIsGitOrUrl = true;
    } else if (registry !== undefined && registry.trim() !== '') {
      sourceUrl = clampText(registry.trim());
    }

    const hashes: string[] = [];
    const artifactUrls: string[] = [];
    const ingestArtifact = (rawArtifact: unknown): void => {
      const artifact = asRecord(rawArtifact);
      const hash = stringOf(artifact.hash);
      if (hash !== undefined && hash.trim() !== '') hashes.push(clampText(hash.trim()));
      const artUrl = stringOf(artifact.url);
      if (artUrl !== undefined && artUrl.trim() !== '') artifactUrls.push(clampText(artUrl.trim()));
    };

    if (isRecord(entry.sdist)) ingestArtifact(entry.sdist);
    if (Array.isArray(entry.wheels)) {
      for (const wheel of entry.wheels) ingestArtifact(wheel);
    }

    const deps: string[] = [];
    if (Array.isArray(entry.dependencies)) {
      for (const rawDep of entry.dependencies) {
        const depName = stringOf(asRecord(rawDep).name);
        if (depName !== undefined && depName.trim() !== '') {
          deps.push(normalizePypiName(clampText(depName.trim())));
        }
      }
    }

    const sortedHashes = [...new Set(hashes)].sort();
    const resolvedUrl = sourceUrl ?? artifactUrls[0] ?? null;
    const sourceHost = extractHostFromUrl(resolvedUrl);
    const nonCanonicalArtifact = artifactUrls.some(
      (artUrl) => !isCanonicalSource('pypi', artUrl, extractHostFromUrl(artUrl))
    );
    const isGitOrUrl =
      sourceIsGitOrUrl ||
      nonCanonicalArtifact ||
      (resolvedUrl !== null && !isCanonicalSource('pypi', resolvedUrl, sourceHost));
    const effectiveUrl = nonCanonicalArtifact
      ? (artifactUrls.find(
          (artUrl) => !isCanonicalSource('pypi', artUrl, extractHostFromUrl(artUrl))
        ) ?? resolvedUrl)
      : resolvedUrl;
    const effectiveHost = extractHostFromUrl(effectiveUrl);
    const sortedDeps = [...new Set(deps)].sort();

    results.push({
      ecosystem: 'pypi',
      name: normalizePypiName(clampText(name)),
      version: clampText(version),
      integrity: sortedHashes.length > 0 ? clampText(sortedHashes.join('|'), 1024) : null,
      integrities: sortedHashes,
      resolvedUrl: effectiveUrl,
      sourceHost: effectiveHost,
      isGitOrUrl,
      hasInstallScript: null,
      dev: false,
      optional: false,
      direct: false,
      peerSignature: sortedDeps.length > 0 ? clampText(sortedDeps.join(','), 1024) : null,
      hasAttestation: null,
      file,
    });
  }

  return results;
}

/**
 * Spec-compliant TOML parser for `poetry.lock` (Poetry v1 and v2, including `[package.source]`,
 * `[package.dependencies.<dep>]`, `[[package.dependencies.<dep>]]`, inline `files = [...]`,
 * and legacy `[metadata.files]`).
 */
export function parsePoetryLockfile(text: string, file = 'poetry.lock'): LockedPackage[] {
  assertByteBudget(text, 'poetry.lock');
  const parsed = asRecord(parseToml(text));
  const legacyFiles = new Map<string, string[]>();

  const metadataFiles = asRecord(asRecord(parsed.metadata).files);
  for (const [rawPkgKey, rawList] of Object.entries(metadataFiles)) {
    if (!Array.isArray(rawList)) continue;
    const pkgKey = normalizePypiName(clampText(rawPkgKey));
    const hashes: string[] = [];
    for (const item of rawList) {
      const hash = stringOf(asRecord(item).hash);
      if (hash !== undefined && hash.trim() !== '') hashes.push(clampText(hash.trim()));
    }
    if (hashes.length > 0) legacyFiles.set(pkgKey, hashes);
  }

  const rawPkgs = Array.isArray(parsed.package) ? parsed.package : [];
  const results: LockedPackage[] = [];

  for (const rawEntry of rawPkgs) {
    if (results.length >= MAX_PACKAGES_PER_LOCKFILE) break;
    const entry = asRecord(rawEntry);
    const name = stringOf(entry.name);
    const version = stringOf(entry.version);
    if (name === undefined || version === undefined || name === '' || version === '') continue;

    const source = asRecord(entry.source);
    const sourceType = stringOf(source.type) ?? null;
    const rawSourceUrl = stringOf(source.url) ?? null;
    if (sourceType === 'directory' || sourceType === 'file') continue;

    const normalizedName = normalizePypiName(clampText(name));
    const hashes: string[] = [];
    if (Array.isArray(entry.files)) {
      for (const item of entry.files) {
        const hash = stringOf(asRecord(item).hash);
        if (hash !== undefined && hash.trim() !== '') hashes.push(clampText(hash.trim()));
      }
    }
    const mergedHashes = [
      ...new Set([...hashes, ...(legacyFiles.get(normalizedName) ?? [])]),
    ].sort();

    const cleanSourceUrl =
      rawSourceUrl !== null && rawSourceUrl.trim() !== '' ? clampText(rawSourceUrl.trim()) : null;
    const resolvedUrl =
      sourceType === 'git' && cleanSourceUrl !== null && !cleanSourceUrl.startsWith('git+')
        ? `git+${cleanSourceUrl}`
        : cleanSourceUrl;
    const sourceHost = extractHostFromUrl(resolvedUrl);
    const isGitOrUrl =
      sourceType === 'git' ||
      sourceType === 'url' ||
      (resolvedUrl !== null && !isCanonicalSource('pypi', resolvedUrl, sourceHost));

    const deps = Object.keys(asRecord(entry.dependencies))
      .map((depKey) => normalizePypiName(clampText(depKey)))
      .sort();

    let dev = false;
    if (Array.isArray(entry.groups)) {
      dev = !entry.groups.includes('main');
    } else if (stringOf(entry.category) === 'dev') {
      dev = true;
    }

    results.push({
      ecosystem: 'pypi',
      name: normalizedName,
      version: clampText(version),
      integrity: mergedHashes.length > 0 ? clampText(mergedHashes.join('|'), 1024) : null,
      integrities: mergedHashes,
      resolvedUrl,
      sourceHost,
      isGitOrUrl,
      hasInstallScript: null,
      dev,
      optional: entry.optional === true,
      direct: false,
      peerSignature: deps.length > 0 ? clampText(deps.join(','), 1024) : null,
      hasAttestation: null,
      file,
    });
  }
  return results;
}

function classifyActionRef(ref: string): ActionRefKind {
  if (FULL_SHA_RE.test(ref)) return 'sha';
  if (FLOATING_MAJOR_OR_MINOR_RE.test(ref)) return 'floating_tag';
  if (SEMVER_TAG_RE.test(ref)) return 'semver_tag';
  return 'branch_or_mutable';
}

const WORKFLOW_NON_ACTION_MAP_KEYS = new Set([
  'with',
  'env',
  'inputs',
  'outputs',
  'secrets',
  'defaults',
]);
const MAX_WORKFLOW_AST_NODES = 200_000;

function firstCommentToken(rawComment: string | null | undefined): string | undefined {
  if (rawComment === null || rawComment === undefined) return undefined;
  const trimmed = rawComment.trim();
  if (trimmed === '') return undefined;
  const token = /^(\S+)/.exec(trimmed)?.[1];
  return token;
}

function trailingCommentTokenFromLine(
  rawLine: string,
  startColZeroBased: number
): string | undefined {
  let inSingle = false;
  let inDouble = false;
  const start = Math.max(0, startColZeroBased);
  for (let i = start; i < rawLine.length; i += 1) {
    const ch = rawLine[i];
    if (ch === '\\' && inDouble && i + 1 < rawLine.length) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) {
      return firstCommentToken(rawLine.slice(i + 1));
    }
  }
  return undefined;
}

/**
 * YAML AST parser for `.github/workflows/*.yml` `uses:` action references.
 * Skips `run: |` script heredocs and captures flow maps (`- { uses: ... }`), multiline
 * `uses:\n  ...`, quoted `"uses": ...`, and trailing `# vX.Y.Z` version comments.
 */
export function parseWorkflowActions(
  text: string,
  file = '.github/workflows/ci.yml'
): LockedPackage[] {
  const rawLines = splitBoundedLines(text);
  const lineCounter = new LineCounter();
  const docs = parseAllDocuments(text, {
    lineCounter,
    prettyErrors: false,
    logLevel: 'silent',
    uniqueKeys: false,
  });

  const results: LockedPackage[] = [];
  let visitedNodes = 0;

  const recordUses = (rawTarget: string, lineNo: number, rawComment: string | undefined): void => {
    const target = rawTarget.trim();
    if (
      target === '' ||
      target.startsWith('./') ||
      target.startsWith('../') ||
      target.startsWith('docker://')
    ) {
      return;
    }
    const atIdx = target.lastIndexOf('@');
    if (atIdx <= 0) return;
    const ref = clampText(target.slice(atIdx + 1));
    const repoSpec = target.slice(0, atIdx);
    const parts = repoSpec.split('/');
    const owner = parts[0] ?? '';
    const repo = parts[1] ?? '';
    if (parts.length < 2 || owner === '' || repo === '') return;
    const subpath = parts.length > 2 ? clampText(parts.slice(2).join('/')) : null;
    const refKind = classifyActionRef(ref);
    const pinnedBySha = refKind === 'sha';
    const versionCommentKind = classifyActionVersionComment(rawComment);
    const versionComment =
      rawComment !== undefined && versionCommentKind !== 'none' ? clampText(rawComment) : null;

    const fullName = subpath === null ? `${owner}/${repo}` : `${owner}/${repo}/${subpath}`;
    const resolvedUrl = `https://github.com/${owner}/${repo}`;
    results.push({
      ecosystem: 'github-actions',
      name: clampText(fullName),
      version: versionComment ?? ref,
      integrity: pinnedBySha ? `sha1:${ref.toLowerCase()}` : null,
      integrities: pinnedBySha ? [`sha1:${ref.toLowerCase()}`] : [],
      resolvedUrl,
      sourceHost: 'github.com',
      isGitOrUrl: true,
      hasInstallScript: null,
      dev: false,
      optional: false,
      direct: true,
      peerSignature: null,
      hasAttestation: null,
      action: {
        owner: clampText(owner),
        repo: clampText(repo),
        subpath,
        ref,
        pinnedBySha,
        refKind,
        versionComment,
        versionCommentKind,
        line: lineNo,
      },
      file,
    });
  };

  const walk = (node: unknown): void => {
    if (
      node === null ||
      node === undefined ||
      visitedNodes >= MAX_WORKFLOW_AST_NODES ||
      results.length >= MAX_PACKAGES_PER_LOCKFILE
    ) {
      return;
    }
    visitedNodes += 1;

    if (isMap(node)) {
      for (const item of node.items) {
        if (results.length >= MAX_PACKAGES_PER_LOCKFILE) break;
        if (!isPair(item)) continue;
        const keyStr =
          isScalar(item.key) && typeof item.key.value === 'string' ? item.key.value : '';
        if (keyStr === 'uses' && isScalar(item.value) && typeof item.value.value === 'string') {
          const range = item.value.range;
          const startPos =
            range !== null && range !== undefined ? lineCounter.linePos(range[0]) : null;
          const endPos =
            range !== null && range !== undefined ? lineCounter.linePos(range[1]) : null;
          const lineNo = startPos?.line ?? 1;
          const endLineNo = endPos?.line ?? lineNo;
          const rawLine = rawLines[endLineNo - 1] ?? '';
          const rawComment =
            firstCommentToken(item.value.comment) ??
            (node.flow ? firstCommentToken(node.comment) : undefined) ??
            trailingCommentTokenFromLine(rawLine, (endPos?.col ?? 1) - 1);
          recordUses(item.value.value, lineNo, rawComment);
          continue;
        }
        if (WORKFLOW_NON_ACTION_MAP_KEYS.has(keyStr.toLowerCase())) continue;
        walk(item.value);
      }
      return;
    }

    if (isSeq(node)) {
      for (const item of node.items) {
        if (results.length >= MAX_PACKAGES_PER_LOCKFILE) break;
        walk(item);
      }
    }
  };

  for (const doc of docs) {
    walk(doc.contents);
  }
  return results;
}

export function parseLockfile(kind: LockfileKind, text: string, file?: string): LockedPackage[] {
  switch (kind) {
    case 'pnpm-lock':
      return parsePnpmLockfile(text, file ?? 'pnpm-lock.yaml');
    case 'pnpm-workspace':
      return parsePnpmWorkspaceLockfile(text, file ?? 'pnpm-workspace.yaml');
    case 'package-lock':
      return parsePackageLockfile(text, file ?? 'package-lock.json');
    case 'yarn-lock':
      return parseYarnLockfile(text, file ?? 'yarn.lock');
    case 'cargo-lock':
      return parseCargoLockfile(text, file ?? 'Cargo.lock');
    case 'uv-lock':
      return parseUvLockfile(text, file ?? 'uv.lock');
    case 'poetry-lock':
      return parsePoetryLockfile(text, file ?? 'poetry.lock');
    case 'github-workflow':
      return parseWorkflowActions(text, file ?? '.github/workflows/ci.yml');
  }
}

function integritiesDigest(pkg: LockedPackage): string | null {
  if (pkg.integrities.length > 0) {
    const sorted = pkg.integrities.length === 1 ? pkg.integrities : [...pkg.integrities].sort();
    return createHash('sha256').update(sorted.join('\0')).digest('hex');
  }
  return pkg.integrity;
}

function exactSignature(pkg: LockedPackage): string {
  return JSON.stringify([
    pkg.version,
    integritiesDigest(pkg),
    pkg.unverifiedUrls ?? [],
    pkg.resolvedUrl,
    pkg.hasInstallScript,
    pkg.peerSignature,
    pkg.action?.ref ?? null,
    pkg.action?.owner ?? null,
    pkg.action?.versionComment ?? null,
  ]);
}

function sameIntegrity(a: LockedPackage, b: LockedPackage): boolean {
  if (a.integrities.length > 0 || b.integrities.length > 0) {
    if (a.integrities.length !== b.integrities.length) return false;
    const aSorted = a.integrities.length === 1 ? a.integrities : [...a.integrities].sort();
    const bSorted = b.integrities.length === 1 ? b.integrities : [...b.integrities].sort();
    for (let i = 0; i < aSorted.length; i += 1) {
      if (aSorted[i] !== bSorted[i]) return false;
    }
    return true;
  }
  return a.integrity === b.integrity;
}

/** True when an entry behind `after` has no digest, and an address no such entry had `before`. */
function hasNewUnverifiedUrl(before: LockedPackage, after: LockedPackage): boolean {
  const known = new Set(before.unverifiedUrls);
  return (after.unverifiedUrls ?? []).some((url) => !known.has(url));
}

function digestAlgorithm(integrity: string): string {
  return /^[a-z0-9]+/i.exec(integrity)?.[0].toLowerCase() ?? '';
}

/**
 * Finds the entry a further copy of a known npm version changed from. That version has one tarball,
 * so a digest that no old entry of it has is a change, and so is a new address without one. A digest
 * of another algorithm cannot be compared.
 */
function changedCopyOf(
  list: readonly LockedPackage[]
): (pkg: LockedPackage) => LockedPackage | null {
  const byVersion = new Map<
    string,
    {
      first: LockedPackage;
      digests: Set<string>;
      algorithms: Set<string>;
      urls: Set<string | null>;
    }
  >();
  for (const pkg of list) {
    let known = byVersion.get(pkg.version);
    if (known === undefined) {
      known = { first: pkg, digests: new Set(), algorithms: new Set(), urls: new Set([null]) };
      byVersion.set(pkg.version, known);
    }
    for (const digest of pkg.integrities) {
      known.digests.add(digest);
      known.algorithms.add(digestAlgorithm(digest));
    }
    known.urls.add(pkg.resolvedUrl);
  }
  return (pkg) => {
    const known = byVersion.get(pkg.version);
    if (known === undefined || known.digests.size === 0) return null;
    const changed =
      pkg.integrities.length === 0
        ? !known.urls.has(pkg.resolvedUrl)
        : pkg.integrities.some(
            (digest) => !known.digests.has(digest) && known.algorithms.has(digestAlgorithm(digest))
          );
    return changed ? known.first : null;
  };
}

function diffWorkflowPackages(
  beforePkgs: readonly LockedPackage[],
  afterPkgs: readonly LockedPackage[],
  file: string
): DependencyDelta[] {
  const deltas: DependencyDelta[] = [];
  const beforePool = [...beforePkgs];
  const afterPool = [...afterPkgs];

  // 1. Remove exact unchanged matches (same action name + same ref + same comment).
  const matchedBefore = new Set<number>();
  const matchedAfter = new Set<number>();
  for (let ai = 0; ai < afterPool.length; ai += 1) {
    const a = afterPool[ai];
    if (a === undefined) continue;
    for (let bi = 0; bi < beforePool.length; bi += 1) {
      if (matchedBefore.has(bi)) continue;
      const b = beforePool[bi];
      if (b === undefined) continue;
      if (
        b.name.toLowerCase() === a.name.toLowerCase() &&
        exactSignature(b) === exactSignature(a)
      ) {
        matchedBefore.add(bi);
        matchedAfter.add(ai);
        break;
      }
    }
  }

  // 2. Pair same action `owner/repo[/subpath]` with changed ref / SHA / tag.
  for (let ai = 0; ai < afterPool.length; ai += 1) {
    if (matchedAfter.has(ai)) continue;
    const a = afterPool[ai];
    if (a === undefined) continue;
    for (let bi = 0; bi < beforePool.length; bi += 1) {
      if (matchedBefore.has(bi)) continue;
      const b = beforePool[bi];
      if (b === undefined) continue;
      if (b.name.toLowerCase() !== a.name.toLowerCase()) continue;
      matchedBefore.add(bi);
      matchedAfter.add(ai);

      const bAct = b.action;
      const aAct = a.action;
      const sameTagDifferentSha =
        bAct !== undefined &&
        aAct !== undefined &&
        bAct.pinnedBySha &&
        aAct.pinnedBySha &&
        bAct.ref.toLowerCase() !== aAct.ref.toLowerCase() &&
        bAct.versionComment !== null &&
        bAct.versionComment === aAct.versionComment;

      const shaMutatedWithoutTag =
        bAct !== undefined &&
        aAct !== undefined &&
        bAct.pinnedBySha &&
        aAct.pinnedBySha &&
        bAct.ref.toLowerCase() !== aAct.ref.toLowerCase() &&
        aAct.versionComment === null;

      const integrityChanged = !sameIntegrity(b, a);
      const cmp =
        bAct?.versionComment !== null &&
        aAct?.versionComment !== null &&
        bAct !== undefined &&
        aAct !== undefined
          ? compareSemver(bAct.versionComment, aAct.versionComment)
          : compareSemver(b.version, a.version);

      let kind: DeltaKind = 'source_changed';
      let semverJump: SemverJumpKind = 'git_or_url';
      if (sameTagDifferentSha) {
        kind = 'integrity_changed_same_version';
        semverJump = 'same_version';
      } else if (shaMutatedWithoutTag) {
        kind = 'source_changed';
        semverJump = 'git_or_url';
      } else if (cmp !== null && cmp !== 0) {
        kind = cmp < 0 ? 'upgraded' : 'downgraded';
        semverJump = classifySemverJump(
          bAct?.versionComment ?? b.version,
          aAct?.versionComment ?? a.version,
          false
        );
      }

      const actionTagPrecision = classifyActionVersionComment(
        aAct?.versionComment ?? bAct?.versionComment
      );

      deltas.push({
        ecosystem: 'github-actions',
        lockfileKind: 'github-workflow',
        file,
        name: a.name,
        kind,
        semverJump,
        before: b,
        after: a,
        integrityChanged,
        sourceChanged: bAct?.ref !== aAct?.ref,
        installScriptAddedInLockfile: false,
        peerOrTransitiveChanged: false,
        actionTagPrecision,
      });
      break;
    }
  }

  // 3. Detect owner transfer / fork hijack: same repo name (and optional subpath), different owner!
  for (let ai = 0; ai < afterPool.length; ai += 1) {
    if (matchedAfter.has(ai)) continue;
    const a = afterPool[ai];
    if (a === undefined || a.action === undefined) continue;
    for (let bi = 0; bi < beforePool.length; bi += 1) {
      if (matchedBefore.has(bi)) continue;
      const b = beforePool[bi];
      if (b === undefined || b.action === undefined) continue;
      if (
        b.action.repo.toLowerCase() === a.action.repo.toLowerCase() &&
        b.action.subpath === a.action.subpath &&
        b.action.owner.toLowerCase() !== a.action.owner.toLowerCase()
      ) {
        matchedBefore.add(bi);
        matchedAfter.add(ai);
        deltas.push({
          ecosystem: 'github-actions',
          lockfileKind: 'github-workflow',
          file,
          name: a.name,
          kind: 'source_changed',
          semverJump: 'git_or_url',
          before: b,
          after: a,
          integrityChanged: !sameIntegrity(b, a),
          sourceChanged: true,
          installScriptAddedInLockfile: false,
          peerOrTransitiveChanged: false,
          actionOwnerChanged: true,
          actionPreviousOwner: b.action.owner,
        });
        break;
      }
    }
  }

  // 4. Remaining newly added or removed actions.
  for (let ai = 0; ai < afterPool.length; ai += 1) {
    if (matchedAfter.has(ai)) continue;
    const a = afterPool[ai];
    if (a === undefined) continue;
    deltas.push({
      ecosystem: 'github-actions',
      lockfileKind: 'github-workflow',
      file,
      name: a.name,
      kind: 'added',
      semverJump: 'git_or_url',
      before: null,
      after: a,
      integrityChanged: false,
      sourceChanged: false,
      installScriptAddedInLockfile: false,
      peerOrTransitiveChanged: false,
    });
  }
  for (let bi = 0; bi < beforePool.length; bi += 1) {
    if (matchedBefore.has(bi)) continue;
    const b = beforePool[bi];
    if (b === undefined) continue;
    deltas.push({
      ecosystem: 'github-actions',
      lockfileKind: 'github-workflow',
      file,
      name: b.name,
      kind: 'removed',
      semverJump: 'git_or_url',
      before: b,
      after: null,
      integrityChanged: false,
      sourceChanged: false,
      installScriptAddedInLockfile: false,
      peerOrTransitiveChanged: false,
    });
  }
  return deltas;
}

/**
 * Takes entries out of `list` by key: each call returns the first entry with the key of `pkg` that
 * is not in `used`, and adds its index there. The list is indexed once, so a call does not scan it.
 */
function lowestUnused(
  list: readonly LockedPackage[],
  used: Set<number>,
  keyOf: (pkg: LockedPackage) => string
): (pkg: LockedPackage) => LockedPackage | undefined {
  const byKey = new Map<string, number[]>();
  // Last to first, so that `pop` gives the lowest index.
  for (let index = list.length - 1; index >= 0; index -= 1) {
    const entry = list[index];
    if (entry === undefined || used.has(index)) continue;
    const key = keyOf(entry);
    const indexes = byKey.get(key);
    if (indexes === undefined) byKey.set(key, [index]);
    else indexes.push(index);
  }
  return (pkg) => {
    const index = byKey.get(keyOf(pkg))?.pop();
    if (index === undefined) return undefined;
    used.add(index);
    return list[index];
  };
}

/**
 * Computes exact structured `DependencyDelta[]` between two lockfile snapshots of the same kind.
 */
export function diffParsedLockfiles(
  kind: LockfileKind,
  beforePkgs: readonly LockedPackage[],
  afterPkgs: readonly LockedPackage[],
  file: string
): DependencyDelta[] {
  if (kind === 'github-workflow') {
    return diffWorkflowPackages(beforePkgs, afterPkgs, file);
  }
  const ecosystem = ecosystemForLockfileKind(kind);

  const groupByName = (pkgs: readonly LockedPackage[]): Map<string, LockedPackage[]> => {
    const map = new Map<string, LockedPackage[]>();
    const seen = new Set<string>();
    for (const pkg of pkgs) {
      const dedupeKey = `${pkg.name}\0${exactSignature(pkg)}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      const list = map.get(pkg.name) ?? [];
      list.push(pkg);
      map.set(pkg.name, list);
    }
    return map;
  };

  const beforeMap = groupByName(beforePkgs);
  const afterMap = groupByName(afterPkgs);
  const allNames = [...new Set([...beforeMap.keys(), ...afterMap.keys()])].sort();
  const deltas: DependencyDelta[] = [];

  for (const name of allNames) {
    const bList = [...(beforeMap.get(name) ?? [])];
    const aList = [...(afterMap.get(name) ?? [])];
    const usedB = new Set<number>();
    const usedA = new Set<number>();

    // One name can have as many entries as a lockfile holds (npm aliases of one package), so passes
    // 1 and 2 look an entry up by its key and never compare each entry with every other.
    // Pass 1: Remove completely identical entries.
    const takeSame = lowestUnused(bList, usedB, exactSignature);
    for (let ai = 0; ai < aList.length; ai += 1) {
      const a = aList[ai];
      if (a !== undefined && takeSame(a) !== undefined) usedA.add(ai);
    }

    // Pass 2: Same-version mutations (CRITICAL: integrity or tarball changed on identical version!).
    // A copy left over, such as one behind an npm alias, is compared with every old copy.
    const takeSameVersion = lowestUnused(bList, usedB, (pkg) => pkg.version);
    const changedCopy = changedCopyOf(ecosystem === 'npm' ? bList : []);
    for (let ai = 0; ai < aList.length; ai += 1) {
      if (usedA.has(ai)) continue;
      const a = aList[ai];
      if (a === undefined) continue;
      const b = takeSameVersion(a) ?? changedCopy(a);
      if (b === null) continue;
      usedA.add(ai);

      const integrityChanged =
        hasNewUnverifiedUrl(b, a) ||
        (!sameIntegrity(b, a) &&
          (b.integrity !== null ||
            a.integrity !== null ||
            b.integrities.length > 0 ||
            a.integrities.length > 0));
      const sourceChanged = b.resolvedUrl !== a.resolvedUrl;
      const installScriptAddedInLockfile =
        b.hasInstallScript === false && a.hasInstallScript === true;
      const peerOrTransitiveChanged = b.peerSignature !== a.peerSignature;

      // Ignore purely benign metadata flips (e.g. dev/optional only) when nothing security-relevant changed.
      if (
        !integrityChanged &&
        !sourceChanged &&
        !installScriptAddedInLockfile &&
        !peerOrTransitiveChanged
      ) {
        continue;
      }

      const deltaKind: DeltaKind =
        integrityChanged || sourceChanged ? 'integrity_changed_same_version' : 'source_changed';

      deltas.push({
        ecosystem,
        lockfileKind: kind,
        file,
        name,
        kind: deltaKind,
        semverJump: 'same_version',
        before: b,
        after: a,
        integrityChanged,
        sourceChanged,
        installScriptAddedInLockfile,
        peerOrTransitiveChanged,
      });
    }

    // Pass 3: Pair remaining version changes greedily by closest semver distance
    // (same major+minor -> same major -> closest major -> positional fallback).
    const remB = bList.filter((_, idx) => !usedB.has(idx));
    const remA = aList.filter((_, idx) => !usedA.has(idx));
    const pairedB = new Set<number>();
    const pairedA = new Set<number>();
    const pairs: [number, number][] = [];

    if (remB.length > 0 && remA.length > 0) {
      if (remB.length * remA.length <= 4096) {
        interface CandidatePair {
          bi: number;
          ai: number;
          tier: number;
          d1: number;
          d2: number;
          d3: number;
        }
        const parsedB = remB.map((pkg) => parseSemver(pkg.version));
        const parsedA = remA.map((pkg) => parseSemver(pkg.version));
        const candidates: CandidatePair[] = [];
        for (let bi = 0; bi < remB.length; bi += 1) {
          const pb = parsedB[bi] ?? null;
          for (let ai = 0; ai < remA.length; ai += 1) {
            const pa = parsedA[ai] ?? null;
            if (pb !== null && pa !== null) {
              if (pb.major === pa.major && pb.minor === pa.minor) {
                candidates.push({
                  bi,
                  ai,
                  tier: 0,
                  d1: Math.abs(pb.patch - pa.patch),
                  d2: Math.abs(pb.fourth - pa.fourth),
                  d3: Math.abs(bi - ai),
                });
              } else if (pb.major === pa.major) {
                candidates.push({
                  bi,
                  ai,
                  tier: 1,
                  d1: Math.abs(pb.minor - pa.minor),
                  d2: Math.abs(pb.patch - pa.patch),
                  d3: Math.abs(bi - ai),
                });
              } else {
                candidates.push({
                  bi,
                  ai,
                  tier: 2,
                  d1: Math.abs(pb.major - pa.major),
                  d2: Math.abs(pb.minor - pa.minor),
                  d3: Math.abs(pb.patch - pa.patch),
                });
              }
            } else {
              candidates.push({ bi, ai, tier: 3, d1: Math.abs(bi - ai), d2: bi, d3: ai });
            }
          }
        }
        candidates.sort(
          (x, y) =>
            x.tier - y.tier ||
            x.d1 - y.d1 ||
            x.d2 - y.d2 ||
            x.d3 - y.d3 ||
            x.bi - y.bi ||
            x.ai - y.ai
        );
        const maxPairs = Math.min(remB.length, remA.length);
        for (const cand of candidates) {
          if (pairs.length >= maxPairs) break;
          if (pairedB.has(cand.bi) || pairedA.has(cand.ai)) continue;
          pairedB.add(cand.bi);
          pairedA.add(cand.ai);
          pairs.push([cand.bi, cand.ai]);
        }
      } else {
        const pairCount = Math.min(remB.length, remA.length);
        for (let i = 0; i < pairCount; i += 1) {
          pairedB.add(i);
          pairedA.add(i);
          pairs.push([i, i]);
        }
      }
    }

    for (const [bi, ai] of pairs) {
      const b = remB[bi];
      const a = remA[ai];
      if (b === undefined || a === undefined) continue;
      const cmp = compareSemver(b.version, a.version);
      // Keep semverJump independent of registry host canonicality when both versions parse as semver.
      const semverJump = classifySemverJump(b.version, a.version, false);
      const sourceChanged =
        b.sourceHost !== a.sourceHost ||
        (b.resolvedUrl !== null && a.resolvedUrl !== null && b.isGitOrUrl !== a.isGitOrUrl);
      const integrityChanged = !sameIntegrity(b, a);
      const installScriptAddedInLockfile =
        b.hasInstallScript === false && a.hasInstallScript === true;
      const peerOrTransitiveChanged = b.peerSignature !== a.peerSignature;

      let deltaKind: DeltaKind;
      if (cmp === null) deltaKind = 'source_changed';
      else if (cmp < 0) deltaKind = 'upgraded';
      else if (cmp > 0) deltaKind = 'downgraded';
      else if (b.version === a.version && integrityChanged) {
        deltaKind = 'integrity_changed_same_version';
      } else {
        deltaKind = 'source_changed';
      }

      deltas.push({
        ecosystem,
        lockfileKind: kind,
        file,
        name,
        kind: deltaKind,
        semverJump,
        before: b,
        after: a,
        integrityChanged,
        sourceChanged,
        installScriptAddedInLockfile,
        peerOrTransitiveChanged,
      });
    }

    // Pass 4: Pure additions and removals.
    for (let ai = 0; ai < remA.length; ai += 1) {
      if (pairedA.has(ai)) continue;
      const a = remA[ai];
      if (a === undefined) continue;
      deltas.push({
        ecosystem,
        lockfileKind: kind,
        file,
        name,
        kind: 'added',
        semverJump: a.isGitOrUrl ? 'git_or_url' : 'major',
        before: null,
        after: a,
        integrityChanged: false,
        sourceChanged: false,
        installScriptAddedInLockfile: a.hasInstallScript === true,
        peerOrTransitiveChanged: false,
      });
    }
    for (let bi = 0; bi < remB.length; bi += 1) {
      if (pairedB.has(bi)) continue;
      const b = remB[bi];
      if (b === undefined) continue;
      deltas.push({
        ecosystem,
        lockfileKind: kind,
        file,
        name,
        kind: 'removed',
        semverJump: b.isGitOrUrl ? 'git_or_url' : 'major',
        before: b,
        after: null,
        integrityChanged: false,
        sourceChanged: false,
        installScriptAddedInLockfile: false,
        peerOrTransitiveChanged: false,
      });
    }
  }

  return deltas;
}

/** Parses and diffs before/after lockfile or workflow text snapshots. */
export function diffLockfiles(
  kind: LockfileKind,
  beforeText: string | null | undefined,
  afterText: string | null | undefined,
  file?: string
): DependencyDelta[] {
  const defaultFile = file ?? `${kind}`;
  const beforePkgs =
    beforeText !== null && beforeText !== undefined && beforeText.trim() !== ''
      ? parseLockfile(kind, beforeText, defaultFile)
      : [];
  const afterPkgs =
    afterText !== null && afterText !== undefined && afterText.trim() !== ''
      ? parseLockfile(kind, afterText, defaultFile)
      : [];
  return diffParsedLockfiles(kind, beforePkgs, afterPkgs, defaultFile);
}

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

/**
 * Reconstructs the `before` file text by reversing a GitHub unified diff `patch` against
 * `afterText`. Verifies context and added lines match `afterText`; returns null on mismatch
 * or malformed patch so callers never emit false diffs from partial/truncated patches.
 */
export function reconstructBeforeFromPatch(afterText: string, patch: string): string | null {
  if (patch.trim() === '') return null;
  const hadTrailingNewline = afterText.endsWith('\n');
  const afterLines = afterText.replaceAll('\r\n', '\n').split('\n');
  if (hadTrailingNewline) afterLines.pop();

  const patchLines = patch.replaceAll('\r\n', '\n').split('\n');
  const beforeLines: string[] = [];
  let afterCursor = 0; // 0-based index into afterLines
  let sawHunk = false;

  let i = 0;
  while (i < patchLines.length) {
    const line = patchLines[i] ?? '';
    const match = HUNK_HEADER_RE.exec(line);
    if (match === null) {
      i += 1;
      continue;
    }
    sawHunk = true;
    const oldCount = match[2] === undefined ? 1 : Number.parseInt(match[2], 10);
    const newStart = Number.parseInt(match[3] ?? '0', 10);
    const newCount = match[4] === undefined ? 1 : Number.parseInt(match[4], 10);
    const targetIdx = newCount === 0 ? newStart : Math.max(0, newStart - 1);
    if (targetIdx < afterCursor || targetIdx > afterLines.length) return null;

    // Copy unchanged lines before this hunk.
    while (afterCursor < targetIdx) {
      beforeLines.push(afterLines[afterCursor] ?? '');
      afterCursor += 1;
    }

    let oldSeen = 0;
    let newSeen = 0;
    i += 1;
    while (i < patchLines.length) {
      const hLine = patchLines[i] ?? '';
      if (hLine.startsWith('@@ ')) break;
      if (hLine.startsWith('\\ No newline at end of file')) {
        i += 1;
        continue;
      }
      if (hLine === '') {
        if (oldSeen === oldCount && newSeen === newCount && i === patchLines.length - 1) {
          i += 1;
          break;
        }
        if (oldSeen < oldCount && newSeen < newCount && afterLines[afterCursor] === '') {
          beforeLines.push('');
          afterCursor += 1;
          oldSeen += 1;
          newSeen += 1;
          i += 1;
          continue;
        }
        return null;
      }
      const prefix = hLine[0];
      const body = hLine.slice(1);
      if (prefix === ' ') {
        if (afterLines[afterCursor] !== body) return null;
        beforeLines.push(body);
        afterCursor += 1;
        oldSeen += 1;
        newSeen += 1;
      } else if (prefix === '+') {
        if (afterLines[afterCursor] !== body) return null;
        afterCursor += 1;
        newSeen += 1;
      } else if (prefix === '-') {
        beforeLines.push(body);
        oldSeen += 1;
      } else {
        return null;
      }
      i += 1;
    }
    if (oldSeen !== oldCount || newSeen !== newCount) return null;
  }

  if (!sawHunk) return null;
  while (afterCursor < afterLines.length) {
    beforeLines.push(afterLines[afterCursor] ?? '');
    afterCursor += 1;
  }
  return hadTrailingNewline ? `${beforeLines.join('\n')}\n` : beforeLines.join('\n');
}

/**
 * Diffs all changed lockfiles and GitHub workflow files between two git commits in a local repo.
 * Uses `execFile` with explicit argv (never a shell) and validates git refs.
 */
export async function diffGitCommits(
  repoDir: string,
  baseRef: string,
  headRef: string
): Promise<DependencyDelta[]> {
  if (!SAFE_GIT_REF_RE.test(baseRef) || !SAFE_GIT_REF_RE.test(headRef)) {
    throw new Error('invalid git reference');
  }
  if (baseRef.startsWith('-') || headRef.startsWith('-')) {
    throw new Error('git reference must not start with a hyphen');
  }
  const { stdout } = await execFileAsync(
    'git',
    ['diff', '--name-only', '--no-renames', baseRef, headRef, '--'],
    { cwd: repoDir, maxBuffer: GIT_MAX_BUFFER, timeout: GIT_TIMEOUT_MS }
  );
  const changedFiles = stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '');

  const readAtRef = async (ref: string, filePath: string): Promise<string | null> => {
    try {
      const res = await execFileAsync('git', ['show', `${ref}:${filePath}`], {
        cwd: repoDir,
        maxBuffer: GIT_MAX_BUFFER,
        timeout: GIT_TIMEOUT_MS,
      });
      return res.stdout;
    } catch {
      return null;
    }
  };

  const deltas: DependencyDelta[] = [];
  for (const filePath of changedFiles) {
    const kind = detectLockfileKind(filePath);
    if (kind === null) continue;
    const [beforeText, afterText] = await Promise.all([
      readAtRef(baseRef, filePath),
      readAtRef(headRef, filePath),
    ]);
    deltas.push(...diffLockfiles(kind, beforeText, afterText, filePath));
  }
  return deltas;
}
