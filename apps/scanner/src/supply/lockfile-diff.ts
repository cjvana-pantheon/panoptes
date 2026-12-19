// Deterministic, zero-dependency multi-ecosystem lockfile and GitHub Actions workflow parser and
// delta extractor. All parsers use bounded linear scans (no ReDoS, no external YAML/TOML/semver
// runtime packages) and treat repository inputs strictly as untrusted data.

import { execFile } from 'node:child_process';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export type LockfileEcosystem = 'npm' | 'cargo' | 'pypi' | 'github-actions';

export type LockfileKind =
  'pnpm-lock' | 'package-lock' | 'cargo-lock' | 'uv-lock' | 'poetry-lock' | 'github-workflow';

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

export interface ActionPinInfo {
  owner: string;
  repo: string;
  subpath: string | null;
  ref: string;
  pinnedBySha: boolean;
  refKind: ActionRefKind;
  versionComment: string | null;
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

function clampText(value: string, max = MAX_FIELD_LENGTH): string {
  const cleaned = value.includes('\0') ? value.replaceAll('\0', '') : value;
  return cleaned.length > max ? cleaned.slice(0, max) : cleaned;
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

function stripInlineComment(raw: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\\' && inDouble && i + 1 < raw.length) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || raw[i - 1] === ' ' || raw[i - 1] === '\t') {
        return raw.slice(0, i).trimEnd();
      }
    }
  }
  return raw.trimEnd();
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
  if (resolvedUrl !== null) {
    const lower = resolvedUrl.trim().toLowerCase();
    if (
      lower.startsWith('git+') ||
      lower.startsWith('git://') ||
      lower.startsWith('ssh://') ||
      lower.startsWith('github:') ||
      lower.startsWith('gitlab:') ||
      lower.startsWith('bitbucket:')
    ) {
      return false;
    }
    if (ecosystem === 'cargo') {
      if (
        lower === 'registry+https://github.com/rust-lang/crates.io-index' ||
        lower === 'sparse+https://index.crates.io/'
      ) {
        return true;
      }
      if (sourceHost !== null && allowedRegistryHosts.includes(sourceHost)) return true;
      return false;
    }
  }
  if (sourceHost === null) return true;
  const canonical = CANONICAL_REGISTRY_HOSTS[ecosystem];
  if (canonical.includes(sourceHost)) return true;
  for (const allowed of allowedRegistryHosts) {
    if (allowed.trim().toLowerCase() === sourceHost) return true;
  }
  return false;
}

/** Detects lockfile or workflow kind from a repository-relative path. */
export function detectLockfileKind(filePath: string): LockfileKind | null {
  const normalized = filePath.replaceAll('\\', '/');
  const base = path.posix.basename(normalized);
  if (base === 'pnpm-lock.yaml') return 'pnpm-lock';
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') return 'package-lock';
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
    case 'package-lock':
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

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string | null;
  raw: string;
}

function parseSemver(version: string): ParsedSemver | null {
  let text = version.trim();
  if (text === '') return null;
  if (text.startsWith('v') || text.startsWith('V')) text = text.slice(1);
  // Strip build metadata (+...)
  const plusIdx = text.indexOf('+');
  if (plusIdx >= 0) text = text.slice(0, plusIdx);
  // Split prerelease (-...) or PEP 440 suffix (a/b/rc/dev/post)
  let prerelease: string | null = null;
  const dashIdx = text.indexOf('-');
  if (dashIdx >= 0) {
    prerelease = text.slice(dashIdx + 1);
    text = text.slice(0, dashIdx);
  }
  const parts = text.split('.');
  if (parts.length === 0 || parts.length > 4) return null;
  const nums: number[] = [];
  for (let i = 0; i < parts.length; i += 1) {
    const seg = parts[i] ?? '';
    if (seg === '') return null;
    // Handle PEP 440 suffix on the final numeric segment, e.g., 1.2.3rc1 or 1.2.3a2
    if (i === parts.length - 1 && !/^[0-9]+$/.test(seg)) {
      const match = /^([0-9]+)(a|b|rc|alpha|beta|dev|post)([0-9]*)$/i.exec(seg);
      if (match?.[1] === undefined) return null;
      nums.push(Number.parseInt(match[1], 10));
      if (match[2]?.toLowerCase() !== 'post') {
        prerelease = `${match[2] ?? ''}${match[3] ?? ''}`;
      }
      continue;
    }
    if (!/^[0-9]+$/.test(seg)) return null;
    const parsed = Number.parseInt(seg, 10);
    if (!Number.isSafeInteger(parsed)) return null;
    nums.push(parsed);
  }
  return {
    major: nums[0] ?? 0,
    minor: nums[1] ?? 0,
    patch: nums[2] ?? 0,
    prerelease,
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
  return comparePrerelease(pa.prerelease, pb.prerelease);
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
    if (pa.prerelease !== pb.prerelease) return 'prerelease';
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

function indentOf(line: string): number {
  let count = 0;
  while (count < line.length && line[count] === ' ') count += 1;
  return count;
}

/** Splits a YAML key/value line (`key: value`) respecting quoted keys like `'@scope/pkg@1.0.0':`. */
function splitYamlEntry(trimmed: string): { key: string; value: string } | null {
  if (trimmed === '' || trimmed.startsWith('#')) return null;
  const first = trimmed[0];
  if (first === "'" || first === '"') {
    let i = 1;
    while (i < trimmed.length) {
      const ch = trimmed[i];
      if (ch === '\\' && first === '"' && i + 1 < trimmed.length) {
        i += 2;
        continue;
      }
      if (ch === first) {
        if (first === "'" && trimmed[i + 1] === "'") {
          i += 2;
          continue;
        }
        const rest = trimmed.slice(i + 1).trimStart();
        if (!rest.startsWith(':')) return null;
        return {
          key: unquoteScalar(trimmed.slice(0, i + 1)),
          value: stripInlineComment(rest.slice(1)).trim(),
        };
      }
      i += 1;
    }
    return null;
  }
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx <= 0) return null;
  // Ensure `:` is followed by end-of-line or whitespace (not `https://...` inside a bare key)
  let pos = colonIdx;
  while (pos > 0) {
    const next = trimmed[pos + 1];
    if (next === undefined || next === ' ' || next === '\t') {
      return {
        key: trimmed.slice(0, pos).trim(),
        value: stripInlineComment(trimmed.slice(pos + 1)).trim(),
      };
    }
    pos = trimmed.indexOf(':', pos + 1);
    if (pos < 0) return null;
  }
  return null;
}

/** Parses a shallow YAML flow map like `{integrity: sha512-abc==, tarball: https://...}`. */
function parseYamlFlowMap(raw: string): Record<string, string> {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return {};
  const inner = trimmed.slice(1, -1);
  const out: Record<string, string> = {};
  let token = '';
  let inSingle = false;
  let inDouble = false;
  const parts: string[] = [];
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i] ?? '';
    if (ch === '\\' && inDouble && i + 1 < inner.length) {
      token += ch + (inner[i + 1] ?? '');
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    if (ch === ',' && !inSingle && !inDouble) {
      parts.push(token);
      token = '';
    } else {
      token += ch;
    }
  }
  if (token.trim() !== '') parts.push(token);
  for (const part of parts) {
    const split = splitYamlEntry(part.trim());
    if (split !== null) {
      out[split.key] = unquoteScalar(split.value);
    }
  }
  return out;
}

function parsePnpmPackageKey(rawKey: string): {
  name: string;
  version: string;
  peerSuffix: string | null;
  isUrlKey: boolean;
} | null {
  let key = rawKey.trim();
  if (key.startsWith('/')) key = key.slice(1);
  if (key === '') return null;
  let peerSuffix: string | null = null;
  const parenIdx = key.indexOf('(');
  if (parenIdx > 0) {
    peerSuffix = key.slice(parenIdx);
    key = key.slice(0, parenIdx);
  }
  const atIdx = key.indexOf('@', 1);
  if (atIdx > 0) {
    const name = key.slice(0, atIdx);
    const version = key.slice(atIdx + 1);
    const isUrlKey =
      version.includes('://') ||
      version.startsWith('github.com/') ||
      version.startsWith('git+') ||
      version.startsWith('file:');
    return { name, version, peerSuffix, isUrlKey };
  }
  // Legacy pnpm v5 `/name/1.2.3`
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
 * Pure linear parser for `pnpm-lock.yaml` (v6 and v9, including multi-document streams).
 * Captures packages, resolution integrity/tarball/registry, dev/optional/direct flags,
 * and peer/transitive snapshot signatures.
 */
export function parsePnpmLockfile(text: string, file = 'pnpm-lock.yaml'): LockedPackage[] {
  const lines = splitBoundedLines(text);
  const directProd = new Set<string>();
  const directDev = new Set<string>();
  const directOptional = new Set<string>();

  interface RawPnpmPkg {
    name: string;
    version: string;
    integrity: string | null;
    tarball: string | null;
    registry: string | null;
    gitUrl: string | null;
    dev: boolean;
    optional: boolean;
    peerSuffix: string | null;
    deps: string[];
    isUrlKey: boolean;
    hasAttestation: boolean | null;
  }

  const pkgMap = new Map<string, RawPnpmPkg>();
  const snapshotDeps = new Map<string, { peerSuffix: string | null; deps: string[] }>();

  let section:
    'none' | 'importers' | 'packages' | 'snapshots' | 'root-prod' | 'root-dev' | 'root-optional' =
    'none';
  let importerGroup: 'none' | 'prod' | 'dev' | 'optional' = 'none';
  let currentPkgKey: string | null = null;
  let currentPkgSubSection: 'none' | 'resolution' | 'deps' = 'none';
  let currentSnapshotKey: string | null = null;
  let currentSnapshotInDeps = false;

  const ensurePkg = (rawKey: string): RawPnpmPkg | null => {
    if (pkgMap.size >= MAX_PACKAGES_PER_LOCKFILE) return null;
    const parsed = parsePnpmPackageKey(rawKey);
    if (parsed === null) return null;
    const mapKey = `${parsed.name}@${parsed.version}`;
    let existing = pkgMap.get(mapKey);
    if (existing === undefined) {
      existing = {
        name: clampText(parsed.name),
        version: clampText(parsed.version),
        integrity: null,
        tarball: null,
        registry: null,
        gitUrl: null,
        dev: false,
        optional: false,
        peerSuffix: parsed.peerSuffix,
        deps: [],
        isUrlKey: parsed.isUrlKey,
        hasAttestation: null,
      };
      pkgMap.set(mapKey, existing);
    } else if (parsed.peerSuffix !== null && existing.peerSuffix === null) {
      existing.peerSuffix = parsed.peerSuffix;
    }
    return existing;
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    if (trimmed === '---') {
      section = 'none';
      importerGroup = 'none';
      currentPkgKey = null;
      currentPkgSubSection = 'none';
      currentSnapshotKey = null;
      currentSnapshotInDeps = false;
      continue;
    }
    const indent = indentOf(line);

    if (indent === 0) {
      currentPkgKey = null;
      currentPkgSubSection = 'none';
      currentSnapshotKey = null;
      currentSnapshotInDeps = false;
      importerGroup = 'none';
      const entry = splitYamlEntry(trimmed);
      if (entry === null) {
        section = 'none';
        continue;
      }
      if (entry.key === 'importers') section = 'importers';
      else if (entry.key === 'packages') section = 'packages';
      else if (entry.key === 'snapshots') section = 'snapshots';
      else if (entry.key === 'dependencies') section = 'root-prod';
      else if (entry.key === 'devDependencies') section = 'root-dev';
      else if (entry.key === 'optionalDependencies') section = 'root-optional';
      else section = 'none';
      continue;
    }

    if (section === 'root-prod' || section === 'root-dev' || section === 'root-optional') {
      if (indent === 2) {
        const entry = splitYamlEntry(trimmed);
        if (entry !== null) {
          if (section === 'root-prod') directProd.add(entry.key);
          else if (section === 'root-dev') directDev.add(entry.key);
          else directOptional.add(entry.key);
        }
      }
      continue;
    }

    if (section === 'importers') {
      if (indent === 2) {
        importerGroup = 'none';
        continue;
      }
      if (indent === 4) {
        const entry = splitYamlEntry(trimmed);
        if (entry?.key === 'dependencies') importerGroup = 'prod';
        else if (entry?.key === 'devDependencies') importerGroup = 'dev';
        else if (entry?.key === 'optionalDependencies') importerGroup = 'optional';
        else importerGroup = 'none';
        continue;
      }
      if (indent === 6 && importerGroup !== 'none') {
        const entry = splitYamlEntry(trimmed);
        if (entry !== null) {
          if (importerGroup === 'prod') directProd.add(entry.key);
          else if (importerGroup === 'dev') directDev.add(entry.key);
          else directOptional.add(entry.key);
        }
      }
      continue;
    }

    if (section === 'packages') {
      if (indent === 2) {
        const entry = splitYamlEntry(trimmed);
        if (entry === null) continue;
        const pkg = ensurePkg(entry.key);
        currentPkgKey = pkg === null ? null : `${pkg.name}@${pkg.version}`;
        currentPkgSubSection = 'none';
        continue;
      }
      if (currentPkgKey === null) continue;
      const pkg = pkgMap.get(currentPkgKey);
      if (pkg === undefined) continue;

      if (indent === 4) {
        const entry = splitYamlEntry(trimmed);
        if (entry === null) continue;
        currentPkgSubSection = 'none';
        if (entry.key === 'resolution') {
          if (entry.value.startsWith('{')) {
            const flow = parseYamlFlowMap(entry.value);
            if (flow.integrity !== undefined) pkg.integrity = clampText(flow.integrity);
            if (flow.tarball !== undefined) pkg.tarball = clampText(flow.tarball);
            if (flow.registry !== undefined) pkg.registry = clampText(flow.registry);
            if (flow.repo !== undefined) pkg.gitUrl = clampText(`git+${flow.repo}`);
            if (flow.type === 'git' && pkg.gitUrl === null) pkg.gitUrl = 'git+unknown';
          } else {
            currentPkgSubSection = 'resolution';
          }
        } else if (entry.key === 'dev') {
          pkg.dev = unquoteScalar(entry.value) === 'true';
        } else if (entry.key === 'optional') {
          pkg.optional = unquoteScalar(entry.value) === 'true';
        } else if (entry.key === 'dependencies' || entry.key === 'optionalDependencies') {
          currentPkgSubSection = 'deps';
        }
        continue;
      }

      if (indent >= 6) {
        const entry = splitYamlEntry(trimmed);
        if (entry === null) continue;
        if (currentPkgSubSection === 'resolution') {
          const val = unquoteScalar(entry.value);
          if (entry.key === 'integrity') pkg.integrity = clampText(val);
          else if (entry.key === 'tarball') pkg.tarball = clampText(val);
          else if (entry.key === 'registry') pkg.registry = clampText(val);
          else if (entry.key === 'repo') pkg.gitUrl = clampText(`git+${val}`);
          else if (entry.key === 'type' && val === 'git' && pkg.gitUrl === null) {
            pkg.gitUrl = 'git+unknown';
          }
        } else if (currentPkgSubSection === 'deps') {
          pkg.deps.push(`${entry.key}@${unquoteScalar(entry.value)}`);
        }
      }
      continue;
    }

    if (section === 'snapshots') {
      if (indent === 2) {
        const entry = splitYamlEntry(trimmed);
        if (entry === null) continue;
        const parsed = parsePnpmPackageKey(entry.key);
        if (parsed === null) {
          currentSnapshotKey = null;
          continue;
        }
        currentSnapshotKey = `${parsed.name}@${parsed.version}`;
        currentSnapshotInDeps = false;
        const existing = snapshotDeps.get(currentSnapshotKey);
        if (existing === undefined) {
          snapshotDeps.set(currentSnapshotKey, { peerSuffix: parsed.peerSuffix, deps: [] });
        } else if (parsed.peerSuffix !== null && existing.peerSuffix === null) {
          existing.peerSuffix = parsed.peerSuffix;
        }
        continue;
      }
      if (currentSnapshotKey === null) continue;
      if (indent === 4) {
        const entry = splitYamlEntry(trimmed);
        currentSnapshotInDeps =
          entry?.key === 'dependencies' || entry?.key === 'optionalDependencies';
        continue;
      }
      if (indent >= 6 && currentSnapshotInDeps) {
        const entry = splitYamlEntry(trimmed);
        const snap = snapshotDeps.get(currentSnapshotKey);
        if (entry !== null && snap !== undefined) {
          snap.deps.push(`${entry.key}@${unquoteScalar(entry.value)}`);
        }
      }
    }
  }

  const results: LockedPackage[] = [];
  for (const [key, pkg] of pkgMap) {
    const snap = snapshotDeps.get(key);
    const peerSuffix = snap?.peerSuffix ?? pkg.peerSuffix;
    const allDeps = [...new Set([...pkg.deps, ...(snap?.deps ?? [])])].sort();
    const peerSigParts: string[] = [];
    if (peerSuffix !== null) peerSigParts.push(`peers:${peerSuffix}`);
    if (allDeps.length > 0) peerSigParts.push(`deps:${allDeps.join(',')}`);
    const peerSignature = peerSigParts.length > 0 ? clampText(peerSigParts.join('|'), 1024) : null;

    const resolvedUrl = pkg.tarball ?? pkg.gitUrl ?? pkg.registry;
    const sourceHost = extractHostFromUrl(resolvedUrl);
    const isGitOrUrl =
      pkg.isUrlKey ||
      pkg.gitUrl !== null ||
      (pkg.tarball !== null && !isCanonicalSource('npm', pkg.tarball, sourceHost));

    const isDirectProd = directProd.has(pkg.name);
    const isDirectDev = directDev.has(pkg.name);
    const isDirectOpt = directOptional.has(pkg.name);
    const direct = isDirectProd || isDirectDev || isDirectOpt;
    const dev = pkg.dev || (isDirectDev && !isDirectProd && !isDirectOpt);
    const optional = pkg.optional || (isDirectOpt && !isDirectProd);

    results.push({
      ecosystem: 'npm',
      name: pkg.name,
      version: pkg.version,
      integrity: pkg.integrity,
      integrities: pkg.integrity === null ? [] : [pkg.integrity],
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Pure parser for `package-lock.json` (v2 and v3 `packages`, plus v1 `dependencies` fallback).
 */
export function parsePackageLockfile(text: string, file = 'package-lock.json'): LockedPackage[] {
  if (Buffer.byteLength(text, 'utf8') > MAX_LOCKFILE_BYTES) {
    throw new Error('package-lock.json exceeds maximum allowed byte budget');
  }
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
      const version = typeof rawEntry.version === 'string' ? clampText(rawEntry.version) : null;
      if (version === null || version === '') continue;
      const nmIdx = pkgPath.lastIndexOf('node_modules/');
      const inferredName = nmIdx >= 0 ? pkgPath.slice(nmIdx + 'node_modules/'.length) : pkgPath;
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
      const isGitOrUrl =
        resolvedUrl !== null &&
        (!isCanonicalSource('npm', resolvedUrl, sourceHost) ||
          resolvedUrl.startsWith('git+') ||
          resolvedUrl.startsWith('git://'));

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
      const version = typeof rawEntry.version === 'string' ? clampText(rawEntry.version) : null;
      if (version !== null && version !== '') {
        const resolvedUrl =
          typeof rawEntry.resolved === 'string' ? clampText(rawEntry.resolved) : null;
        const integrity =
          typeof rawEntry.integrity === 'string' ? clampText(rawEntry.integrity) : null;
        const sourceHost = extractHostFromUrl(resolvedUrl);
        results.push({
          ecosystem: 'npm',
          name: clampText(name),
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

/** Splits a TOML key = value line outside quotes. */
function splitTomlKeyValue(trimmed: string): { key: string; value: string } | null {
  if (trimmed === '' || trimmed.startsWith('#') || trimmed.startsWith('[')) return null;
  const eqIdx = trimmed.indexOf('=');
  if (eqIdx <= 0) return null;
  const key = unquoteScalar(trimmed.slice(0, eqIdx));
  const value = stripInlineComment(trimmed.slice(eqIdx + 1)).trim();
  return { key, value };
}

/** Extracts `"key" = "value"` or `key = "value"` string fields from a TOML inline table `{ ... }`. */
function parseTomlInlineTable(raw: string): Record<string, string> {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return {};
  const inner = trimmed.slice(1, -1);
  const out: Record<string, string> = {};
  let part = '';
  let inDouble = false;
  let inSingle = false;
  const parts: string[] = [];
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i] ?? '';
    if (ch === '\\' && inDouble && i + 1 < inner.length) {
      part += ch + (inner[i + 1] ?? '');
      i += 1;
      continue;
    }
    if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "'" && !inDouble) inSingle = !inSingle;
    if (ch === ',' && !inDouble && !inSingle) {
      parts.push(part);
      part = '';
    } else {
      part += ch;
    }
  }
  if (part.trim() !== '') parts.push(part);
  for (const item of parts) {
    const kv = splitTomlKeyValue(item.trim());
    if (kv !== null) out[kv.key] = unquoteScalar(kv.value);
  }
  return out;
}

/**
 * Pure linear parser for `Cargo.lock` (v2/v3/v4, including legacy `[metadata]` checksums).
 */
export function parseCargoLockfile(text: string, file = 'Cargo.lock'): LockedPackage[] {
  const lines = splitBoundedLines(text);
  interface RawCargoPkg {
    name: string;
    version: string;
    source: string | null;
    checksum: string | null;
    deps: string[];
  }
  const pkgs: RawCargoPkg[] = [];
  const legacyChecksums = new Map<string, string>();
  let current: RawCargoPkg | null = null;
  let inMetadata = false;
  let inDepsArray = false;

  const flush = (): void => {
    if (current !== null && current.name !== '' && current.version !== '') {
      if (pkgs.length < MAX_PACKAGES_PER_LOCKFILE) pkgs.push(current);
    }
    current = null;
    inDepsArray = false;
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    if (trimmed === '[[package]]') {
      flush();
      inMetadata = false;
      current = { name: '', version: '', source: null, checksum: null, deps: [] };
      continue;
    }
    if (trimmed === '[metadata]') {
      flush();
      inMetadata = true;
      continue;
    }
    if (trimmed.startsWith('[')) {
      flush();
      inMetadata = false;
      continue;
    }

    if (inMetadata) {
      const kv = splitTomlKeyValue(trimmed);
      if (kv !== null && kv.key.startsWith('checksum ')) {
        const parts = kv.key.split(' ');
        if (parts[1] !== undefined && parts[2] !== undefined) {
          legacyChecksums.set(`${parts[1]}@${parts[2]}`, unquoteScalar(kv.value));
        }
      }
      continue;
    }

    if (current === null) continue;
    if (inDepsArray) {
      if (trimmed.startsWith(']')) {
        inDepsArray = false;
        continue;
      }
      const cleaned = unquoteScalar(trimmed.replace(/,$/, ''));
      if (cleaned !== '') current.deps.push(cleaned);
      if (trimmed.endsWith(']')) inDepsArray = false;
      continue;
    }

    const kv = splitTomlKeyValue(trimmed);
    if (kv === null) continue;
    if (kv.key === 'name') current.name = clampText(unquoteScalar(kv.value));
    else if (kv.key === 'version') current.version = clampText(unquoteScalar(kv.value));
    else if (kv.key === 'source') current.source = clampText(unquoteScalar(kv.value));
    else if (kv.key === 'checksum') current.checksum = clampText(unquoteScalar(kv.value));
    else if (kv.key === 'dependencies') {
      if (kv.value.startsWith('[') && !kv.value.endsWith(']')) {
        inDepsArray = true;
      } else if (kv.value.startsWith('[') && kv.value.endsWith(']')) {
        const inner = kv.value.slice(1, -1).trim();
        if (inner !== '') {
          for (const part of inner.split(',')) {
            const cleaned = unquoteScalar(part);
            if (cleaned !== '') current.deps.push(cleaned);
          }
        }
      }
    }
  }
  flush();

  const results: LockedPackage[] = [];
  for (const pkg of pkgs) {
    // Workspace-local crates carry no source field in Cargo.lock.
    if (pkg.source === null) continue;
    const checksum = pkg.checksum ?? legacyChecksums.get(`${pkg.name}@${pkg.version}`) ?? null;
    const integrity = checksum === null ? null : `sha256:${checksum}`;
    const sourceHost = extractHostFromUrl(pkg.source);
    const isGitOrUrl =
      pkg.source.startsWith('git+') || !isCanonicalSource('cargo', pkg.source, sourceHost);
    const sortedDeps = [...pkg.deps].sort();
    results.push({
      ecosystem: 'cargo',
      name: pkg.name,
      version: pkg.version,
      integrity,
      integrities: integrity === null ? [] : [integrity],
      resolvedUrl: pkg.source,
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

const UV_LOCAL_SOURCE_KEYS = ['editable', 'virtual', 'path', 'directory'];

/**
 * Pure linear parser for `uv.lock` (extracts packages, versions, source registry/git/url,
 * and all sdist/wheel SHA-256 hashes).
 */
export function parseUvLockfile(text: string, file = 'uv.lock'): LockedPackage[] {
  const lines = splitBoundedLines(text);
  interface RawUvPkg {
    name: string;
    version: string;
    sourceUrl: string | null;
    isLocal: boolean;
    isGitOrUrl: boolean;
    hashes: string[];
    artifactUrls: string[];
    deps: string[];
  }

  const pkgs: RawUvPkg[] = [];
  let current: RawUvPkg | null = null;
  let arrayMode: 'none' | 'wheels' | 'deps' = 'none';
  let subTable: 'none' | 'source' | 'sdist' = 'none';

  const flush = (): void => {
    if (current !== null && current.name !== '' && current.version !== '' && !current.isLocal) {
      if (pkgs.length < MAX_PACKAGES_PER_LOCKFILE) pkgs.push(current);
    }
    current = null;
    arrayMode = 'none';
    subTable = 'none';
  };

  const ingestInlineArtifact = (rawObj: string, target: RawUvPkg): void => {
    const table = parseTomlInlineTable(rawObj);
    if (table.hash !== undefined && table.hash !== '') target.hashes.push(clampText(table.hash));
    if (table.url !== undefined && table.url !== '') target.artifactUrls.push(clampText(table.url));
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;

    if (trimmed === '[[package]]') {
      flush();
      current = {
        name: '',
        version: '',
        sourceUrl: null,
        isLocal: false,
        isGitOrUrl: false,
        hashes: [],
        artifactUrls: [],
        deps: [],
      };
      continue;
    }

    if (trimmed.startsWith('[')) {
      arrayMode = 'none';
      if (trimmed === '[package.source]') subTable = 'source';
      else if (trimmed === '[package.sdist]') subTable = 'sdist';
      else if (trimmed.startsWith('[[package.wheels]]')) subTable = 'sdist';
      else {
        subTable = 'none';
        if (!trimmed.startsWith('[package.') && !trimmed.startsWith('[[package.')) {
          flush();
        }
      }
      continue;
    }

    if (current === null) continue;

    if (arrayMode === 'wheels') {
      if (trimmed.startsWith(']')) {
        arrayMode = 'none';
        continue;
      }
      const cleaned = trimmed.replace(/,$/, '');
      if (cleaned.startsWith('{') && cleaned.endsWith('}')) {
        ingestInlineArtifact(cleaned, current);
      }
      if (trimmed.endsWith(']')) arrayMode = 'none';
      continue;
    }

    if (arrayMode === 'deps') {
      if (trimmed.startsWith(']')) {
        arrayMode = 'none';
        continue;
      }
      const cleaned = trimmed.replace(/,$/, '');
      if (cleaned.startsWith('{') && cleaned.endsWith('}')) {
        const depTable = parseTomlInlineTable(cleaned);
        if (depTable.name !== undefined) current.deps.push(normalizePypiName(depTable.name));
      }
      if (trimmed.endsWith(']')) arrayMode = 'none';
      continue;
    }

    const kv = splitTomlKeyValue(trimmed);
    if (kv === null) continue;

    if (subTable === 'source') {
      if (UV_LOCAL_SOURCE_KEYS.includes(kv.key)) current.isLocal = true;
      else if (kv.key === 'registry') current.sourceUrl = clampText(unquoteScalar(kv.value));
      else if (kv.key === 'git' || kv.key === 'url') {
        current.sourceUrl = clampText(unquoteScalar(kv.value));
        current.isGitOrUrl = true;
      }
      continue;
    }

    if (subTable === 'sdist') {
      if (kv.key === 'hash') current.hashes.push(clampText(unquoteScalar(kv.value)));
      else if (kv.key === 'url') current.artifactUrls.push(clampText(unquoteScalar(kv.value)));
      continue;
    }

    if (kv.key === 'name') current.name = clampText(unquoteScalar(kv.value));
    else if (kv.key === 'version') current.version = clampText(unquoteScalar(kv.value));
    else if (kv.key === 'source' && kv.value.startsWith('{')) {
      const src = parseTomlInlineTable(kv.value);
      for (const localKey of UV_LOCAL_SOURCE_KEYS) {
        if (src[localKey] !== undefined) current.isLocal = true;
      }
      if (src.registry !== undefined) current.sourceUrl = clampText(src.registry);
      if (src.git !== undefined) {
        current.sourceUrl = clampText(src.git.startsWith('git+') ? src.git : `git+${src.git}`);
        current.isGitOrUrl = true;
      } else if (src.url !== undefined) {
        current.sourceUrl = clampText(src.url);
        current.isGitOrUrl = true;
      }
    } else if (kv.key === 'sdist' && kv.value.startsWith('{')) {
      ingestInlineArtifact(kv.value, current);
    } else if (kv.key === 'wheels') {
      if (kv.value.startsWith('[') && kv.value.endsWith(']')) {
        const inner = kv.value.slice(1, -1).trim();
        if (inner.startsWith('{')) ingestInlineArtifact(inner, current);
      } else if (kv.value.startsWith('[')) {
        arrayMode = 'wheels';
      }
    } else if (kv.key === 'dependencies') {
      if (kv.value.startsWith('[') && !kv.value.endsWith(']')) {
        arrayMode = 'deps';
      }
    }
  }
  flush();

  const results: LockedPackage[] = [];
  for (const pkg of pkgs) {
    const hashes = [...new Set(pkg.hashes)].sort();
    const resolvedUrl = pkg.sourceUrl ?? pkg.artifactUrls[0] ?? null;
    const sourceHost = extractHostFromUrl(resolvedUrl);
    const nonCanonicalArtifact = pkg.artifactUrls.some((url) => {
      const host = extractHostFromUrl(url);
      return !isCanonicalSource('pypi', url, host);
    });
    const isGitOrUrl =
      pkg.isGitOrUrl ||
      nonCanonicalArtifact ||
      (resolvedUrl !== null && !isCanonicalSource('pypi', resolvedUrl, sourceHost));
    const effectiveUrl = nonCanonicalArtifact
      ? (pkg.artifactUrls.find((url) => !isCanonicalSource('pypi', url, extractHostFromUrl(url))) ??
        resolvedUrl)
      : resolvedUrl;
    const effectiveHost = extractHostFromUrl(effectiveUrl);
    const deps = [...new Set(pkg.deps)].sort();

    results.push({
      ecosystem: 'pypi',
      name: normalizePypiName(pkg.name),
      version: pkg.version,
      integrity: hashes.length > 0 ? clampText(hashes.join('|'), 1024) : null,
      integrities: hashes,
      resolvedUrl: effectiveUrl,
      sourceHost: effectiveHost,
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

/**
 * Pure linear parser for `poetry.lock` (Poetry v1 and v2, including `[package.source]`,
 * inline `files = [...]`, and legacy `[metadata.files]`).
 */
export function parsePoetryLockfile(text: string, file = 'poetry.lock'): LockedPackage[] {
  const lines = splitBoundedLines(text);
  interface RawPoetryPkg {
    name: string;
    version: string;
    dev: boolean;
    optional: boolean;
    sourceType: string | null;
    sourceUrl: string | null;
    hashes: string[];
    deps: string[];
  }
  const pkgs: RawPoetryPkg[] = [];
  const legacyFiles = new Map<string, string[]>();
  let current: RawPoetryPkg | null = null;
  let subTable: 'none' | 'source' | 'deps' = 'none';
  let inFilesArray = false;
  let inMetadataFiles = false;
  let metadataPkg: string | null = null;

  const flush = (): void => {
    if (
      current !== null &&
      current.name !== '' &&
      current.version !== '' &&
      current.sourceType !== 'directory' &&
      current.sourceType !== 'file'
    ) {
      if (pkgs.length < MAX_PACKAGES_PER_LOCKFILE) pkgs.push(current);
    }
    current = null;
    subTable = 'none';
    inFilesArray = false;
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;

    if (trimmed === '[[package]]') {
      flush();
      inMetadataFiles = false;
      metadataPkg = null;
      current = {
        name: '',
        version: '',
        dev: false,
        optional: false,
        sourceType: null,
        sourceUrl: null,
        hashes: [],
        deps: [],
      };
      continue;
    }

    if (trimmed === '[metadata.files]') {
      flush();
      inMetadataFiles = true;
      metadataPkg = null;
      continue;
    }

    if (trimmed.startsWith('[')) {
      inFilesArray = false;
      if (trimmed === '[package.source]') subTable = 'source';
      else if (trimmed === '[package.dependencies]') subTable = 'deps';
      else if (trimmed.startsWith('[package.')) subTable = 'none';
      else {
        flush();
        inMetadataFiles = false;
        metadataPkg = null;
      }
      continue;
    }

    if (inMetadataFiles) {
      if (metadataPkg !== null) {
        if (trimmed.startsWith(']')) {
          metadataPkg = null;
          continue;
        }
        const cleaned = trimmed.replace(/,$/, '');
        if (cleaned.startsWith('{') && cleaned.endsWith('}')) {
          const entry = parseTomlInlineTable(cleaned);
          if (entry.hash !== undefined) {
            const arr = legacyFiles.get(metadataPkg) ?? [];
            arr.push(clampText(entry.hash));
            legacyFiles.set(metadataPkg, arr);
          }
        }
        if (trimmed.endsWith(']')) metadataPkg = null;
        continue;
      }
      const kv = splitTomlKeyValue(trimmed);
      if (kv !== null && kv.value.startsWith('[')) {
        const key = normalizePypiName(kv.key);
        if (kv.value.endsWith(']')) {
          const inner = kv.value.slice(1, -1).trim();
          if (inner.startsWith('{')) {
            const entry = parseTomlInlineTable(inner);
            if (entry.hash !== undefined) legacyFiles.set(key, [clampText(entry.hash)]);
          }
        } else {
          metadataPkg = key;
        }
      }
      continue;
    }

    if (current === null) continue;

    if (inFilesArray) {
      if (trimmed.startsWith(']')) {
        inFilesArray = false;
        continue;
      }
      const cleaned = trimmed.replace(/,$/, '');
      if (cleaned.startsWith('{') && cleaned.endsWith('}')) {
        const entry = parseTomlInlineTable(cleaned);
        if (entry.hash !== undefined) current.hashes.push(clampText(entry.hash));
      }
      if (trimmed.endsWith(']')) inFilesArray = false;
      continue;
    }

    const kv = splitTomlKeyValue(trimmed);
    if (kv === null) continue;

    if (subTable === 'source') {
      if (kv.key === 'type') current.sourceType = clampText(unquoteScalar(kv.value));
      else if (kv.key === 'url') current.sourceUrl = clampText(unquoteScalar(kv.value));
      continue;
    }

    if (subTable === 'deps') {
      current.deps.push(normalizePypiName(kv.key));
      continue;
    }

    if (kv.key === 'name') current.name = clampText(unquoteScalar(kv.value));
    else if (kv.key === 'version') current.version = clampText(unquoteScalar(kv.value));
    else if (kv.key === 'optional') current.optional = unquoteScalar(kv.value) === 'true';
    else if (kv.key === 'category') current.dev = unquoteScalar(kv.value) === 'dev';
    else if (kv.key === 'groups') {
      current.dev = !kv.value.includes('"main"') && !kv.value.includes("'main'");
    } else if (kv.key === 'files') {
      if (kv.value.startsWith('[') && !kv.value.endsWith(']')) {
        inFilesArray = true;
      } else if (kv.value.startsWith('[') && kv.value.endsWith(']')) {
        const inner = kv.value.slice(1, -1).trim();
        if (inner.startsWith('{')) {
          const entry = parseTomlInlineTable(inner);
          if (entry.hash !== undefined) current.hashes.push(clampText(entry.hash));
        }
      }
    }
  }
  flush();

  const results: LockedPackage[] = [];
  for (const pkg of pkgs) {
    const normalizedName = normalizePypiName(pkg.name);
    const mergedHashes = [
      ...new Set([...pkg.hashes, ...(legacyFiles.get(normalizedName) ?? [])]),
    ].sort();
    const resolvedUrl =
      pkg.sourceType === 'git' && pkg.sourceUrl !== null && !pkg.sourceUrl.startsWith('git+')
        ? `git+${pkg.sourceUrl}`
        : pkg.sourceUrl;
    const sourceHost = extractHostFromUrl(resolvedUrl);
    const isGitOrUrl =
      pkg.sourceType === 'git' ||
      pkg.sourceType === 'url' ||
      (resolvedUrl !== null && !isCanonicalSource('pypi', resolvedUrl, sourceHost));
    const deps = [...new Set(pkg.deps)].sort();

    results.push({
      ecosystem: 'pypi',
      name: normalizedName,
      version: pkg.version,
      integrity: mergedHashes.length > 0 ? clampText(mergedHashes.join('|'), 1024) : null,
      integrities: mergedHashes,
      resolvedUrl,
      sourceHost,
      isGitOrUrl,
      hasInstallScript: null,
      dev: pkg.dev,
      optional: pkg.optional,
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

const USES_LINE_RE = /^\s*(?:-\s+)?uses:\s*['"]?([^'"\s#]+)['"]?\s*(?:#\s*(\S+))?/;

/**
 * Pure linear parser for `.github/workflows/*.yml` `uses:` action references.
 */
export function parseWorkflowActions(
  text: string,
  file = '.github/workflows/ci.yml'
): LockedPackage[] {
  const lines = splitBoundedLines(text);
  const results: LockedPackage[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    const match = USES_LINE_RE.exec(line);
    const target = match?.[1];
    if (target === undefined) continue;
    if (target.startsWith('./') || target.startsWith('../') || target.startsWith('docker://')) {
      continue;
    }
    const atIdx = target.lastIndexOf('@');
    if (atIdx <= 0) continue;
    const ref = clampText(target.slice(atIdx + 1));
    const repoSpec = target.slice(0, atIdx);
    const parts = repoSpec.split('/');
    const owner = parts[0] ?? '';
    const repo = parts[1] ?? '';
    if (parts.length < 2 || owner === '' || repo === '') continue;
    const subpath = parts.length > 2 ? clampText(parts.slice(2).join('/')) : null;
    const refKind = classifyActionRef(ref);
    const pinnedBySha = refKind === 'sha';
    const rawComment = match?.[2];
    const versionComment =
      rawComment !== undefined &&
      (SEMVER_TAG_RE.test(rawComment) || FLOATING_MAJOR_OR_MINOR_RE.test(rawComment))
        ? clampText(rawComment)
        : null;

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
        line: i + 1,
      },
      file,
    });
    if (results.length >= MAX_PACKAGES_PER_LOCKFILE) break;
  }
  return results;
}

export function parseLockfile(kind: LockfileKind, text: string, file?: string): LockedPackage[] {
  switch (kind) {
    case 'pnpm-lock':
      return parsePnpmLockfile(text, file ?? 'pnpm-lock.yaml');
    case 'package-lock':
      return parsePackageLockfile(text, file ?? 'package-lock.json');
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

function exactSignature(pkg: LockedPackage): string {
  return JSON.stringify([
    pkg.version,
    pkg.integrity,
    pkg.resolvedUrl,
    pkg.hasInstallScript,
    pkg.peerSignature,
    pkg.action?.ref ?? null,
    pkg.action?.owner ?? null,
  ]);
}

function sameIntegrity(a: LockedPackage, b: LockedPackage): boolean {
  if (a.integrity === b.integrity) return true;
  if (a.integrities.length === 0 && b.integrities.length === 0) return true;
  if (a.integrities.length !== b.integrities.length) return false;
  for (let i = 0; i < a.integrities.length; i += 1) {
    if (a.integrities[i] !== b.integrities[i]) return false;
  }
  return true;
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
        bAct.versionComment === null &&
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

    // Pass 1: Remove completely identical entries.
    for (let ai = 0; ai < aList.length; ai += 1) {
      const a = aList[ai];
      if (a === undefined) continue;
      for (let bi = 0; bi < bList.length; bi += 1) {
        if (usedB.has(bi)) continue;
        const b = bList[bi];
        if (b !== undefined && exactSignature(b) === exactSignature(a)) {
          usedB.add(bi);
          usedA.add(ai);
          break;
        }
      }
    }

    // Pass 2: Same-version mutations (CRITICAL: integrity or tarball changed on identical version!).
    for (let ai = 0; ai < aList.length; ai += 1) {
      if (usedA.has(ai)) continue;
      const a = aList[ai];
      if (a === undefined) continue;
      for (let bi = 0; bi < bList.length; bi += 1) {
        if (usedB.has(bi)) continue;
        const b = bList[bi];
        if (b === undefined || b.version !== a.version) continue;
        usedB.add(bi);
        usedA.add(ai);

        const integrityChanged =
          !sameIntegrity(b, a) && (b.integrity !== null || a.integrity !== null);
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
          break;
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
        break;
      }
    }

    // Pass 3: Pair remaining version changes (upgrades / downgrades).
    const remB = bList.filter((_, idx) => !usedB.has(idx));
    const remA = aList.filter((_, idx) => !usedA.has(idx));
    const pairCount = Math.min(remB.length, remA.length);
    for (let i = 0; i < pairCount; i += 1) {
      const b = remB[i];
      const a = remA[i];
      if (b === undefined || a === undefined) continue;
      const isGitOrUrl = b.isGitOrUrl || a.isGitOrUrl;
      const cmp = compareSemver(b.version, a.version);
      const semverJump = classifySemverJump(b.version, a.version, isGitOrUrl);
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
      else deltaKind = integrityChanged ? 'integrity_changed_same_version' : 'source_changed';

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
    for (let i = pairCount; i < remA.length; i += 1) {
      const a = remA[i];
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
    for (let i = pairCount; i < remB.length; i += 1) {
      const b = remB[i];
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
    const newStart = Number.parseInt(match[3] ?? '0', 10);
    const newCount = match[4] === undefined ? 1 : Number.parseInt(match[4], 10);
    const targetIdx = newCount === 0 ? newStart : Math.max(0, newStart - 1);
    if (targetIdx < afterCursor || targetIdx > afterLines.length) return null;

    // Copy unchanged lines before this hunk.
    while (afterCursor < targetIdx) {
      beforeLines.push(afterLines[afterCursor] ?? '');
      afterCursor += 1;
    }

    i += 1;
    while (i < patchLines.length) {
      const hLine = patchLines[i] ?? '';
      if (hLine.startsWith('@@ ')) break;
      if (hLine.startsWith('\\ No newline at end of file')) {
        i += 1;
        continue;
      }
      const prefix = hLine[0];
      const body = hLine.slice(1);
      if (prefix === ' ') {
        if (afterLines[afterCursor] !== body) return null;
        beforeLines.push(body);
        afterCursor += 1;
      } else if (prefix === '+') {
        if (afterLines[afterCursor] !== body) return null;
        afterCursor += 1;
      } else if (prefix === '-') {
        beforeLines.push(body);
      } else if (hLine === '' && i === patchLines.length - 1) {
        i += 1;
        break;
      } else {
        return null;
      }
      i += 1;
    }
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
