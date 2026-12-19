// Opt-in Desktop Release & Update-Feed Integrity Monitor (`desktop.integrity`,
// PANOPTES_DESKTOP_INTEGRITY_ENABLED=true).
// Continuously verifies electron-updater YAML manifests published on a configured HTTPS release
// host (for example a CDN or object storage bucket) against five security invariants:
//   1. Manifest parses cleanly with required fields, valid semver, and no off-origin or `..`
//      path-traversal artifact URLs.
//   2. Monotonic version progression (no rollback below `desktop_release_feeds.last_version`).
//   3. Cross-platform version alignment across `manifest_files` within the grace window.
//   4. GitHub Release cross-check (manifest `sha512` and `size` match the signed GitHub Release
//      asset, tag exists and is not a draft) plus R2 artifact `HEAD` check (HTTP 200 and exact
//      `Content-Length` match).
//   5. Metadata/signature hygiene (valid base64 SHA-512, HTTPS-only URLs, sane `releaseDate`).
//
// All remote fetches go through `fetchWithSafeRedirects` with strict redirect-host pinning,
// bounded 256 KiB YAML reads, and abort-signal propagation. Results are recorded in append-only
// `desktop_release_checks`, summary columns updated on `desktop_release_feeds`, and resolved
// `supply:desktop_feed_*` findings auto-closed ONLY on complete `ok` checks.

import { appKeySchema, fileFinding, githubRepoOf, repositoryAsset } from '@panoptes/capabilities';
import type { DesktopFeedStatus, Severity } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import semver from 'semver';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import { type GithubReader, githubGet } from '../github-read.js';
import type { JobHandler } from '../loop.js';
import { type ResolveAddresses, SafeRedirectError, fetchWithSafeRedirects } from '../net.js';
import { readPayload } from '../payload.js';

/** Maximum YAML manifest size read from R2 or GitHub Release assets (256 KiB). */
export const DESKTOP_YAML_MAX_BYTES = 256 * 1024;
/** Cross-platform version skew grace window (2 hours). */
export const DESKTOP_SKEW_GRACE_MS = 2 * 3_600_000;
/** Maximum future skew allowed on a manifest releaseDate (24 hours). */
export const DESKTOP_RELEASE_MAX_FUTURE_MS = 24 * 3_600_000;
/** Maximum age allowed on a manifest releaseDate before flagging hygiene (3 years). */
export const DESKTOP_RELEASE_MAX_AGE_MS = 3 * 365 * 24 * 3_600_000;
/** Default per-request HTTP timeout (20 seconds). */
const DEFAULT_TIMEOUT_MS = 20_000;
/** Maximum number of artifact files inspected per manifest / HEAD-checked per feed. */
const MAX_MANIFEST_FILES = 20;
const MAX_HEAD_CHECKS_PER_FEED = 24;
/** Maximum GitHub release JSON size (1 MiB). */
const MAX_GITHUB_RELEASE_BYTES = 1024 * 1024;
/** Maximum non-200 response snippet inspected for Cloudflare Managed Challenge markers (16 KiB). */
const CHALLENGE_SNIPPET_MAX_BYTES = 16 * 1024;

export const DEFAULT_ALLOWED_GITHUB_HOSTS = [
  'api.github.com',
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
  'github-releases.githubusercontent.com',
] as const;

export const DESKTOP_RULE_INVALID = 'supply:desktop_feed_manifest_invalid';
export const DESKTOP_RULE_ROLLBACK = 'supply:desktop_feed_rollback';
export const DESKTOP_RULE_SKEW = 'supply:desktop_feed_skew';
export const DESKTOP_RULE_HASH_MISMATCH = 'supply:desktop_feed_hash_mismatch';
export const DESKTOP_RULE_UNRELEASED = 'supply:desktop_feed_unreleased_version';
export const DESKTOP_RULE_HYGIENE = 'supply:desktop_feed_hygiene';

const SEVERITY_ORDER: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface DesktopIntegrityConfig {
  /** Off by default; must be explicitly true to contact remote hosts or file findings. */
  enabled?: boolean;
  /** GitHub REST API base URL (defaults to https://api.github.com). */
  githubApiUrl?: string;
  /** Optional read-only GitHub token reader (anonymous if absent). */
  token?: () => Promise<string | undefined>;
  /** Fetch implementation override (for tests). */
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
  /** DNS resolver override (for tests). */
  resolve?: ResolveAddresses;
  /** Pinned release feed hostnames (defaults to the feed's own configured hostname). */
  allowedFeedHosts?: readonly string[];
  /** Pinned GitHub Release asset download hostnames. */
  allowedGithubHosts?: readonly string[];
  /** Permit loopback initial URLs in tests only (always false in production). */
  allowLocalInitial?: boolean;
  /** Grace window in ms before cross-platform version skew raises a finding. */
  skewGraceMs?: number;
  /** Per-request timeout in ms. */
  timeoutMs?: number;
  now?: () => Date;
}

export interface DesktopDiff {
  rule: string;
  severity: Severity;
  manifest?: string;
  field: string;
  expected?: unknown;
  actual?: unknown;
  message: string;
}

interface FeedRow {
  id: string;
  app_key: string;
  repo_name: string;
  tag_prefix: string;
  feed_base_url: string;
  manifest_files: string[];
  enabled: boolean;
  last_version: string | null;
  last_snapshot: Record<string, unknown>;
}

interface ParsedManifestFile {
  url: string;
  resolvedUrl: string | null;
  sha512: string | null;
  size: number | null;
}

interface ParsedManifest {
  version: string;
  files: ParsedManifestFile[];
  releaseDate: string | null;
  releaseDateMs: number | null;
}

const payloadSchema = z.object({
  app_key: appKeySchema.optional(),
});

const feedRowSchema = z.object({
  id: z.guid(),
  app_key: appKeySchema,
  repo_name: z.string().min(1).max(200),
  tag_prefix: z.string().min(1).max(64),
  feed_base_url: z.string().regex(/^https?:\/\//),
  manifest_files: z.array(z.string().min(1).max(200)).min(1).max(12),
  enabled: z.boolean(),
  last_version: z.string().nullable(),
  last_snapshot: z.record(z.string(), z.unknown()),
});

const githubReleaseSchema = z.object({
  tag_name: z.string(),
  draft: z.boolean().optional(),
  prerelease: z.boolean().optional(),
  assets: z
    .array(
      z.object({
        name: z.string(),
        size: z.number().int().nonnegative(),
        url: z.string().optional(),
        browser_download_url: z.string().optional(),
      })
    )
    .default([]),
});

class BodyTooLargeError extends Error {
  constructor() {
    super('response body exceeded 256 KiB limit');
    this.name = 'BodyTooLargeError';
  }
}

/** Security-policy SSRF/redirect error codes that must raise a critical manifest-invalid diff. */
const SSRF_POLICY_CODES: ReadonlySet<string> = new Set([
  'non_https',
  'non_standard_port',
  'embedded_credentials',
  'ip_literal',
  'local_host',
  'private_ip',
  'too_many_redirects',
  'invalid_redirect',
  'invalid_url',
]);

/** Strict canonical semver prefix (rejects leading `v`, `=`, or whitespace-prefixed forms). */
const STRICT_SEMVER_PREFIX = /^[0-9]+\.[0-9]+\.[0-9]+/;

/**
 * Parses a strict canonical semver version string (`X.Y.Z[-prerelease][+build]`), rejecting
 * non-canonical prefixes like `v` or `=` and normalizing build metadata so `1.9.0+a` and
 * `1.9.0+b` resolve to canonical `1.9.0`.
 */
function canonicalSemver(raw: string): string | null {
  if (!STRICT_SEMVER_PREFIX.test(raw)) return null;
  const parsed = semver.parse(raw);
  return parsed === null ? null : parsed.version;
}

function normalizedHost(url: URL): string {
  const lower = url.hostname.toLowerCase().replace(/\.$/, '');
  return lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
}

function hasPathTraversal(raw: string): boolean {
  if (raw.includes('\0') || raw.includes('\\')) return true;
  let decoded: string;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    return true;
  }
  const normalized = decoded.split('?')[0]?.split('#')[0] ?? decoded;
  const segments = normalized.split('/');
  return segments.some((segment) => segment === '..' || segment === '.');
}

function shortScalar(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return cutText(String(value), 64);
  }
  return typeof value;
}

/** Validates standard base64-encoded 64-byte SHA-512 digest used by electron-updater. */
export function isValidSha512Base64(value: string): boolean {
  if (!/^[A-Za-z0-9+/]{86}==$/.test(value)) return false;
  return Buffer.from(value, 'base64').length === 64;
}

function cspReferencesHost(csp: string, expectedHost: string): boolean {
  const target = expectedHost.toLowerCase();
  for (const rawToken of csp.split(/[\s;]+/)) {
    const token = rawToken.trim().toLowerCase();
    if (token === '' || token.startsWith("'")) continue;
    const candidate = token.includes('://')
      ? token
      : `https://${token.startsWith('*.') ? token.slice(2) : token}`;
    try {
      const hostname = new URL(candidate).hostname.toLowerCase().replace(/\.$/, '');
      if (hostname === target || hostname.endsWith(`.${target}`)) return true;
    } catch {
      // Ignore non-URL CSP directives and keywords.
    }
  }
  return false;
}

/**
 * Detects Cloudflare Managed Challenge / Bot Fight Mode interstitials (matching
 * `hosted-drift.ts`), so challenged fetches record an honest `not_run` instead of a
 * false `error` or finding.
 */
export function isCloudflareChallenge(status: number, headers: Headers, bodyText = ''): boolean {
  const mitigated = headers.get('cf-mitigated');
  if (mitigated !== null && mitigated.toLowerCase().includes('challenge')) return true;
  if (status === 401 || status === 403 || status === 503) {
    const server = headers.get('server')?.toLowerCase() ?? '';
    const csp = headers.get('content-security-policy')?.toLowerCase() ?? '';
    if (cspReferencesHost(csp, 'challenges.cloudflare.com')) return true;
    if (/challenges\.cloudflare\.com|\/cdn-cgi\/challenge-platform/i.test(bodyText)) return true;
    if (
      server.includes('cloudflare') &&
      (/cf-chl-|just a moment\.\.\./i.test(bodyText) || headers.has('cf-chl-out'))
    ) {
      return true;
    }
  }
  return false;
}

/** Reads up to `maxBytes` of an error response body for challenge-marker inspection, then cancels. */
async function readSnippetWithin(
  response: Response,
  maxBytes: number,
  signal: AbortSignal
): Promise<string> {
  if (response.body === null) return '';
  const reader = (response.body as ReadableStream<Uint8Array>).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      if (signal.aborted) {
        await reader.cancel().catch(() => undefined);
        throw new Error('the desktop integrity check was stopped');
      }
      const chunk = await reader.read();
      if (chunk.done) break;
      const value: Uint8Array | undefined = chunk.value;
      if (value === undefined) continue;
      const remaining = maxBytes - total;
      if (value.byteLength >= remaining) {
        chunks.push(value.subarray(0, remaining));
        await reader.cancel().catch(() => undefined);
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } catch (error) {
    if (signal.aborted) throw error;
    await reader.cancel().catch(() => undefined);
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

/** Reads an HTTP response body as UTF-8 text enforcing a strict byte ceiling. */
async function readTextWithin(
  response: Response,
  maxBytes: number,
  signal: AbortSignal
): Promise<string> {
  const headerLength = response.headers.get('content-length');
  if (headerLength !== null && /^[0-9]+$/.test(headerLength.trim())) {
    if (Number(headerLength.trim()) > maxBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new BodyTooLargeError();
    }
  }
  if (response.body === null) return '';
  const reader = (response.body as ReadableStream<Uint8Array>).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      if (signal.aborted) {
        await reader.cancel().catch(() => undefined);
        throw new Error('the desktop integrity check was stopped');
      }
      const chunk = await reader.read();
      if (chunk.done) break;
      const value: Uint8Array | undefined = chunk.value;
      if (value === undefined) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new BodyTooLargeError();
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

type PinnedFetchResult =
  | { ok: true; response: Response }
  | { ok: false; kind: 'off_origin' | 'ssrf' | 'network'; detail: string };

async function fetchHostPinned(
  rawUrl: string,
  init: RequestInit,
  allowedHosts: ReadonlySet<string>,
  config: DesktopIntegrityConfig,
  signal: AbortSignal
): Promise<PinnedFetchResult> {
  let initial: URL;
  try {
    initial = new URL(rawUrl);
  } catch {
    return { ok: false, kind: 'ssrf', detail: 'invalid_url' };
  }
  const initialHost = normalizedHost(initial);
  const allowLocal = config.allowLocalInitial === true;
  if (!allowLocal && initial.protocol !== 'https:') {
    return { ok: false, kind: 'ssrf', detail: 'non_https' };
  }
  if (!allowedHosts.has(initialHost)) {
    return {
      ok: false,
      kind: 'off_origin',
      detail: `host ${cutText(initialHost, 120)} is not in pinned hosts`,
    };
  }

  const fetcher = config.fetch ?? globalThis.fetch;
  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const requestSignal = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]);
  try {
    const response = await fetchWithSafeRedirects(
      fetcher,
      initial.toString(),
      {
        ...init,
        signal: requestSignal,
      },
      {
        maxRedirects: 3,
        allowLocalInitial: allowLocal,
        allowedHosts,
        ...(config.resolve === undefined ? {} : { resolve: config.resolve }),
      }
    );
    return { ok: true, response };
  } catch (error) {
    if (signal.aborted) throw error;
    if (error instanceof SafeRedirectError) {
      if (error.code === 'redirect_host_refused') {
        return {
          ok: false,
          kind: 'off_origin',
          detail: cutText(error.message, 200),
        };
      }
      return { ok: false, kind: 'ssrf', detail: error.code };
    }
    return { ok: false, kind: 'network', detail: 'unreachable' };
  }
}

function resolveArtifactUrl(
  rawFileUrl: string,
  feedBaseUrl: URL,
  manifestName: string,
  diffs: DesktopDiff[]
): string | null {
  const trimmed = rawFileUrl.trim();
  if (trimmed === '' || trimmed.length > 1000) {
    diffs.push({
      rule: DESKTOP_RULE_INVALID,
      severity: 'high',
      manifest: manifestName,
      field: 'files[].url',
      actual: cutText(rawFileUrl, 120),
      message: `Manifest ${manifestName} contains an empty or oversized artifact URL.`,
    });
    return null;
  }
  if (/^http:\/\//i.test(trimmed)) {
    diffs.push({
      rule: DESKTOP_RULE_HYGIENE,
      severity: 'high',
      manifest: manifestName,
      field: 'files[].url',
      actual: cutText(trimmed, 200),
      message: `Manifest ${manifestName} references a non-HTTPS artifact URL.`,
    });
    return null;
  }
  if (hasPathTraversal(trimmed)) {
    diffs.push({
      rule: DESKTOP_RULE_INVALID,
      severity: 'high',
      manifest: manifestName,
      field: 'files[].url',
      actual: cutText(trimmed, 200),
      message: `Manifest ${manifestName} contains a path-traversal artifact URL.`,
    });
    return null;
  }
  const feedPrefix = feedBaseUrl.pathname.replace(/\/+$/, '') + '/';
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) || trimmed.startsWith('//');
  if (hasScheme) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      diffs.push({
        rule: DESKTOP_RULE_INVALID,
        severity: 'high',
        manifest: manifestName,
        field: 'files[].url',
        actual: cutText(trimmed, 200),
        message: `Manifest ${manifestName} contains an unparseable artifact URL.`,
      });
      return null;
    }
    if (parsed.protocol !== 'https:' && parsed.origin !== feedBaseUrl.origin) {
      diffs.push({
        rule: DESKTOP_RULE_HYGIENE,
        severity: 'high',
        manifest: manifestName,
        field: 'files[].url',
        actual: cutText(trimmed, 200),
        message: `Manifest ${manifestName} uses a non-HTTPS scheme.`,
      });
      return null;
    }
    if (parsed.username !== '' || parsed.password !== '') {
      diffs.push({
        rule: DESKTOP_RULE_INVALID,
        severity: 'high',
        manifest: manifestName,
        field: 'files[].url',
        message: `Manifest ${manifestName} contains embedded credentials in an artifact URL.`,
      });
      return null;
    }
    if (parsed.origin !== feedBaseUrl.origin) {
      diffs.push({
        rule: DESKTOP_RULE_INVALID,
        severity: 'high',
        manifest: manifestName,
        field: 'files[].url',
        expected: feedBaseUrl.origin,
        actual: cutText(parsed.origin, 200),
        message: `Manifest ${manifestName} points to an off-origin artifact host.`,
      });
      return null;
    }
    if (!parsed.pathname.startsWith(feedPrefix)) {
      diffs.push({
        rule: DESKTOP_RULE_INVALID,
        severity: 'high',
        manifest: manifestName,
        field: 'files[].url',
        expected: feedPrefix,
        actual: cutText(parsed.pathname, 200),
        message: `Manifest ${manifestName} contains an artifact URL outside the feed prefix.`,
      });
      return null;
    }
    return parsed.toString();
  }
  if (trimmed.startsWith('/')) {
    diffs.push({
      rule: DESKTOP_RULE_INVALID,
      severity: 'high',
      manifest: manifestName,
      field: 'files[].url',
      actual: cutText(trimmed, 200),
      message: `Manifest ${manifestName} contains an absolute-path artifact URL outside the feed prefix.`,
    });
    return null;
  }
  const baseWithSlash = feedBaseUrl.toString().replace(/\/+$/, '') + '/';
  const resolved = new URL(trimmed, baseWithSlash);
  if (
    resolved.origin !== feedBaseUrl.origin ||
    resolved.username !== '' ||
    resolved.password !== '' ||
    !resolved.pathname.startsWith(feedPrefix)
  ) {
    diffs.push({
      rule: DESKTOP_RULE_INVALID,
      severity: 'high',
      manifest: manifestName,
      field: 'files[].url',
      expected: feedBaseUrl.origin,
      actual: cutText(resolved.origin, 200),
      message: `Manifest ${manifestName} resolved outside the feed origin or prefix.`,
    });
    return null;
  }
  return resolved.toString();
}

/** Parses an electron-updater YAML manifest and validates Invariants 1 and 5. */
export function parseUpdaterManifest(
  yamlText: string,
  feedBaseUrl: URL,
  manifestName: string,
  now: Date
): { manifest: ParsedManifest | null; diffs: DesktopDiff[] } {
  const diffs: DesktopDiff[] = [];
  let raw: unknown;
  try {
    raw = parseYaml(yamlText);
  } catch {
    diffs.push({
      rule: DESKTOP_RULE_INVALID,
      severity: 'high',
      manifest: manifestName,
      field: 'yaml',
      message: `Manifest ${manifestName} failed YAML parsing.`,
    });
    return { manifest: null, diffs };
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    diffs.push({
      rule: DESKTOP_RULE_INVALID,
      severity: 'high',
      manifest: manifestName,
      field: 'yaml',
      message: `Manifest ${manifestName} did not parse to a YAML mapping.`,
    });
    return { manifest: null, diffs };
  }
  const doc = raw as Record<string, unknown>;

  const rawVersion = typeof doc.version === 'string' ? doc.version.trim() : '';
  const version = canonicalSemver(rawVersion);
  if (version === null) {
    diffs.push({
      rule: DESKTOP_RULE_INVALID,
      severity: 'high',
      manifest: manifestName,
      field: 'version',
      actual: shortScalar(doc.version),
      message: `Manifest ${manifestName} is missing a valid canonical semver version.`,
    });
    return { manifest: null, diffs };
  }

  if (!Array.isArray(doc.files) || doc.files.length === 0) {
    diffs.push({
      rule: DESKTOP_RULE_INVALID,
      severity: 'high',
      manifest: manifestName,
      field: 'files',
      message: `Manifest ${manifestName} is missing required files[] entries.`,
    });
    return { manifest: null, diffs };
  }
  if (doc.files.length > MAX_MANIFEST_FILES) {
    diffs.push({
      rule: DESKTOP_RULE_INVALID,
      severity: 'high',
      manifest: manifestName,
      field: 'files',
      actual: doc.files.length,
      message: `Manifest ${manifestName} has more than ${MAX_MANIFEST_FILES} artifact entries.`,
    });
    return { manifest: null, diffs };
  }

  const parsedFiles: ParsedManifestFile[] = [];
  for (const entry of doc.files) {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      diffs.push({
        rule: DESKTOP_RULE_INVALID,
        severity: 'high',
        manifest: manifestName,
        field: 'files[]',
        message: `Manifest ${manifestName} contains a malformed file entry.`,
      });
      continue;
    }
    const item = entry as Record<string, unknown>;
    const rawUrl = typeof item.url === 'string' ? item.url : '';
    const resolvedUrl = resolveArtifactUrl(rawUrl, feedBaseUrl, manifestName, diffs);

    const rawSize = item.size;
    let size: number | null = null;
    if (typeof rawSize === 'number' && Number.isInteger(rawSize) && rawSize > 0) {
      size = rawSize;
    } else {
      diffs.push({
        rule: DESKTOP_RULE_INVALID,
        severity: 'high',
        manifest: manifestName,
        field: 'files[].size',
        actual: shortScalar(rawSize),
        message: `Manifest ${manifestName} entry ${cutText(rawUrl, 120)} is missing a valid positive integer size.`,
      });
    }

    const rawSha = typeof item.sha512 === 'string' ? item.sha512.trim() : '';
    let sha512: string | null = null;
    if (rawSha === '') {
      diffs.push({
        rule: DESKTOP_RULE_HYGIENE,
        severity: 'high',
        manifest: manifestName,
        field: 'files[].sha512',
        message: `Manifest ${manifestName} entry ${cutText(rawUrl, 120)} is missing a sha512 digest.`,
      });
    } else if (!isValidSha512Base64(rawSha)) {
      diffs.push({
        rule: DESKTOP_RULE_HYGIENE,
        severity: 'high',
        manifest: manifestName,
        field: 'files[].sha512',
        message: `Manifest ${manifestName} entry ${cutText(rawUrl, 120)} has a malformed sha512 digest.`,
      });
    } else {
      sha512 = rawSha;
    }

    parsedFiles.push({
      url: cutText(rawUrl.trim(), 500),
      resolvedUrl,
      sha512,
      size,
    });
  }

  let releaseDate: string | null = null;
  let releaseDateMs: number | null = null;
  const rawDate = doc.releaseDate;
  if (rawDate instanceof Date && !Number.isNaN(rawDate.getTime())) {
    releaseDate = rawDate.toISOString();
    releaseDateMs = rawDate.getTime();
  } else if (typeof rawDate === 'string' && rawDate.trim() !== '') {
    const parsedMs = Date.parse(rawDate.trim());
    if (Number.isNaN(parsedMs)) {
      diffs.push({
        rule: DESKTOP_RULE_HYGIENE,
        severity: 'medium',
        manifest: manifestName,
        field: 'releaseDate',
        actual: cutText(rawDate.trim(), 64),
        message: `Manifest ${manifestName} has an unparseable releaseDate.`,
      });
    } else {
      releaseDate = rawDate.trim();
      releaseDateMs = parsedMs;
    }
  } else {
    diffs.push({
      rule: DESKTOP_RULE_HYGIENE,
      severity: 'medium',
      manifest: manifestName,
      field: 'releaseDate',
      message: `Manifest ${manifestName} is missing releaseDate.`,
    });
  }

  if (releaseDateMs !== null) {
    if (releaseDateMs > now.getTime() + DESKTOP_RELEASE_MAX_FUTURE_MS) {
      diffs.push({
        rule: DESKTOP_RULE_HYGIENE,
        severity: 'medium',
        manifest: manifestName,
        field: 'releaseDate',
        actual: cutText(releaseDate ?? '', 64),
        message: `Manifest ${manifestName} has a releaseDate more than 24 hours in the future.`,
      });
    } else if (releaseDateMs < now.getTime() - DESKTOP_RELEASE_MAX_AGE_MS) {
      diffs.push({
        rule: DESKTOP_RULE_HYGIENE,
        severity: 'medium',
        manifest: manifestName,
        field: 'releaseDate',
        actual: cutText(releaseDate ?? '', 64),
        message: `Manifest ${manifestName} has an ancient releaseDate (over 3 years old).`,
      });
    }
  }

  return {
    manifest: {
      version,
      files: parsedFiles,
      releaseDate,
      releaseDateMs,
    },
    diffs,
  };
}

function artifactBasename(urlPath: string): string {
  const clean = urlPath.split('?')[0]?.split('#')[0] ?? urlPath;
  const parts = clean.split('/');
  return parts[parts.length - 1] ?? clean;
}

async function resolveGithubSlug(
  db: Sql,
  repoName: string
): Promise<{ owner: string; repo: string } | null> {
  const [row] = await db<{ url: string }[]>`
    select url from repos where name = ${repoName} limit 1`;
  if (row !== undefined) {
    const parsed = githubRepoOf(row.url);
    if (parsed !== undefined) return { owner: parsed.owner, repo: parsed.name };
  }
  const slash = repoName.indexOf('/');
  if (slash > 0 && slash < repoName.length - 1) {
    return { owner: repoName.slice(0, slash), repo: repoName.slice(slash + 1) };
  }
  return null;
}

function ruleMetadata(rule: string, appKey: string): { title: string; remediation: string } {
  switch (rule) {
    case DESKTOP_RULE_ROLLBACK:
      return {
        title: `Desktop update feed rollback detected for ${appKey}`,
        remediation:
          'Verify release storage bucket access and audit recent publish workflows. Restore the latest signed release manifests and rotate publishing credentials if unauthorized changes occurred.',
      };
    case DESKTOP_RULE_HASH_MISMATCH:
      return {
        title: `Desktop update feed hash or artifact mismatch for ${appKey}`,
        remediation:
          'Compare the live manifest and hosted binaries on the configured feed host against the signed GitHub Release assets immediately. Republish from the verified release workflow and rotate publishing credentials if tampered.',
      };
    case DESKTOP_RULE_UNRELEASED:
      return {
        title: `Desktop update feed advertises an unreleased version for ${appKey}`,
        remediation:
          'Confirm whether the live version corresponds to an unpublished draft or unauthorized upload. Publish the matching signed GitHub Release or restore the previous verified release feed.',
      };
    case DESKTOP_RULE_SKEW:
      return {
        title: `Cross-platform version skew on desktop update feed for ${appKey}`,
        remediation:
          'Inspect desktop build workflows for failed platform uploads and re-run the release sync so all platform manifests advertise the same release version.',
      };
    case DESKTOP_RULE_HYGIENE:
      return {
        title: `Desktop update feed metadata or digest hygiene issue for ${appKey}`,
        remediation:
          'Ensure electron-updater manifests publish HTTPS-only URLs, valid base64 SHA-512 checksums, and current ISO releaseDate timestamps.',
      };
    default:
      return {
        title: `Invalid or unsafe desktop update manifest for ${appKey}`,
        remediation:
          'Inspect the live electron-updater YAML manifests on the configured feed host and ensure valid YAML, semver versions, and same-origin artifact paths with no redirects off-origin.',
      };
  }
}

interface FeedEvaluationResult {
  status: DesktopFeedStatus;
  liveVersion: string | null;
  githubReleaseTag: string | null;
  diffs: DesktopDiff[];
  observed: Record<string, unknown>;
  snapshot: Record<string, unknown>;
  nextLastVersion: string | null;
}

async function evaluateFeed(
  db: Sql,
  feed: FeedRow,
  config: DesktopIntegrityConfig,
  now: Date,
  signal: AbortSignal
): Promise<FeedEvaluationResult> {
  const diffs: DesktopDiff[] = [];
  let hasNotRun = false;
  let hasError = false;

  let feedBaseUrl: URL;
  try {
    feedBaseUrl = new URL(feed.feed_base_url);
  } catch {
    return {
      status: 'error',
      liveVersion: null,
      githubReleaseTag: null,
      diffs: [],
      observed: { error: 'invalid_feed_base_url' },
      snapshot: { error: 'invalid_feed_base_url' },
      nextLastVersion: feed.last_version,
    };
  }

  const allowedFeedHosts = new Set(
    (config.allowedFeedHosts ?? [normalizedHost(feedBaseUrl)]).map((h) => h.toLowerCase())
  );
  const githubApiUrl = (config.githubApiUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const githubApiParsed = new URL(githubApiUrl);
  const githubApiHost = normalizedHost(githubApiParsed);
  const githubApiOrigin = githubApiParsed.origin;
  const allowedGithubHosts = new Set([
    ...(config.allowedGithubHosts ?? DEFAULT_ALLOWED_GITHUB_HOSTS).map((h) => h.toLowerCase()),
    githubApiHost,
  ]);

  if (config.allowLocalInitial !== true && feedBaseUrl.protocol !== 'https:') {
    diffs.push({
      rule: DESKTOP_RULE_HYGIENE,
      severity: 'high',
      field: 'feed_base_url',
      actual: cutText(feed.feed_base_url, 200),
      message: 'Feed base URL is not HTTPS.',
    });
  }

  const parsedManifests = new Map<string, ParsedManifest>();
  const manifestObserved: Record<string, Record<string, unknown>> = {};
  const baseWithSlash = feed.feed_base_url.replace(/\/+$/, '') + '/';

  // Step 1: Fetch and parse every configured manifest file (Invariants 1 & 5).
  for (const manifestFile of feed.manifest_files) {
    if (signal.aborted) throw new Error('the desktop integrity check was stopped');
    if (hasPathTraversal(manifestFile) || manifestFile.includes('/')) {
      diffs.push({
        rule: DESKTOP_RULE_INVALID,
        severity: 'high',
        manifest: manifestFile,
        field: 'manifest_files',
        message: `Configured manifest filename ${cutText(manifestFile, 120)} is unsafe.`,
      });
      continue;
    }
    const manifestUrl = new URL(manifestFile, baseWithSlash).toString();
    const fetched = await fetchHostPinned(
      manifestUrl,
      { method: 'GET', headers: { Accept: 'text/yaml, text/plain, */*' } },
      allowedFeedHosts,
      config,
      signal
    );
    if (!fetched.ok) {
      if (fetched.kind === 'off_origin') {
        diffs.push({
          rule: DESKTOP_RULE_INVALID,
          severity: 'critical',
          manifest: manifestFile,
          field: 'redirect',
          actual: fetched.detail,
          message: `Manifest ${manifestFile} attempted an off-origin redirect: ${fetched.detail}.`,
        });
        manifestObserved[manifestFile] = { status: 'off_origin', detail: fetched.detail };
      } else if (fetched.kind === 'ssrf' && SSRF_POLICY_CODES.has(fetched.detail)) {
        diffs.push({
          rule: DESKTOP_RULE_INVALID,
          severity: 'critical',
          manifest: manifestFile,
          field: 'redirect',
          actual: fetched.detail,
          message: `Manifest ${manifestFile} violated HTTPS/SSRF redirect policy: ${fetched.detail}.`,
        });
        manifestObserved[manifestFile] = { status: 'invalid', detail: fetched.detail };
      } else {
        hasError = true;
        manifestObserved[manifestFile] = { status: 'error', detail: fetched.detail };
      }
      continue;
    }
    const { response } = fetched;
    if (response.status !== 200) {
      let challenged = isCloudflareChallenge(response.status, response.headers);
      if (
        !challenged &&
        (response.status === 401 || response.status === 403 || response.status === 503)
      ) {
        const snippet = await readSnippetWithin(response, CHALLENGE_SNIPPET_MAX_BYTES, signal);
        challenged = isCloudflareChallenge(response.status, response.headers, snippet);
      } else {
        await response.body?.cancel().catch(() => undefined);
      }
      if (challenged) {
        hasNotRun = true;
        manifestObserved[manifestFile] = {
          status: 'not_run',
          reason: 'cloudflare_challenge',
          http_status: response.status,
        };
      } else if (response.status === 404) {
        diffs.push({
          rule: DESKTOP_RULE_INVALID,
          severity: 'high',
          manifest: manifestFile,
          field: 'http_status',
          expected: 200,
          actual: response.status,
          message: `Manifest ${manifestFile} returned HTTP 404 from update feed.`,
        });
        manifestObserved[manifestFile] = { status: 'missing', http_status: response.status };
      } else {
        hasError = true;
        manifestObserved[manifestFile] = { status: 'error', http_status: response.status };
      }
      continue;
    }
    let bodyText: string;
    try {
      bodyText = await readTextWithin(response, DESKTOP_YAML_MAX_BYTES, signal);
    } catch (error) {
      if (signal.aborted) throw error;
      if (error instanceof BodyTooLargeError) {
        diffs.push({
          rule: DESKTOP_RULE_INVALID,
          severity: 'high',
          manifest: manifestFile,
          field: 'body_bytes',
          message: `Manifest ${manifestFile} exceeded the 256 KiB size limit.`,
        });
        manifestObserved[manifestFile] = { status: 'too_large' };
      } else {
        hasError = true;
        manifestObserved[manifestFile] = { status: 'read_error' };
      }
      continue;
    }
    const parsed = parseUpdaterManifest(bodyText, feedBaseUrl, manifestFile, now);
    diffs.push(...parsed.diffs);
    if (parsed.manifest !== null) {
      parsedManifests.set(manifestFile, parsed.manifest);
      manifestObserved[manifestFile] = {
        status: parsed.diffs.length === 0 ? 'ok' : 'drifted',
        version: cutText(parsed.manifest.version, 64),
        releaseDate: parsed.manifest.releaseDate,
        files: parsed.manifest.files.map((file) => ({
          url: file.url,
          size: file.size,
          sha512_present: file.sha512 !== null,
          sha512_prefix: file.sha512 === null ? null : file.sha512.slice(0, 12),
        })),
      };
    } else {
      manifestObserved[manifestFile] = { status: 'invalid' };
    }
  }

  // Compute version summary across parsed manifests.
  const distinctVersions = [...new Set([...parsedManifests.values()].map((m) => m.version))].sort(
    semver.compare
  );
  const minLiveVersion = distinctVersions[0] ?? null;
  const maxLiveVersion = distinctVersions[distinctVersions.length - 1] ?? null;

  // Step 2: Invariant 2 - No version rollback below feed.last_version.
  let rolledBack = false;
  const lastVerifiedVersion =
    feed.last_version === null ? null : (semver.valid(feed.last_version) ?? null);
  if (
    lastVerifiedVersion !== null &&
    minLiveVersion !== null &&
    semver.lt(minLiveVersion, lastVerifiedVersion)
  ) {
    rolledBack = true;
    diffs.push({
      rule: DESKTOP_RULE_ROLLBACK,
      severity: 'critical',
      field: 'version',
      expected: `>= ${lastVerifiedVersion}`,
      actual: cutText(minLiveVersion, 64),
      message: `Live feed version ${cutText(minLiveVersion, 64)} rolled back below last verified version ${cutText(lastVerifiedVersion, 64)}.`,
    });
  }

  // Step 3: Invariant 3 - Cross-platform version skew across manifest_files.
  const skewGraceMs = config.skewGraceMs ?? DESKTOP_SKEW_GRACE_MS;
  let nextSkewFirstSeenAt: string | null = null;
  let skewWithinGrace = false;
  if (distinctVersions.length > 1) {
    const prevSkewRaw = feed.last_snapshot.skew_first_seen_at;
    const prevSkewMs =
      typeof prevSkewRaw === 'string' && !Number.isNaN(Date.parse(prevSkewRaw))
        ? Date.parse(prevSkewRaw)
        : null;
    const releaseDateTimes = [...parsedManifests.values()]
      .map((m) => m.releaseDateMs)
      .filter((ms): ms is number => ms !== null && ms <= now.getTime());
    const newestReleaseMs = releaseDateTimes.length > 0 ? Math.max(...releaseDateTimes) : null;
    const originMs =
      prevSkewMs !== null && newestReleaseMs !== null
        ? Math.min(prevSkewMs, newestReleaseMs)
        : (prevSkewMs ?? newestReleaseMs ?? now.getTime());
    nextSkewFirstSeenAt = new Date(originMs).toISOString();
    const skewAgeMs = now.getTime() - originMs;
    if (skewAgeMs >= skewGraceMs) {
      const versionMap = Object.fromEntries(
        [...parsedManifests.entries()].map(([file, m]) => [file, cutText(m.version, 64)])
      );
      diffs.push({
        rule: DESKTOP_RULE_SKEW,
        severity: 'medium',
        field: 'manifest_files.version',
        actual: versionMap,
        message: `Cross-platform version skew across manifests (${distinctVersions.join(', ')}) persisted past the ${Math.round(skewGraceMs / 60_000)}-minute grace window.`,
      });
    } else {
      skewWithinGrace = true;
    }
  }

  // Step 4A: Invariant 4 - GitHub Release cross-check.
  const liveVersion = rolledBack ? minLiveVersion : maxLiveVersion;
  const primaryTag = liveVersion === null ? null : `${feed.tag_prefix}${liveVersion}`;
  const githubObserved: Record<string, unknown> = {};
  const token = config.token === undefined ? undefined : await config.token();
  const rawFetcher = config.fetch;
  const ghFetch: GithubReader['fetch'] =
    rawFetcher === undefined
      ? globalThis.fetch
      : (input, init) =>
          rawFetcher(
            typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url,
            init ?? {}
          );
  const ghReader: GithubReader = {
    apiUrl: githubApiUrl,
    ...(token === undefined ? {} : { token }),
    fetch: ghFetch,
    timeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
  };
  const slug = await resolveGithubSlug(db, feed.repo_name);

  for (const version of distinctVersions) {
    if (signal.aborted) throw new Error('the desktop integrity check was stopped');
    const tag = `${feed.tag_prefix}${version}`;
    if (slug === null) {
      hasNotRun = true;
      githubObserved[tag] = { status: 'not_run', reason: 'repo_slug_unknown' };
      continue;
    }
    const releasePath = `/repos/${encodeURIComponent(slug.owner)}/${encodeURIComponent(slug.repo)}/releases/tags/${encodeURIComponent(tag)}`;
    const ghAnswer = await githubGet(ghReader, releasePath, MAX_GITHUB_RELEASE_BYTES, signal);
    if (!ghAnswer.ok) {
      if (ghAnswer.class === 'not_found' && token !== undefined) {
        diffs.push({
          rule: DESKTOP_RULE_UNRELEASED,
          severity: 'high',
          field: 'github_release',
          expected: tag,
          actual: 'not_found',
          message: `No GitHub Release exists for tag ${cutText(tag, 128)}.`,
        });
        githubObserved[tag] = { status: 'unreleased', reason: 'not_found' };
      } else {
        hasNotRun = true;
        githubObserved[tag] = {
          status: 'not_run',
          reason: ghAnswer.class === 'not_found' ? 'not_found_unauthenticated' : ghAnswer.class,
        };
      }
      continue;
    }
    const parsedRelease = githubReleaseSchema.safeParse(ghAnswer.value);
    if (!parsedRelease.success) {
      hasNotRun = true;
      githubObserved[tag] = { status: 'not_run', reason: 'malformed' };
      continue;
    }
    const release = parsedRelease.data;
    if (release.draft === true) {
      diffs.push({
        rule: DESKTOP_RULE_UNRELEASED,
        severity: 'high',
        field: 'github_release.draft',
        expected: false,
        actual: true,
        message: `GitHub Release ${cutText(tag, 128)} is still marked as a draft.`,
      });
      githubObserved[tag] = { status: 'draft', tag: cutText(release.tag_name, 128) };
      continue;
    }

    const assetByName = new Map(release.assets.map((asset) => [asset.name, asset]));
    let tagMatchedAll = true;
    let tagNotRun = false;

    for (const [manifestFile, r2Manifest] of parsedManifests) {
      if (r2Manifest.version !== version) continue;
      if (signal.aborted) throw new Error('the desktop integrity check was stopped');

      // Verify artifact asset sizes if present on the GitHub Release.
      for (const r2File of r2Manifest.files) {
        const baseName = artifactBasename(r2File.url);
        const artifactAsset = assetByName.get(baseName);
        if (
          artifactAsset !== undefined &&
          r2File.size !== null &&
          artifactAsset.size !== r2File.size
        ) {
          tagMatchedAll = false;
          diffs.push({
            rule: DESKTOP_RULE_HASH_MISMATCH,
            severity: 'critical',
            manifest: manifestFile,
            field: 'github_release.asset.size',
            expected: artifactAsset.size,
            actual: r2File.size,
            message: `Manifest ${manifestFile} size for ${cutText(baseName, 120)} (${r2File.size}) does not match GitHub Release asset size (${artifactAsset.size}).`,
          });
        }
      }

      const ghManifestAsset = assetByName.get(manifestFile);
      if (ghManifestAsset === undefined) {
        tagNotRun = true;
        hasNotRun = true;
        manifestObserved[manifestFile] = {
          ...(manifestObserved[manifestFile] ?? {}),
          github_manifest: 'missing_asset',
        };
        continue;
      }
      const assetUrl = ghManifestAsset.url ?? ghManifestAsset.browser_download_url;
      if (assetUrl === undefined) {
        tagNotRun = true;
        hasNotRun = true;
        continue;
      }
      const assetHeaders: Record<string, string> = {
        Accept: 'application/octet-stream',
        'User-Agent': 'panoptes',
      };
      let assetOrigin: string | null = null;
      try {
        assetOrigin = new URL(assetUrl).origin;
      } catch {
        // Leave assetOrigin null for unparseable URLs so Authorization is never attached.
      }
      if (token !== undefined && assetOrigin === githubApiOrigin) {
        assetHeaders.Authorization = `Bearer ${token}`;
      }
      const assetFetched = await fetchHostPinned(
        assetUrl,
        { method: 'GET', headers: assetHeaders },
        allowedGithubHosts,
        config,
        signal
      );
      if (!assetFetched.ok) {
        tagNotRun = true;
        hasNotRun = true;
        manifestObserved[manifestFile] = {
          ...(manifestObserved[manifestFile] ?? {}),
          github_manifest: `not_run:${assetFetched.detail}`,
        };
        continue;
      }
      if (assetFetched.response.status !== 200) {
        await assetFetched.response.body?.cancel().catch(() => undefined);
        tagNotRun = true;
        hasNotRun = true;
        manifestObserved[manifestFile] = {
          ...(manifestObserved[manifestFile] ?? {}),
          github_manifest: `http_${assetFetched.response.status}`,
        };
        continue;
      }
      let ghYamlText: string;
      try {
        ghYamlText = await readTextWithin(assetFetched.response, DESKTOP_YAML_MAX_BYTES, signal);
      } catch (error) {
        if (signal.aborted) throw error;
        tagNotRun = true;
        hasNotRun = true;
        continue;
      }
      const ghParsed = parseUpdaterManifest(ghYamlText, feedBaseUrl, manifestFile, now);
      if (ghParsed.manifest === null) {
        tagNotRun = true;
        hasNotRun = true;
        manifestObserved[manifestFile] = {
          ...(manifestObserved[manifestFile] ?? {}),
          github_manifest: 'invalid',
        };
        continue;
      }
      if (ghParsed.manifest.version !== r2Manifest.version) {
        tagMatchedAll = false;
        diffs.push({
          rule: DESKTOP_RULE_HASH_MISMATCH,
          severity: 'critical',
          manifest: manifestFile,
          field: 'github_manifest.version',
          expected: cutText(ghParsed.manifest.version, 64),
          actual: cutText(r2Manifest.version, 64),
          message: `R2 manifest ${manifestFile} version does not match GitHub Release manifest version.`,
        });
      }
      const ghFileByName = new Map(
        ghParsed.manifest.files.map((f) => [artifactBasename(f.url), f])
      );
      let manifestHashOk = true;
      let manifestNotRun = false;
      for (const r2File of r2Manifest.files) {
        const baseName = artifactBasename(r2File.url);
        const ghFile = ghFileByName.get(baseName);
        if (ghFile === undefined) {
          manifestHashOk = false;
          tagMatchedAll = false;
          diffs.push({
            rule: DESKTOP_RULE_HASH_MISMATCH,
            severity: 'critical',
            manifest: manifestFile,
            field: 'github_manifest.files',
            expected: 'artifact present in GitHub Release manifest',
            actual: cutText(baseName, 120),
            message: `R2 manifest ${manifestFile} references artifact ${cutText(baseName, 120)} not present in GitHub Release manifest.`,
          });
          continue;
        }
        if (ghFile.sha512 === null || ghFile.size === null) {
          manifestNotRun = true;
          tagNotRun = true;
          hasNotRun = true;
        }
        if (r2File.sha512 !== null && ghFile.sha512 !== null && r2File.sha512 !== ghFile.sha512) {
          manifestHashOk = false;
          tagMatchedAll = false;
          diffs.push({
            rule: DESKTOP_RULE_HASH_MISMATCH,
            severity: 'critical',
            manifest: manifestFile,
            field: 'files[].sha512',
            expected: ghFile.sha512.slice(0, 16) + '...',
            actual: r2File.sha512.slice(0, 16) + '...',
            message: `R2 manifest ${manifestFile} sha512 for ${cutText(baseName, 120)} does not match GitHub Release manifest.`,
          });
        }
        if (r2File.size !== null && ghFile.size !== null && r2File.size !== ghFile.size) {
          manifestHashOk = false;
          tagMatchedAll = false;
          diffs.push({
            rule: DESKTOP_RULE_HASH_MISMATCH,
            severity: 'critical',
            manifest: manifestFile,
            field: 'files[].size',
            expected: ghFile.size,
            actual: r2File.size,
            message: `R2 manifest ${manifestFile} size for ${cutText(baseName, 120)} (${r2File.size}) does not match GitHub Release manifest (${ghFile.size}).`,
          });
        }
      }
      manifestObserved[manifestFile] = {
        ...(manifestObserved[manifestFile] ?? {}),
        github_manifest: !manifestHashOk ? 'mismatch' : manifestNotRun ? 'not_run' : 'matched',
      };
    }

    githubObserved[tag] = {
      status: !tagMatchedAll ? 'mismatch' : tagNotRun ? 'not_run' : 'ok',
      tag: cutText(release.tag_name, 128),
      assets_count: release.assets.length,
    };
  }

  // Step 4B: Invariant 4 - R2 artifact HEAD check (HTTP 200 + exact Content-Length).
  const headObserved: Record<string, unknown> = {};
  const checkedArtifactUrls = new Set<string>();
  let headChecks = 0;
  let headChecksCapped = false;
  for (const [manifestFile, manifest] of parsedManifests) {
    for (const file of manifest.files) {
      if (file.resolvedUrl === null || checkedArtifactUrls.has(file.resolvedUrl)) continue;
      if (headChecks >= MAX_HEAD_CHECKS_PER_FEED) {
        headChecksCapped = true;
        hasNotRun = true;
        break;
      }
      if (signal.aborted) throw new Error('the desktop integrity check was stopped');
      checkedArtifactUrls.add(file.resolvedUrl);
      headChecks += 1;

      const headResult = await fetchHostPinned(
        file.resolvedUrl,
        { method: 'HEAD' },
        allowedFeedHosts,
        config,
        signal
      );
      const key = cutText(file.url, 120);
      if (!headResult.ok) {
        if (headResult.kind === 'off_origin') {
          diffs.push({
            rule: DESKTOP_RULE_INVALID,
            severity: 'critical',
            manifest: manifestFile,
            field: 'artifact_head.redirect',
            actual: headResult.detail,
            message: `R2 artifact ${key} attempted an off-origin redirect: ${headResult.detail}.`,
          });
          headObserved[key] = { status: 'off_origin', detail: headResult.detail };
        } else if (headResult.kind === 'ssrf' && SSRF_POLICY_CODES.has(headResult.detail)) {
          diffs.push({
            rule: DESKTOP_RULE_INVALID,
            severity: 'critical',
            manifest: manifestFile,
            field: 'artifact_head.redirect',
            actual: headResult.detail,
            message: `R2 artifact ${key} violated HTTPS/SSRF redirect policy: ${headResult.detail}.`,
          });
          headObserved[key] = { status: 'invalid', detail: headResult.detail };
        } else {
          hasNotRun = true;
          headObserved[key] = { status: 'not_run', detail: headResult.detail };
        }
        continue;
      }
      const { response } = headResult;
      await response.body?.cancel().catch(() => undefined);
      if (response.status !== 200) {
        if (isCloudflareChallenge(response.status, response.headers)) {
          hasNotRun = true;
          headObserved[key] = {
            status: 'not_run',
            reason: 'cloudflare_challenge',
            http_status: response.status,
          };
        } else if (response.status === 404 || response.status === 410) {
          diffs.push({
            rule: DESKTOP_RULE_HASH_MISMATCH,
            severity: 'critical',
            manifest: manifestFile,
            field: 'artifact_head.status',
            expected: 200,
            actual: response.status,
            message: `R2 artifact ${key} HEAD returned HTTP ${response.status}.`,
          });
          headObserved[key] = { status: 'missing', http_status: response.status };
        } else {
          hasNotRun = true;
          headObserved[key] = { status: 'not_run', http_status: response.status };
        }
        continue;
      }
      const rawLen = response.headers.get('content-length')?.trim() ?? '';
      const contentLength = /^[0-9]+$/.test(rawLen) ? Number(rawLen) : null;
      if (file.size !== null && contentLength !== file.size) {
        diffs.push({
          rule: DESKTOP_RULE_HASH_MISMATCH,
          severity: 'critical',
          manifest: manifestFile,
          field: 'artifact_head.content_length',
          expected: file.size,
          actual: contentLength,
          message: `R2 artifact ${key} Content-Length (${contentLength ?? 'missing'}) does not match manifest size (${file.size}).`,
        });
        headObserved[key] = {
          status: 'size_mismatch',
          expected_size: file.size,
          content_length: contentLength,
        };
      } else {
        headObserved[key] = { status: 'ok', content_length: contentLength };
      }
    }
  }

  let status: DesktopFeedStatus;
  if (diffs.length > 0) status = 'drifted';
  else if (hasError) status = 'error';
  else if (hasNotRun) status = 'not_run';
  else if (parsedManifests.size === 0) status = 'error';
  else status = 'ok';

  // Advance last_version only on a complete, unskewed, verified `ok` check so staggered rollouts
  // during the grace window never trigger false rollbacks and tampered/unreleased versions never
  // permanently lock out recovery.
  let nextLastVersion = feed.last_version;
  if (
    status === 'ok' &&
    !skewWithinGrace &&
    distinctVersions.length === 1 &&
    minLiveVersion !== null
  ) {
    if (lastVerifiedVersion === null || semver.gt(minLiveVersion, lastVerifiedVersion)) {
      nextLastVersion = cutText(minLiveVersion, 64);
    }
  }

  const githubSummary =
    primaryTag !== null && githubObserved[primaryTag] !== undefined
      ? githubObserved[primaryTag]
      : { status: distinctVersions.length === 0 ? 'not_run' : 'unknown' };

  const observed: Record<string, unknown> = {
    manifests: manifestObserved,
    github_release: githubSummary,
    github_releases: githubObserved,
    artifact_head: headObserved,
    distinct_versions: distinctVersions,
    ...(skewWithinGrace ? { skew_within_grace: true } : {}),
    ...(headChecksCapped ? { artifact_head_capped: true } : {}),
  };

  const snapshot: Record<string, unknown> = {
    checked_at: now.toISOString(),
    live_version: liveVersion === null ? null : cutText(liveVersion, 64),
    github_release_tag: primaryTag === null ? null : cutText(primaryTag, 128),
    github_release: githubSummary,
    manifests: manifestObserved,
    artifact_head: headObserved,
    ...(nextSkewFirstSeenAt === null ? {} : { skew_first_seen_at: nextSkewFirstSeenAt }),
  };

  return {
    status,
    liveVersion: liveVersion === null ? null : cutText(liveVersion, 64),
    githubReleaseTag: primaryTag === null ? null : cutText(primaryTag, 128),
    diffs,
    observed,
    snapshot,
    nextLastVersion,
  };
}

/**
 * Scanner handler for `desktop.integrity`. Strictly opt-in (`enabled: true`).
 * Checks one enabled feed (when `payload.app_key` is set) or all enabled feeds.
 */
export function desktopIntegrityCheck(config: DesktopIntegrityConfig = {}): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    if (config.enabled !== true) {
      return { not_run: 1, not_run_reason: 'desktop integrity engine is disabled' };
    }
    const payload = readPayload(job.payload.text, payloadSchema);
    const rows = (
      await ctx.db`
        select id, app_key, repo_name, tag_prefix, feed_base_url, manifest_files,
               enabled, last_version, last_snapshot
        from desktop_release_feeds
        where enabled
          ${payload.app_key === undefined ? ctx.db`` : ctx.db`and app_key = ${payload.app_key}`}
        order by app_key collate "C"`
    ).map((row) => feedRowSchema.parse(row));

    let feedsChecked = 0;
    let feedsOk = 0;
    let feedsDrifted = 0;
    let feedsNotRun = 0;
    let feedsError = 0;
    let findingsCreated = 0;
    let findingsClosed = 0;

    for (const feed of rows) {
      if (ctx.signal.aborted) throw new Error('the desktop integrity check was stopped');
      const at = now();
      const evaluated = await evaluateFeed(ctx.db, feed, config, at, ctx.signal);
      feedsChecked += 1;
      if (evaluated.status === 'ok') feedsOk += 1;
      else if (evaluated.status === 'drifted') feedsDrifted += 1;
      else if (evaluated.status === 'not_run') feedsNotRun += 1;
      else feedsError += 1;

      await ctx.db.begin(async (tx) => {
        await tx`
          insert into desktop_release_checks
            (feed_id, checked_at, status, live_version, github_release_tag, diffs, observed)
          values
            (${feed.id}, ${at}, ${evaluated.status}, ${evaluated.liveVersion},
             ${evaluated.githubReleaseTag}, ${tx.json(evaluated.diffs)},
             ${tx.json(evaluated.observed)})`;
        // Only update the 5 columns granted to panoptes_scanner on desktop_release_feeds.
        await tx`
          update desktop_release_feeds
          set last_checked_at = ${at},
              last_version = ${evaluated.nextLastVersion},
              last_status = ${evaluated.status},
              last_snapshot = ${tx.json(evaluated.snapshot)},
              updated_at = ${at}
          where id = ${feed.id}`;

        const assetKey = `repo:${feed.repo_name}`;
        if (evaluated.diffs.length > 0) {
          await repositoryAsset(tx, feed.repo_name, at);
          const byRule = new Map<string, DesktopDiff[]>();
          for (const diff of evaluated.diffs) {
            const list = byRule.get(diff.rule) ?? [];
            list.push(diff);
            byRule.set(diff.rule, list);
          }
          for (const [rule, ruleDiffs] of byRule) {
            const highestSeverity = ruleDiffs.reduce<Severity>(
              (best, item) =>
                SEVERITY_ORDER[item.severity] > SEVERITY_ORDER[best] ? item.severity : best,
              'info'
            );
            const meta = ruleMetadata(rule, feed.app_key);
            const summary = ruleDiffs
              .slice(0, 5)
              .map((d) => cutText(d.message, 300))
              .join(' ');
            const filed = await fileFinding(tx, at, {
              source: 'scanner',
              rule_id: rule,
              asset_key: assetKey,
              severity: highestSeverity,
              title: cutText(meta.title, 400),
              anchor: feed.app_key,
              location: {
                app_key: feed.app_key,
                feed_base_url: cutText(feed.feed_base_url, 500),
                manifest_files: feed.manifest_files.map((f) => cutText(f, 200)),
              },
              evidence: {
                app_key: feed.app_key,
                live_version: evaluated.liveVersion,
                github_release_tag: evaluated.githubReleaseTag,
                diffs: ruleDiffs.slice(0, 20).map((d) => ({
                  ...d,
                  message: cutText(d.message, 400),
                })),
              },
              description: cutText(summary, 4000),
              remediation: meta.remediation,
            });
            if (filed.filed.created) findingsCreated += 1;
          }
        } else if (evaluated.status === 'ok') {
          // Auto-close resolved supply:desktop_feed_* findings ONLY on complete `ok` checks.
          const openFindings = await tx<{ id: string }[]>`
            select f.id
            from findings f
            join assets a on a.id = f.asset_id
            where f.source = 'scanner'
              and f.rule_id like 'supply:desktop_feed_%'
              and f.status in ('open', 'awaiting_promotion')
              and a.key = ${assetKey}
              and f.location ->> 'app_key' = ${feed.app_key}`;
          for (const open of openFindings) {
            if (
              await closeFinding(
                tx,
                open.id,
                at,
                `Closed as fixed by the scanner: desktop release feed ${feed.app_key} passed complete integrity verification at version ${evaluated.liveVersion ?? 'unknown'}.`
              )
            ) {
              findingsClosed += 1;
            }
          }
        }
      });

      await ctx.heartbeat();
    }

    return {
      feeds_checked: feedsChecked,
      feeds_ok: feedsOk,
      feeds_drifted: feedsDrifted,
      feeds_not_run: feedsNotRun,
      feeds_error: feedsError,
      findings_created: findingsCreated,
      findings_closed: findingsClosed,
    };
  };
}
