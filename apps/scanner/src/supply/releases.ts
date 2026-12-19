// Security fixes with no advisory: for a direct dependency with newer releases, the release notes
// between the locked version and the latest, read from GitHub's releases of the package's source
// repository. A release whose notes speak of a security fix, when no advisory the platform holds
// already names a fix in that range, is flagged.

import { z } from 'zod';
import { type GithubReader, githubGet } from '../github-read.js';
import {
  type Affected,
  type MatchableEcosystem,
  OSV_ECOSYSTEMS,
  comparable,
  compareVersions,
  normalisedName,
} from '../intel/range.js';
import { kept } from './registry.js';

const LINE_MAX = 300;
const LINE_EVAL_MAX = 16_384;
const LINES_PER_RELEASE = 5;
const RELEASES_MAX_BYTES = 16 * 1024 * 1024;

const POSITIVE: readonly RegExp[] = [
  /\bsecurity\s+(?:fix(?:es|ed)?|patch(?:es|ed)?|issues?|vulnerabilit(?:y|ies)|advisor(?:y|ies)|bugs?|flaws?|holes?|problems?|release|update)\b/i,
  /\b(?:fix(?:es|ed)?|patch(?:es|ed)?|address(?:es|ed)?|resolve[sd]?|mitigate[sd]?|close[sd]?)\b[^.]{0,60}\bvulnerabilit(?:y|ies)\b/i,
  /\bvulnerabilit(?:y|ies)\b[^.]{0,40}\b(?:fixed|patched|addressed|resolved|mitigated)\b/i,
  /\bCVE-\d{4}-\d{4,}\b/,
  /\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b/i,
  /\b(?:fix(?:es|ed)?|prevent(?:s|ed)?|patch(?:es|ed)?|block(?:s|ed)?|guards? against)\b[^.]{0,40}\b(?:XSS|cross[- ]site scripting|SSRF|server[- ]side request forgery|CSRF|RCE|remote code execution|prototype pollution|path traversal|directory traversal|ReDoS|denial of service|DoS|SQL injection|command injection|code injection|header injection|request smuggling|open redirect|arbitrary (?:file|code))\b/i,
  /^(?:[-*]\s+)?\*{0,3}security\*{0,3}\s*:/i,
];

const TRAILING_PUNCT = new Set(['.', ',', ';', ':', '!', '?', ')', "'", '"', '`']);
const DOC_EXTENSION = /\.(?:md|txt|rst|html?)$/i;

function stripMarkdownLinks(line: string): string {
  let out = '';
  let at = 0;
  while (at < line.length) {
    const start = line.indexOf('](', at);
    if (start < 0) {
      out += line.slice(at);
      break;
    }
    const end = line.indexOf(')', start + 2);
    if (end < 0) {
      out += line.slice(at);
      break;
    }
    out += line.slice(at, start + 1);
    at = end + 1;
  }
  return out;
}

function stripTrailingPunct(token: string): string {
  let end = token.length;
  while (end > 0 && TRAILING_PUNCT.has(token[end - 1] ?? '')) end -= 1;
  return token.slice(0, end);
}

function prose(line: string): string {
  const withoutLinks = stripMarkdownLinks(line).replace(/https?:\/\/[^\s)]+/gi, ' ');
  return withoutLinks
    .split(/(\s+)/)
    .map((part) => (DOC_EXTENSION.test(stripTrailingPunct(part)) ? ' ' : part))
    .join('');
}

export function securityLines(body: string): string[] {
  const flagged: string[] = [];
  let inSecurity = false;
  for (const raw of body.split(/\r?\n/)) {
    const line = raw.trimEnd();
    const trimmed = line.trimStart();
    if (trimmed === '') continue;
    const heading = /^(#{1,6})\s*(.*)$/.exec(trimmed);
    if (heading !== null) {
      inSecurity = /^security\b/i.test((heading[2] ?? '').trim());
      continue;
    }
    const evaluated = trimmed.length > LINE_EVAL_MAX ? trimmed.slice(0, LINE_EVAL_MAX) : trimmed;
    const judged = prose(evaluated).trimStart();
    if ((inSecurity && /^[-*]\s+/.test(trimmed)) || POSITIVE.some((rule) => rule.test(judged))) {
      flagged.push(line);
    }
  }
  return flagged;
}

export function githubSlug(url: string | null): string | undefined {
  if (url === null) return undefined;
  const short = /^github:([A-Za-z0-9-]{1,100})\/([A-Za-z0-9._-]{1,100})$/.exec(url.trim());
  const long =
    /^(?:git\+)?(?:https?|git|ssh):\/\/(?:git@)?github\.com[/:]([A-Za-z0-9-]{1,100})\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?\/?(?:[#?].*)?$/i.exec(
      url.trim()
    );
  const match = short ?? long;
  const owner = match?.[1];
  const name = match?.[2];
  if (owner === undefined || name === undefined || name === '.' || name === '..') return undefined;
  return `${owner}/${name}`;
}

export function releaseVersion(tag: string, pkg: string): string | undefined {
  const at = tag.lastIndexOf('@');
  if (at > 0) return tag.slice(0, at) === pkg ? tag.slice(at + 1) : undefined;
  const bare = pkg.slice(pkg.lastIndexOf('/') + 1);
  const prefixed = /^(.+)-v?(\d.*)$/.exec(tag);
  if (prefixed !== null && !/^v?\d/.test(tag)) {
    return prefixed[1] === bare ? prefixed[2] : undefined;
  }
  return /^v?\d/.test(tag) ? tag.replace(/^v/, '') : undefined;
}

export interface StoredRelease {
  tag: string;
  name: string;
  published_at: string | null;
  lines: string[];
}

const releaseSchema = z.object({
  tag_name: z.string(),
  name: z.string().nullish(),
  body: z.string().nullish(),
  published_at: z.string().nullish(),
  draft: z.boolean().optional(),
  prerelease: z.boolean().optional(),
});

export type ReleasesRead =
  | { outcome: 'ok'; releases: StoredRelease[] }
  | {
      outcome: 'not_run';
      class:
        'unreachable' | 'http_error' | 'too_large' | 'malformed' | 'not_found' | 'rate_limited';
    };

export async function readReleases(
  reader: GithubReader,
  slug: string,
  signal: AbortSignal
): Promise<ReleasesRead> {
  const [owner, name] = slug.split('/');
  if (owner === undefined || name === undefined) return { outcome: 'not_run', class: 'malformed' };
  const answer = await githubGet(
    reader,
    `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/releases?per_page=100`,
    RELEASES_MAX_BYTES,
    signal
  );
  if (!answer.ok)
    return {
      outcome: 'not_run',
      class: answer.class === 'not_permitted' ? 'http_error' : answer.class,
    };
  const list = z.array(z.unknown()).safeParse(answer.value);
  if (!list.success) return { outcome: 'not_run', class: 'malformed' };
  const releases: StoredRelease[] = [];
  for (const raw of list.data) {
    const release = releaseSchema.safeParse(raw);
    if (!release.success || release.data.draft === true) continue;
    const tag = kept(release.data.tag_name, 200);
    if (tag === null) continue;
    releases.push({
      tag,
      name: kept(release.data.name, 200) ?? '',
      published_at: kept(release.data.published_at, 40),
      lines: securityLines(release.data.body ?? '')
        .slice(0, LINES_PER_RELEASE)
        .map((line) => kept(line, LINE_MAX))
        .filter((line): line is string => line !== null),
    });
  }
  return { outcome: 'ok', releases };
}

export interface Flagged {
  tag: string;
  version: string;
  published_at: string | null;
  lines: string[];
}

function covered(
  advisories: readonly Affected[],
  ecosystem: MatchableEcosystem,
  name: string,
  locked: string,
  version: string
): boolean {
  const osv = OSV_ECOSYSTEMS[ecosystem];
  const wanted = normalisedName(ecosystem, name);
  for (const entry of advisories) {
    if (entry.ecosystem !== osv || normalisedName(ecosystem, entry.package) !== wanted) continue;
    for (const range of entry.ranges) {
      for (const event of range.events) {
        if (!('fixed' in event)) continue;
        const fixed = comparable(ecosystem, event.fixed);
        if (fixed === undefined) continue;
        if (
          compareVersions(ecosystem, fixed, locked) > 0 &&
          compareVersions(ecosystem, fixed, version) <= 0
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

export function flaggedReleases(
  releases: readonly StoredRelease[],
  dependency: { ecosystem: MatchableEcosystem; name: string; locked: string; latest: string },
  advisories: readonly Affected[]
): Flagged[] {
  const { ecosystem, name } = dependency;
  const locked = comparable(ecosystem, dependency.locked);
  const latest = comparable(ecosystem, dependency.latest);
  if (locked === undefined || latest === undefined) return [];
  const flagged: Flagged[] = [];
  for (const release of releases) {
    if (release.lines.length === 0) continue;
    const named = releaseVersion(release.tag, name);
    const version = named === undefined ? undefined : comparable(ecosystem, named);
    if (version === undefined || /[-]|a|b|rc|dev/.test(version.replace(/^\d+(\.\d+)*/, ''))) {
      continue;
    }
    if (compareVersions(ecosystem, version, locked) <= 0) continue;
    if (compareVersions(ecosystem, version, latest) > 0) continue;
    if (covered(advisories, ecosystem, name, locked, version)) continue;
    flagged.push({
      tag: release.tag,
      version,
      published_at: release.published_at,
      lines: release.lines,
    });
  }
  return flagged.sort((a, b) => compareVersions(ecosystem, a.version, b.version));
}
