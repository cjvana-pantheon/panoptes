// Whether a package version is affected by an advisory, from the advisory's affected entries as OSV
// publishes them. Matching is by ecosystem, package name and version, never by CVE id.

import { compare as pep440Compare, valid as pep440Valid } from '@renovatebot/pep440';
import semver from 'semver';
import { z } from 'zod';

export const OSV_ECOSYSTEMS = {
  npm: 'npm',
  cargo: 'crates.io',
  pypi: 'PyPI',
  github_actions: 'GitHub Actions',
} as const;
export type MatchableEcosystem = keyof typeof OSV_ECOSYSTEMS;
export type OsvEcosystem = (typeof OSV_ECOSYSTEMS)[MatchableEcosystem];
/** Ecosystems accepted by range matching, including npm-backed Deno and JSR packages. */
export type ExtendedEcosystem = MatchableEcosystem | 'deno' | 'jsr';

export interface OsvPackageTarget {
  ecosystem: MatchableEcosystem;
  osvEcosystem: OsvEcosystem;
  name: string;
  version: string;
}

const JSR_SCOPED_NAME = /^@([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9][A-Za-z0-9._-]*)$/;

/** Maps a JSR `@scope/pkg` name to its npm-compatibility package (`@jsr/scope__pkg`). */
export function jsrNpmCompatName(name: string): string | undefined {
  const bare = name.startsWith('jsr:') ? name.slice('jsr:'.length) : name;
  const match = JSR_SCOPED_NAME.exec(bare);
  if (match?.[1] === undefined || match[2] === undefined) return undefined;
  return `@jsr/${match[1].toLowerCase()}__${match[2].toLowerCase()}`;
}

export function isMatchableEcosystem(ecosystem: string): ecosystem is MatchableEcosystem {
  return Object.hasOwn(OSV_ECOSYSTEMS, ecosystem);
}

export function isExtendedEcosystem(ecosystem: string): ecosystem is ExtendedEcosystem {
  return isMatchableEcosystem(ecosystem) || ecosystem === 'deno' || ecosystem === 'jsr';
}

/**
 * Maps an inventory `(ecosystem, name, version)` tuple to a concrete OSV query target, including
 * npm-backed `deno` (`npm:` / `jsr:`) and `jsr` (`@scope/pkg` -> `@jsr/scope__pkg`) entries.
 * Returns undefined for pure `deno.land` modules or uncomparable versions to avoid false matches.
 */
export function osvTargetFor(
  ecosystem: string,
  name: string,
  version: string
): OsvPackageTarget | undefined {
  if (isMatchableEcosystem(ecosystem)) {
    const exact = comparable(ecosystem, version);
    if (exact === undefined) return undefined;
    return {
      ecosystem,
      osvEcosystem: OSV_ECOSYSTEMS[ecosystem],
      name: ecosystem === 'pypi' ? normalisedName('pypi', name) : name,
      version: ecosystem === 'github_actions' ? version.replace(/^v/, '') : version,
    };
  }
  const bareVersion = version.replace(/^v/, '');
  if (semver.valid(bareVersion) === null) return undefined;
  if (ecosystem === 'jsr') {
    if (name.startsWith('npm:')) {
      const pkg = name.slice('npm:'.length);
      return pkg === ''
        ? undefined
        : { ecosystem: 'npm', osvEcosystem: 'npm', name: pkg, version: bareVersion };
    }
    const compat = jsrNpmCompatName(name);
    if (compat === undefined) return undefined;
    return { ecosystem: 'npm', osvEcosystem: 'npm', name: compat, version: bareVersion };
  }
  if (ecosystem === 'deno') {
    if (name.startsWith('npm:')) {
      const pkg = name.slice('npm:'.length);
      return pkg === ''
        ? undefined
        : { ecosystem: 'npm', osvEcosystem: 'npm', name: pkg, version: bareVersion };
    }
    if (name.startsWith('jsr:')) {
      const compat = jsrNpmCompatName(name);
      if (compat === undefined) return undefined;
      return { ecosystem: 'npm', osvEcosystem: 'npm', name: compat, version: bareVersion };
    }
  }
  return undefined;
}

const eventSchema = z.union([
  z.object({ introduced: z.string() }),
  z.object({ fixed: z.string() }),
  z.object({ last_affected: z.string() }),
  z.object({ limit: z.string() }),
]);
export type RangeEvent = z.infer<typeof eventSchema>;

export const rangeSchema = z.object({ type: z.string(), events: z.array(eventSchema).max(500) });
export type Range = z.infer<typeof rangeSchema>;

export const affectedSchema = z.object({
  ecosystem: z.string(),
  package: z.string(),
  ranges: z.array(rangeSchema).max(200),
  versions: z.array(z.string()).max(20_000),
});
export type Affected = z.infer<typeof affectedSchema>;

export type Verdict = 'affected' | 'unaffected' | 'unknown';

export function normalisedName(ecosystem: ExtendedEcosystem, name: string): string {
  if (ecosystem === 'pypi') return name.toLowerCase().replace(/[-_.]+/g, '-');
  if (ecosystem === 'github_actions') return name.toLowerCase();
  if (ecosystem === 'jsr') {
    if (name.startsWith('npm:')) return name.slice('npm:'.length);
    return jsrNpmCompatName(name) ?? name;
  }
  if (ecosystem === 'deno') {
    if (name.startsWith('npm:')) return name.slice('npm:'.length);
    if (name.startsWith('jsr:')) return jsrNpmCompatName(name) ?? name;
  }
  return name;
}

export function comparable(ecosystem: ExtendedEcosystem, version: string): string | undefined {
  if (ecosystem === 'pypi') return pep440Valid(version) ?? undefined;
  const bare =
    ecosystem === 'github_actions' || ecosystem === 'deno' || ecosystem === 'jsr'
      ? version.replace(/^v/, '')
      : version;
  return semver.valid(bare) ?? undefined;
}

export function compareVersions(ecosystem: ExtendedEcosystem, a: string, b: string): number {
  return ecosystem === 'pypi' ? pep440Compare(a, b) : semver.compare(a, b);
}

type Bound = { at: 'start' } | { at: 'end' } | { at: 'version'; version: string };

function boundOf(ecosystem: ExtendedEcosystem, event: RangeEvent): Bound | undefined {
  const raw =
    'introduced' in event
      ? event.introduced
      : 'fixed' in event
        ? event.fixed
        : 'last_affected' in event
          ? event.last_affected
          : event.limit;
  if ('introduced' in event && raw === '0') return { at: 'start' };
  if ('limit' in event && raw === '*') return { at: 'end' };
  const version = comparable(ecosystem, raw);
  return version === undefined ? undefined : { at: 'version', version };
}

function compareBounds(ecosystem: ExtendedEcosystem, a: Bound, b: Bound): number {
  if (a.at === b.at && a.at !== 'version') return 0;
  if (a.at === 'start' || b.at === 'end') return -1;
  if (a.at === 'end' || b.at === 'start') return 1;
  return compareVersions(ecosystem, a.version, b.version);
}

function rangeVerdict(ecosystem: ExtendedEcosystem, range: Range, version: string): Verdict {
  if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') return 'unknown';
  const events: { event: RangeEvent; bound: Bound }[] = [];
  for (const event of range.events) {
    const bound = boundOf(ecosystem, event);
    if (bound === undefined) return 'unknown';
    events.push({ event, bound });
  }
  const at: Bound = { at: 'version', version };
  const limits = events.filter(({ event }) => 'limit' in event);
  if (limits.length > 0 && !limits.some(({ bound }) => compareBounds(ecosystem, at, bound) < 0)) {
    return 'unaffected';
  }
  const sorted = events
    .filter(({ event }) => !('limit' in event))
    .sort((a, b) => compareBounds(ecosystem, a.bound, b.bound));
  let vulnerable = false;
  for (const { event, bound } of sorted) {
    const order = compareBounds(ecosystem, at, bound);
    if ('introduced' in event && order >= 0) vulnerable = true;
    else if ('fixed' in event && order >= 0) vulnerable = false;
    else if ('last_affected' in event && order > 0) vulnerable = false;
  }
  return vulnerable ? 'affected' : 'unaffected';
}

function matchingAffected(
  affected: readonly Affected[],
  ecosystem: ExtendedEcosystem,
  name: string
): Affected[] {
  if (isMatchableEcosystem(ecosystem)) {
    const osvEcosystem = OSV_ECOSYSTEMS[ecosystem];
    const wanted = normalisedName(ecosystem, name);
    return affected.filter(
      (entry) =>
        entry.ecosystem === osvEcosystem && normalisedName(ecosystem, entry.package) === wanted
    );
  }
  if (ecosystem === 'jsr') {
    const bareJsr = (name.startsWith('jsr:') ? name.slice('jsr:'.length) : name).toLowerCase();
    const npmCompat = name.startsWith('npm:') ? name.slice('npm:'.length) : jsrNpmCompatName(name);
    return affected.filter(
      (entry) =>
        (entry.ecosystem === 'npm' && npmCompat !== undefined && entry.package === npmCompat) ||
        (entry.ecosystem === 'JSR' && entry.package.toLowerCase() === bareJsr)
    );
  }
  // Deno: match npm-backed (`npm:` / `jsr:`) specs against npm OSV records, or explicit Deno records.
  if (name.startsWith('npm:')) {
    const pkg = name.slice('npm:'.length);
    return affected.filter((entry) => entry.ecosystem === 'npm' && entry.package === pkg);
  }
  if (name.startsWith('jsr:')) {
    return matchingAffected(affected, 'jsr', name);
  }
  return affected.filter((entry) => entry.ecosystem === 'Deno' && entry.package === name);
}

export function verdict(
  affected: readonly Affected[],
  ecosystem: ExtendedEcosystem,
  name: string,
  version: string
): Verdict {
  const mine = matchingAffected(affected, ecosystem, name);
  if (mine.length === 0) return 'unaffected';
  const exact = comparable(ecosystem, version);
  let unknown = false;
  for (const entry of mine) {
    for (const listed of entry.versions) {
      if (listed === version) return 'affected';
      const other = comparable(ecosystem, listed);
      if (exact !== undefined && other !== undefined) {
        if (compareVersions(ecosystem, exact, other) === 0) return 'affected';
      }
    }
    if (exact === undefined) {
      if (entry.ranges.length > 0) unknown = true;
      continue;
    }
    for (const range of entry.ranges) {
      const result = rangeVerdict(ecosystem, range, exact);
      if (result === 'affected') return 'affected';
      if (result === 'unknown') unknown = true;
    }
  }
  return unknown ? 'unknown' : 'unaffected';
}

export function fixedVersions(
  affected: readonly Affected[],
  ecosystem: ExtendedEcosystem,
  name: string
): string[] {
  const fixed = new Set<string>();
  for (const entry of matchingAffected(affected, ecosystem, name)) {
    for (const range of entry.ranges) {
      for (const event of range.events) {
        if ('fixed' in event) fixed.add(event.fixed);
      }
    }
  }
  return [...fixed].slice(0, 20);
}
