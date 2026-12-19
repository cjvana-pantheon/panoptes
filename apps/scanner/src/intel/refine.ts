// The refined view of a dependency finding: where the matched package ships, how far that lowers
// the finding, and the lowest version that fixes it.

import path from 'node:path';
import { type DependencyScope, type LowerReason, SEVERITIES, type Severity } from '@panoptes/core';
import { compare as pep440Compare } from '@renovatebot/pep440';
import semver from 'semver';
import { type Affected, type ExtendedEcosystem, comparable, verdict } from './range.js';

export interface ScopeHit {
  scope: DependencyScope;
  importers: readonly string[];
  sourcePath: string;
}

export const SHIPPED_IN_MAX = 20;

function folder(text: string): string {
  const normal = path.posix.normalize(text).replace(/\/+$/, '');
  return normal === '' ? '.' : normal;
}

function under(dir: string, root: string): boolean {
  return root === '.' || dir === root || dir.startsWith(`${root}/`);
}

export function shipping(
  hits: readonly ScopeHit[],
  notShippedRoots: readonly string[]
): { scope: DependencyScope; reason: LowerReason | null; shippedIn: string[] } {
  const roots = notShippedRoots.map(folder);
  const shippedIn = new Set<string>();
  let shipsSomewhere = false;
  let unknown = false;
  let prod = false;
  for (const hit of hits) {
    if (hit.scope === 'unknown') unknown = true;
    if (hit.scope !== 'prod') continue;
    prod = true;
    if (hit.importers.length === 0) shipsSomewhere = true;
    for (const importer of hit.importers) {
      const dir = folder(path.posix.join(path.posix.dirname(hit.sourcePath), importer));
      if (shippedIn.size < SHIPPED_IN_MAX) shippedIn.add(dir);
      if (!roots.some((root) => under(dir, root))) shipsSomewhere = true;
    }
  }
  const listed = [...shippedIn].sort();
  if (prod && shipsSomewhere) return { scope: 'prod', reason: null, shippedIn: listed };
  if (unknown) return { scope: 'unknown', reason: null, shippedIn: listed };
  if (prod) return { scope: 'prod', reason: 'not_shipped', shippedIn: listed };
  return { scope: 'dev', reason: 'dev_only', shippedIn: listed };
}

export function refinedSeverity(
  severity: Severity,
  options: { reason: LowerReason | null; kev: boolean; malicious: boolean }
): Severity {
  if (options.reason === null || options.malicious) return severity;
  const index = SEVERITIES.indexOf(severity);
  const low = SEVERITIES.indexOf('low');
  if (index <= low) return severity;
  let lowered = Math.max(index - 2, low);
  if (options.kev) lowered = Math.max(lowered, SEVERITIES.indexOf('high'));
  return SEVERITIES[lowered] ?? severity;
}

function compareIn(ecosystem: ExtendedEcosystem, a: string, b: string): number {
  return ecosystem === 'pypi' ? pep440Compare(a, b) : semver.compare(a, b);
}

export function lowestFix(
  affected: readonly Affected[],
  ecosystem: ExtendedEcosystem,
  name: string,
  versions: readonly string[]
): string | null {
  let wanted: string | null = null;
  for (const version of versions) {
    const at = comparable(ecosystem, version);
    if (at === undefined) return null;
    let best: string | null = null;
    for (const entry of affected) {
      for (const range of entry.ranges) {
        const alone = [{ ...entry, versions: [], ranges: [range] }];
        if (verdict(alone, ecosystem, name, version) !== 'affected') continue;
        for (const event of range.events) {
          if (!('fixed' in event)) continue;
          const fix = comparable(ecosystem, event.fixed);
          if (fix === undefined || compareIn(ecosystem, fix, at) <= 0) continue;
          if (best === null || compareIn(ecosystem, fix, best) < 0) best = fix;
        }
      }
    }
    if (best === null) return null;
    if (wanted === null || compareIn(ecosystem, best, wanted) > 0) wanted = best;
  }
  return wanted;
}
