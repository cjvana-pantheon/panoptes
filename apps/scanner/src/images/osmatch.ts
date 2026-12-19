// Whether an operating system package of an image is affected by an advisory, from the advisory's
// affected entries for that release (OSV's `Debian:12`, `Ubuntu:22.04:LTS`, `Alpine:v3.20`).

import type { Affected, RangeEvent, Verdict } from '../intel/range.js';
import { compareApk } from './apk.js';
import { compareDpkg } from './dpkg.js';

type Compare = (a: string, b: string) => number | undefined;

function comparatorOf(ecosystem: string): Compare | undefined {
  if (ecosystem.startsWith('Debian:') || ecosystem.startsWith('Ubuntu:')) return compareDpkg;
  if (ecosystem.startsWith('Alpine:')) return compareApk;
  return undefined;
}

function boundOf(event: RangeEvent): { at: 'start' | 'end' | 'version'; version: string } {
  if ('introduced' in event) {
    return event.introduced === '0'
      ? { at: 'start', version: '' }
      : { at: 'version', version: event.introduced };
  }
  if ('fixed' in event) return { at: 'version', version: event.fixed };
  if ('last_affected' in event) return { at: 'version', version: event.last_affected };
  return event.limit === '*' ? { at: 'end', version: '' } : { at: 'version', version: event.limit };
}

function against(
  compare: Compare,
  version: string,
  bound: { at: string; version: string }
): number | undefined {
  if (bound.at === 'start') return 1;
  if (bound.at === 'end') return -1;
  return compare(version, bound.version);
}

function rangeVerdict(compare: Compare, events: readonly RangeEvent[], version: string): Verdict {
  const limits = events.filter((event) => 'limit' in event);
  for (const limit of limits) {
    if (against(compare, version, boundOf(limit)) === undefined) return 'unknown';
  }
  if (
    limits.length > 0 &&
    !limits.some((limit) => (against(compare, version, boundOf(limit)) ?? 0) < 0)
  ) {
    return 'unaffected';
  }
  const ordered: { event: RangeEvent; order: number; bound: { at: string; version: string } }[] =
    [];
  for (const event of events.filter((one) => !('limit' in one))) {
    const bound = boundOf(event);
    const order = against(compare, version, bound);
    if (order === undefined) return 'unknown';
    ordered.push({ event, order, bound });
  }
  ordered.sort((a, b) => {
    if (a.bound.at === 'start') return -1;
    if (b.bound.at === 'start') return 1;
    return compare(a.bound.version, b.bound.version) ?? 0;
  });
  let vulnerable = false;
  for (const { event, order } of ordered) {
    if ('introduced' in event && order >= 0) vulnerable = true;
    else if ('fixed' in event && order >= 0) vulnerable = false;
    else if ('last_affected' in event && order > 0) vulnerable = false;
  }
  return vulnerable ? 'affected' : 'unaffected';
}

export function osVerdict(
  affected: readonly Affected[],
  ecosystem: string,
  name: string,
  version: string
): Verdict {
  const entries = affected.filter(
    (entry) => entry.ecosystem === ecosystem && entry.package === name
  );
  if (entries.some((entry) => entry.versions.includes(version))) return 'affected';
  const compare = comparatorOf(ecosystem);
  let unknown = false;
  for (const entry of entries) {
    for (const range of entry.ranges) {
      if (range.type !== 'ECOSYSTEM' || compare === undefined) {
        unknown = true;
        continue;
      }
      const decided = rangeVerdict(compare, range.events, version);
      if (decided === 'affected') return 'affected';
      if (decided === 'unknown') unknown = true;
    }
  }
  return unknown ? 'unknown' : 'unaffected';
}

export function osFixed(affected: readonly Affected[], ecosystem: string, name: string): string[] {
  const fixed = new Set<string>();
  for (const entry of affected) {
    if (entry.ecosystem !== ecosystem || entry.package !== name) continue;
    for (const range of entry.ranges) {
      for (const event of range.events) if ('fixed' in event) fixed.add(event.fixed);
    }
  }
  return [...fixed].slice(0, 20);
}
