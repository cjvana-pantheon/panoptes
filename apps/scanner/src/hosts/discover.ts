// Hostnames a repository names in its own files, from first-party places only: Netlify
// configuration (netlify.toml, _redirects, _headers), the edge functions (their CORS allow lists),
// environment examples, and documentation. A name counts only when it is under a domain already on
// the watch list (not that name itself), and each records the file, line and kind of place that
// named it. Nothing here sends a request: the names are read from text.

import path from 'node:path';
import type { Sql } from '@panoptes/db';
import { cutText } from '../close.js';
import { isStaticAnalysisRulePath, isTestOrFixturePath } from '../code/classification.js';

export const HOST_SOURCE_KINDS = ['netlify', 'cors', 'env_example', 'docs'] as const;
export type HostSourceKind = (typeof HOST_SOURCE_KINDS)[number];

export interface FoundHost {
  name: string;
  /** The watched domain it is under (the most specific one). */
  parent: string;
  kind: HostSourceKind;
  path: string;
  line: number;
}

const ENV_EXAMPLE = /(?:^|\/)(?:[^/]*\.)?env(?:\.[^/]+)?\.(?:example|sample|template|dist)$/;
const NETLIFY = new Set(['netlify.toml', '_redirects', '_headers']);
const SKIPPED = new Set(['node_modules', 'vendor', 'fixtures', '__fixtures__', 'testdata']);
const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
/** Files larger than this are not read for names. */
const READ_MAX = 1024 * 1024;

/** The kind of place `file` is, or undefined when names are not read from it. */
export function hostSourceKind(file: string): HostSourceKind | undefined {
  if (isTestOrFixturePath(file) || isStaticAnalysisRulePath(file)) return undefined;
  const parts = file.split('/');
  if (parts.slice(0, -1).some((part) => SKIPPED.has(part))) return undefined;
  const base = path.posix.basename(file);
  if (NETLIFY.has(base)) return 'netlify';
  if (ENV_EXAMPLE.test(file)) return 'env_example';
  if (/(?:^|\/)supabase\/functions\/.+\.(?:ts|js|mjs)$/.test(file) && !/\.test\./.test(base)) {
    return 'cors';
  }
  if (/\.mdx?$/i.test(base)) return 'docs';
  return undefined;
}

function escaped(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, (char) => `${String.fromCharCode(92)}${char}`);
}

/**
 * Every name under a watched domain that the tree's first-party places name, one per name (its
 * first place by path, then line), sorted by name.
 */
export async function hostnamesIn(
  tree: { paths: readonly string[]; read: (file: string) => Promise<string | undefined> },
  watched: readonly string[]
): Promise<FoundHost[]> {
  const domains = [...new Set(watched.map((name) => name.toLowerCase()))].sort(
    (a, b) => b.length - a.length
  );
  if (domains.length === 0) return [];
  const pattern = new RegExp(
    // Not followed by a letter, digit or hyphen, nor by a dot and another label (a name under
    // another domain, such as x.example.com.example.net); a full stop ending a sentence is fine.
    `(?<![A-Za-z0-9.*-])((?:${LABEL}${escaped('.')})+(?:${domains.map(escaped).join('|')}))(?![A-Za-z0-9-]|${escaped('.')}[A-Za-z0-9])`,
    'gi'
  );
  const found = new Map<string, FoundHost>();
  for (const file of [...tree.paths].sort()) {
    const kind = hostSourceKind(file);
    if (kind === undefined) continue;
    const text = await tree.read(file);
    if (text === undefined || text.length > READ_MAX) continue;
    text.split('\n').forEach((lineText, index) => {
      for (const match of lineText.matchAll(pattern)) {
        const name = (match[1] ?? '').toLowerCase();
        // RFC 1035 max FQDN length (253 chars) so `domain:<name>` stays within identifierSchema.
        if (name.length > 253 || domains.includes(name) || found.has(name)) continue;
        const parent = domains.find((domain) => name.endsWith(`.${domain}`));
        if (parent === undefined) continue;
        found.set(name, { name, parent, kind, path: file, line: index + 1 });
      }
    });
  }
  return [...found.values()].sort((a, b) => (a.name < b.name ? -1 : 1));
}

interface StoredSource {
  repo: string;
  branch: string;
  kind: string;
  path: unknown;
  line: number;
}

/**
 * Stores what one scan of `repo`'s `branch` found: that branch's places replace the ones it gave
 * before, on every discovered name (the newest place first); a name this scan found is added or
 * seen again; a name no place names any more keeps its row with no sources. The file path is
 * outside text.
 */
export async function recordDiscoveredHosts(
  db: Sql,
  repo: string,
  branch: string,
  found: readonly FoundHost[],
  at: Date
): Promise<{ added: number; left_out: number }> {
  return db.begin(async (tx) => {
    const rows = await tx<{ name: string; sources: StoredSource[] }[]>`
      select name, sources from discovered_hosts for update`;
    const mine = (source: StoredSource): boolean =>
      source.repo === repo && source.branch === branch;
    const byName = new Map(found.map((host) => [host.name, host]));
    for (const row of rows) {
      const kept = row.sources.filter((source) => !mine(source));
      const host = byName.get(row.name);
      if (host === undefined) {
        if (kept.length !== row.sources.length) {
          await tx`update discovered_hosts set sources = ${tx.json(kept)} where name = ${row.name}`;
        }
        continue;
      }
      const source = {
        repo,
        branch,
        kind: host.kind,
        path: { untrusted: true, text: cutText(host.path, 1_000) },
        line: host.line,
      };
      await tx`
        update discovered_hosts set sources = ${tx.json([source, ...kept])}, last_seen_at = ${at}
        where name = ${row.name}`;
      byName.delete(row.name);
    }
    // New names, at most NEW_HOSTS_MAX a scan (in name order, so a rescan adds the same ones
    // first); the rest are counted and wait for a later scan.
    const fresh = [...byName.values()].sort((a, b) => (a.name < b.name ? -1 : 1));
    let added = 0;
    for (const host of fresh.slice(0, NEW_HOSTS_MAX)) {
      const source = {
        repo,
        branch,
        kind: host.kind,
        path: { untrusted: true, text: cutText(host.path, 1_000) },
        line: host.line,
      };
      const inserted = await tx`
        insert into discovered_hosts (name, parent, sources, first_seen_at, last_seen_at)
        values (${host.name}, ${host.parent}, ${tx.json([source])}, ${at}, ${at})
        on conflict (name) do nothing
        returning name`;
      added += inserted.length;
    }
    return { added, left_out: Math.max(0, fresh.length - NEW_HOSTS_MAX) };
  });
}

/** The most names one scan adds to discovered_hosts; the rest are counted as left out. */
export const NEW_HOSTS_MAX = 500;
