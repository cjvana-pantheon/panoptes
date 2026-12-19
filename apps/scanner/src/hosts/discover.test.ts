// Hostname discovery from a repository's own files: only names under a domain already on the
// watch list, each with the file, line and kind of place that named it.

import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { hostnamesIn, recordDiscoveredHosts } from './discover.js';

const NL = String.fromCharCode(10);

function tree(files: Record<string, string>) {
  return { paths: Object.keys(files), read: (file: string) => Promise.resolve(files[file]) };
}

describe('hostnamesIn', () => {
  it('finds names under watched domains in netlify config, CORS lists, env examples and docs', async () => {
    const found = await hostnamesIn(
      tree({
        'netlify.toml': [
          '[[redirects]]',
          '  from = "https://www.example.com/*"',
          '  to = "https://example.com/:splat"',
        ].join(NL),
        'supabase/functions/_shared/cors.ts': [
          'const ALLOWED_ORIGINS = [',
          "  'https://example.com',",
          "  'https://staging.example.com',",
          "  'https://hub.EXAMPLE.COM',",
          '];',
        ].join(NL),
        'apps/hub/.env.example': 'VITE_SUPABASE_URL=https://api.example.com',
        'docs/RUNBOOK.md': 'See https://status.example.com and https://example.com/example.com.',
        // Not a place names are read from, and a name under no watched domain.
        'apps/hub/src/App.tsx': "const url = 'https://secret.example.com';",
        'docs/OTHER.md': 'https://www.northwind.example.test is another product.',
        // Test data is never read.
        'tests/fixtures/notes.md': 'https://fixture.example.com',
      }),
      ['example.com']
    );
    expect(found).toEqual([
      {
        name: 'api.example.com',
        parent: 'example.com',
        kind: 'env_example',
        path: 'apps/hub/.env.example',
        line: 1,
      },
      {
        name: 'hub.example.com',
        parent: 'example.com',
        kind: 'cors',
        path: 'supabase/functions/_shared/cors.ts',
        line: 4,
      },
      {
        name: 'staging.example.com',
        parent: 'example.com',
        kind: 'cors',
        path: 'supabase/functions/_shared/cors.ts',
        line: 3,
      },
      {
        name: 'status.example.com',
        parent: 'example.com',
        kind: 'docs',
        path: 'docs/RUNBOOK.md',
        line: 1,
      },
      {
        name: 'www.example.com',
        parent: 'example.com',
        kind: 'netlify',
        path: 'netlify.toml',
        line: 2,
      },
    ]);
  });

  it('keeps the first place per name and file, skips wildcards and the watched names themselves', async () => {
    const found = await hostnamesIn(
      tree({
        'docs/a.md': [
          '*.example.com and x.example.com.example.net',
          'a.example.com a.example.com',
          'b.hub.example.com.',
        ].join(NL),
      }),
      ['example.com', 'hub.example.com']
    );
    expect(found.map((one) => [one.name, one.parent, one.line])).toEqual([
      ['a.example.com', 'example.com', 2],
      // Under the most specific watched domain.
      ['b.hub.example.com', 'hub.example.com', 3],
    ]);
  });

  it('finds nothing when no domain is watched', async () => {
    expect(await hostnamesIn(tree({ 'docs/a.md': 'https://www.example.com' }), [])).toEqual([]);
  });
});

describe('recordDiscoveredHosts', () => {
  it("keeps each name with every repository and branch that names it, replacing one branch's places", () =>
    withRuntimeTestDb(async (db) => {
      const at = new Date('2026-12-11T12:00:00Z');
      const later = new Date('2026-12-12T12:00:00Z');
      const place = (name: string, path: string, line: number) =>
        ({ name, parent: 'example.com', kind: 'docs', path, line }) as const;
      await recordDiscoveredHosts(
        db,
        'example.com',
        'main',
        [place('a.example.com', 'docs/a.md', 1), place('b.example.com', 'docs/b.md', 2)],
        at
      );
      await recordDiscoveredHosts(
        db,
        'northwind',
        'main',
        [place('a.example.com', 'README.md', 9)],
        at
      );
      // The next scan of example.com main no longer names b, and names a elsewhere.
      await recordDiscoveredHosts(
        db,
        'example.com',
        'main',
        [place('a.example.com', 'docs/c.md', 4)],
        later
      );
      const rows = await db<
        {
          name: string;
          sources: { repo: string; path: { text: string }; line: number }[];
          last_seen_at: Date;
        }[]
      >`
        select name, sources, last_seen_at from discovered_hosts order by name`;
      expect(
        rows.map((row) => [
          row.name,
          row.sources.map((one) => `${one.repo} ${one.path.text}:${String(one.line)}`),
          row.last_seen_at.toISOString(),
        ])
      ).toEqual([
        [
          'a.example.com',
          ['example.com docs/c.md:4', 'northwind README.md:9'],
          later.toISOString(),
        ],
        ['b.example.com', [], at.toISOString()],
      ]);
    }));

  it('adds at most 500 new names in one scan and says how many it left out', () =>
    withRuntimeTestDb(async (db) => {
      const at = new Date('2026-12-11T12:00:00Z');
      const found = Array.from({ length: 503 }, (_, n) => ({
        name: `n${String(n).padStart(3, '0')}.example.com`,
        parent: 'example.com',
        kind: 'docs' as const,
        path: 'docs/hosts.md',
        line: n + 1,
      }));
      expect(await recordDiscoveredHosts(db, 'example.com', 'main', found, at)).toEqual({
        added: 500,
        left_out: 3,
      });
      const [count] = await db<{ n: number }[]>`select count(*)::int as n from discovered_hosts`;
      expect(count?.n).toBe(500);
      expect(await recordDiscoveredHosts(db, 'example.com', 'main', found, at)).toEqual({
        added: 3,
        left_out: 0,
      });
    }));
});
