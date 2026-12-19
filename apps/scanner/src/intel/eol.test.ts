// End of life for runtimes: endoflife.date's release cycles for Node, Deno, Rust, Python and
// PostgreSQL, read in the API v1 shape and cached in eol_cycles by intel.refresh; the runtime an
// inventory item names; and the findings intel.match files for a cycle past its end (high) or
// within 60 days of it (medium).

import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  EOL_PRODUCTS,
  fileEolFindings,
  judgeEol,
  parseEolProduct,
  refreshEol,
  runtimeOf,
} from './eol.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const DAY = 86_400_000;

function product(releases: Record<string, unknown>[]): unknown {
  return {
    schema_version: '1.2.1',
    generated_at: '2026-12-10T00:00:00+00:00',
    last_modified: '2026-12-09T00:00:00+00:00',
    result: { name: 'nodejs', label: 'Node.js', category: 'lang', releases },
  };
}

function release(name: string, eolFrom: string | null, latest = `${name}.0.0`) {
  return {
    name,
    codename: null,
    label: name,
    releaseDate: '2024-04-24',
    isEol: eolFrom !== null && eolFrom < '2026-12-10',
    eolFrom,
    latest: { name: latest, date: '2026-12-01', link: null },
  };
}

describe('the endoflife.date answer', () => {
  it('reads each release cycle and its end, and skips one it cannot trust', () => {
    const read = parseEolProduct(
      product([
        release('26', '2029-04-30'),
        release('18', '2025-04-30'),
        release('20', null),
        { ...release('x; drop', '2025-01-01') },
        { name: '22' },
      ])
    );
    expect(
      read.cycles.map((cycle) => [cycle.cycle, cycle.eol?.toISOString().slice(0, 10) ?? null])
    ).toEqual([
      ['26', '2029-04-30'],
      ['18', '2025-04-30'],
      ['20', null],
    ]);
    expect(read.skipped).toBe(2);
    expect(() => parseEolProduct({ result: 'no' })).toThrow();
  });
});

describe('the runtime an inventory item names', () => {
  it('maps versions and image tags to a product and cycle, and skips ranges and channels', () => {
    const cases: [string, string, string, string, [string, string] | undefined][] = [
      ['runtime', 'runtime', 'node', '24.11.1', ['nodejs', '24']],
      ['runtime', 'runtime', 'node', 'v20.18.0', ['nodejs', '20']],
      ['runtime', 'runtime', 'node', '>=24', undefined],
      ['runtime', 'runtime', 'node', 'lts/*', undefined],
      ['runtime', 'runtime', 'rust', '1.96.0', ['rust', '1.96']],
      ['runtime', 'runtime', 'rust', 'stable', undefined],
      ['runtime', 'runtime', 'pnpm', '12.3.4', undefined],
      ['docker', 'image', 'node', '24-slim', ['nodejs', '24']],
      ['docker', 'image', 'node', '18.20.4-alpine@sha256:abc', ['nodejs', '18']],
      ['docker', 'image', 'node', 'lts-slim', undefined],
      ['docker', 'image', 'postgres', '17.2', ['postgresql', '17']],
      ['docker', 'image', 'postgres', '9.6-alpine', ['postgresql', '9.6']],
      ['docker', 'image', 'supabase/postgres', '15.8.1.054', ['postgresql', '15']],
      ['docker', 'image', 'python', '3.12-slim', ['python', '3.12']],
      ['docker', 'image', 'denoland/deno', '2.1.4', ['deno', '2.1']],
      ['docker', 'image', 'library/node', '22', ['nodejs', '22']],
      ['docker', 'image', 'nginx', '1.27', undefined],
      ['npm', 'dependency', 'node', '24.0.0', undefined],
    ];
    for (const [ecosystem, kind, name, version, expected] of cases) {
      const found = runtimeOf({ ecosystem, kind, package: name, version });
      expect({
        name,
        version,
        found: found === undefined ? undefined : [found.product, found.cycle],
      }).toEqual({
        name,
        version,
        found: expected,
      });
    }
  });
});

describe('judging a cycle', () => {
  it('high past its end, medium within 60 days of it, nothing otherwise', () => {
    const at = (days: number) => new Date(NOW.getTime() + days * DAY);
    expect(judgeEol({ eol: at(-1) }, NOW)).toBe('high');
    expect(judgeEol({ eol: at(59) }, NOW)).toBe('medium');
    expect(judgeEol({ eol: at(61) }, NOW)).toBeNull();
    expect(judgeEol({ eol: null }, NOW)).toBeNull();
  });
});

const findingSchema = z.object({
  title: z.string(),
  severity: z.string(),
  status: z.string(),
  seen_on: z.record(z.string(), z.string()),
  evidence: z.record(z.string(), z.unknown()).nullable(),
});

async function findings(db: Sql) {
  return (
    await db`select title, severity, status, seen_on, evidence from findings order by evidence ->> 'cycle'`
  ).map((row) => findingSchema.parse(row));
}

describe('refreshEol and fileEolFindings', () => {
  it('caches the cycles, files ended and ending runtimes once per cycle, and closes them when gone', () =>
    withRuntimeTestDb(async (db) => {
      const asked: string[] = [];
      const fetcher = ((url: string) => {
        asked.push(url);
        const name = url.split('/').at(-1);
        const body =
          name === 'nodejs'
            ? product([
                release('26', '2029-04-30'),
                release('24', '2027-02-01'),
                release('18', '2025-04-30'),
              ])
            : name === 'python'
              ? product([release('3.12', '2028-10-31')])
              : { result: { releases: 'unexpected' } };
        return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
      }) as typeof fetch;
      const refreshed = await refreshEol(
        db,
        fetcher,
        'https://eol.example.org/api/v1/products',
        AbortSignal.timeout(10_000),
        NOW
      );
      expect(asked.map((url) => url.split('/').at(-1)).sort()).toEqual([...EOL_PRODUCTS].sort());
      expect(refreshed).toMatchObject({ eol_cycles: 4, eol_failed: 3 });

      const renamed = ((url: string) => {
        const body = url.endsWith('/nodejs')
          ? product([{ cycle: '26', eol: '2029-04-30' }])
          : { result: { releases: 'unexpected' } };
        return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
      }) as typeof fetch;
      expect(
        await refreshEol(
          db,
          renamed,
          'https://eol.example.org/api/v1/products',
          AbortSignal.timeout(10_000),
          NOW
        )
      ).toMatchObject({ eol_cycles: 0, eol_failed: 5 });
      expect(
        (await db`select count(*)::int as n from eol_cycles where product = 'nodejs'`)[0]
      ).toEqual({ n: 3 });

      await db`insert into repos (name, url, branches) values ('fixture', '/repos/fixture', '{main,staging}')`;
      const repo = z
        .object({ id: z.guid(), name: z.string() })
        .parse((await db`select id, name from repos where name = 'fixture'`)[0]);
      const item = (
        branch: string,
        ecosystem: string,
        kind: string,
        name: string,
        version: string
      ) => ({
        branch,
        ecosystem,
        kind,
        package: name,
        version,
        source_path: kind === 'image' ? 'Dockerfile' : '.nvmrc',
      });
      const first = await fileEolFindings(
        db,
        repo,
        [
          item('main', 'runtime', 'runtime', 'node', '18.20.4'),
          item('staging', 'docker', 'image', 'node', '18-slim'),
          item('main', 'docker', 'image', 'node', '24-slim'),
          item('main', 'runtime', 'runtime', 'node', '26.1.0'),
          item('main', 'docker', 'image', 'python', '3.12-slim'),
          item('main', 'docker', 'image', 'postgres', '17'),
        ],
        new Date('2026-12-10T12:00:00.000Z')
      );
      expect(first).toMatchObject({ eol_findings: 2, eol_unknown_cycle: 1 });
      let rows = await findings(db);
      expect(rows.map((row) => [row.evidence?.cycle, row.severity, row.status])).toEqual([
        ['18', 'high', 'open'],
        ['24', 'medium', 'open'],
      ]);
      expect(Object.keys(rows[0]?.seen_on ?? {}).sort()).toEqual(['main', 'staging']);
      expect(rows[0]?.title).toContain('Node.js 18');

      await fileEolFindings(
        db,
        repo,
        [item('main', 'docker', 'image', 'node', '24-slim')],
        new Date('2026-12-11T12:00:00.000Z')
      );
      rows = await findings(db);
      expect(rows.map((row) => [row.evidence?.cycle, row.status])).toEqual([
        ['18', 'fixed'],
        ['24', 'open'],
      ]);
    }));
});
