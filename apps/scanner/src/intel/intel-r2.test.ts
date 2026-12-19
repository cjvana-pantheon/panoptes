import { gzipSync } from 'node:zlib';
import { jobFromRow } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { AddressSourceFailed, parseGzippedIptoasn } from './addresses.js';
import { fileEolFindings, parseEolProduct } from './eol.js';
import { FeedFailed, osvRecord } from './feeds.js';
import { intelMatch } from './match.js';
import { intelRefresh } from './refresh.js';
import { pullAdvisoryMatcher } from '../pulls/scan.js';

const NOW = new Date('2026-12-19T06:00:00Z');

describe('intel Round 2 safety and resilience fixes', () => {
  it('refuses unsafe redirects and traversal advisory IDs in osvRecord', async () => {
    const signal = new AbortController().signal;
    const redirectFetcher: typeof fetch = (input) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith('https://api.osv.dev/')) {
        return Promise.resolve(
          new Response(null, {
            status: 302,
            headers: { location: 'http://169.254.169.254/latest/meta-data/' },
          })
        );
      }
      throw new Error(`unexpected fetch to ${url}`);
    };
    await expect(
      osvRecord(redirectFetcher, 'https://api.osv.dev', 'GHSA-1234-5678-9012', signal)
    ).rejects.toBeInstanceOf(FeedFailed);

    const neverFetch = () => {
      throw new Error('must not fetch');
    };
    await expect(osvRecord(neverFetch, 'https://api.osv.dev', '..', signal)).rejects.toBeInstanceOf(
      FeedFailed
    );
    await expect(osvRecord(neverFetch, 'https://api.osv.dev', '.', signal)).rejects.toBeInstanceOf(
      FeedFailed
    );
  });

  it('guards invalid calendar dates in parseEolProduct without throwing RangeError and preserves EOL findings when closeMissing is false', async () => {
    const parsed = parseEolProduct({
      result: {
        releases: [
          {
            name: '20',
            releaseDate: '2023-02-31',
            eolFrom: '2026-99-99',
            latest: { name: '20.1.0' },
          },
          {
            name: '18',
            releaseDate: '2022-04-19',
            eolFrom: '2025-04-30',
            latest: { name: '18.20.0' },
          },
        ],
      },
    });
    expect(parsed.cycles[0]?.eol).toBeNull();
    expect(parsed.cycles[0]?.releaseDate).toBeNull();
    expect(parsed.cycles[1]?.eol?.toISOString().slice(0, 10)).toBe('2025-04-30');

    await withRuntimeTestDb(async (db) => {
      const [repo] = await db<{ id: string; name: string }[]>`
        insert into repos (name, url, branches) values ('eol-test', '/srv/git/e.git', ${['main']})
        returning id, name`;
      await db`
        insert into eol_cycles (product, cycle, eol, release_date, latest, updated_at)
        values ('nodejs', '18', '2025-04-30', '2022-04-19', '18.20.0', ${NOW})`;
      const first = await fileEolFindings(
        db,
        repo!,
        [
          {
            branch: 'main',
            ecosystem: 'runtime',
            kind: 'runtime',
            package: 'node',
            version: '18.20.0',
            source_path: 'package.json',
          },
        ],
        NOW,
        true
      );
      expect(first.eol_findings).toBe(1);

      // Partial sync (closeMissing = false) with 0 rows must NOT close the open eol:nodejs finding!
      const partial = await fileEolFindings(db, repo!, [], NOW, false);
      expect(partial.eol_closed).toBe(0);
      expect(
        await db`select id from findings where rule_id = 'eol:nodejs' and status = 'open'`
      ).toHaveLength(1);
    });
  });

  it('never wipes KEV flags on empty KEV feed and isolates EPSS outages in intelRefresh', () =>
    withRuntimeTestDb(async (db) => {
      await db`insert into repos (name, url, branches) values ('ev-repo', '/srv/git/ev.git', ${['main']})`;
      await db`
        insert into intel_items (key, identifiers, title, review_state)
        values ('GHSA-1', ${db.json(['GHSA-1', 'CVE-2024-0001'])}::jsonb, 'Test', 'matched')`;
      await db`
        insert into intel_signals (cve, kev, kev_added_at, updated_at)
        values ('CVE-2024-0001', true, ${NOW}, ${NOW})`;

      const fetcher: typeof fetch = (input) => {
        const url =
          typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.includes('/kev')) {
          return Promise.resolve(
            new Response(JSON.stringify({ catalogVersion: '1', vulnerabilities: [] }), {
              status: 200,
              headers: { 'content-type': 'application/json' },
            })
          );
        }
        if (url.includes('/epss')) {
          return Promise.resolve(new Response('service unavailable', { status: 503 }));
        }
        return Promise.resolve(new Response('{}', { status: 404 }));
      };

      const job = jobFromRow({
        id: '00000000-0000-4000-8000-0000000000cc',
        kind: 'intel.refresh',
        payload: {},
        state: 'claimed',
        priority: 0,
        run_after: NOW,
        attempts: 1,
        max_attempts: 3,
        lease_seconds: 900,
        claimed_by: null,
        claimed_at: NOW,
        heartbeat_at: NOW,
        result: null,
        error: null,
        dedupe_key: null,
        created_at: NOW,
        finished_at: null,
      });

      const res = await intelRefresh({
        feeds: {
          osv: 'http://osv',
          kev: 'http://kev/cisa',
          kevMirror: 'http://kev/mirror',
          epss: 'http://epss',
        },
        fetch: fetcher,
        now: () => NOW,
      })(job, { db, heartbeat: () => Promise.resolve(), signal: new AbortController().signal });

      expect(res).toMatchObject({ kev_failed: 1, epss_failed: 1, matches_queued: 1 });
      const [sig] = await db<{ kev: boolean }[]>`
        select kev from intel_signals where cve = 'CVE-2024-0001'`;
      // Pre-existing KEV flag was preserved despite empty KEV feed!
      expect(sig?.kev).toBe(true);
    }));

  it('streams gzipped iptoasn line-by-line and enforces maxOutputBytes cap', async () => {
    const valid = gzipSync(Buffer.from('1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n', 'utf8'));
    const parsed = await parseGzippedIptoasn(valid, 1024);
    expect(parsed.ranges).toHaveLength(1);
    expect(parsed.ranges[0]?.asn).toBe(13335);

    const bomb = gzipSync(Buffer.alloc(20_000, 0x61));
    await expect(parseGzippedIptoasn(bomb, 4_096)).rejects.toMatchObject({
      name: 'AddressSourceFailed',
      cls: 'too_large',
    });
    expect(AddressSourceFailed).toBeDefined();
  });

  it('matches jsr and npm-backed deno dependencies through osvTargetFor in intelMatch and pullAdvisoryMatcher (including JSR OSV affected entries)', () =>
    withRuntimeTestDb(async (db) => {
      const [repo] = await db<{ id: string }[]>`
        insert into repos (name, url, branches, sync_state)
        values ('deno-repo', 'https://github.com/o/deno-repo.git', ${['main']},
          ${db.json({ main: { complete: true, commit: 'a'.repeat(40) } })}::jsonb)
        returning id`;
      await db`
        insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package, version, source_path, scope, attrs)
        values
          (${repo!.id}, 'main', ${'a'.repeat(40)}, 'jsr', 'dependency', '@std/path', '1.0.8', 'supabase/functions/deno.lock', 'prod', '{}'::jsonb),
          (${repo!.id}, 'main', ${'a'.repeat(40)}, 'deno', 'dependency', 'npm:lodash', '4.17.20', 'supabase/functions/deno.json', 'prod', '{}'::jsonb),
          (${repo!.id}, 'main', ${'a'.repeat(40)}, 'deno', 'dependency', 'std', '0.224.0', 'supabase/functions/deno.json', 'prod', '{}'::jsonb)`;

      const queriedPackages: { ecosystem: string; name: string; version: string }[] = [];
      const fetcher: typeof fetch = (input, init) => {
        const url =
          typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.endsWith('/v1/querybatch')) {
          const rawBody = typeof init?.body === 'string' ? init.body : '{}';
          const body = JSON.parse(rawBody) as {
            queries: { package: { ecosystem: string; name: string }; version: string }[];
          };
          const results = body.queries.map((q) => {
            queriedPackages.push({
              ecosystem: q.package.ecosystem,
              name: q.package.name,
              version: q.version,
            });
            if (q.package.ecosystem === 'npm' && q.package.name === '@jsr/std__path') {
              return { vulns: [{ id: 'GHSA-jsr-std-path', modified: '2026-12-01T00:00:00Z' }] };
            }
            if (q.package.ecosystem === 'npm' && q.package.name === 'lodash') {
              return { vulns: [{ id: 'GHSA-deno-lodash', modified: '2026-12-01T00:00:00Z' }] };
            }
            return {};
          });
          return Promise.resolve(Response.json({ results }));
        }
        if (url.endsWith('/v1/vulns/GHSA-jsr-std-path')) {
          return Promise.resolve(
            Response.json({
              id: 'GHSA-jsr-std-path',
              modified: '2026-12-01T00:00:00Z',
              published: '2026-12-01T00:00:00Z',
              summary: 'Path traversal in @std/path',
              database_specific: { severity: 'HIGH' },
              affected: [
                {
                  package: { ecosystem: 'JSR', name: '@std/path' },
                  ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.9' }] }],
                },
              ],
            })
          );
        }
        if (url.endsWith('/v1/vulns/GHSA-deno-lodash')) {
          return Promise.resolve(
            Response.json({
              id: 'GHSA-deno-lodash',
              modified: '2026-12-01T00:00:00Z',
              published: '2026-12-01T00:00:00Z',
              summary: 'Prototype pollution in lodash',
              database_specific: { severity: 'HIGH' },
              affected: [
                {
                  package: { ecosystem: 'npm', name: 'lodash' },
                  ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
                },
              ],
            })
          );
        }
        return Promise.resolve(new Response('not found', { status: 404 }));
      };

      const job = jobFromRow({
        id: '00000000-0000-4000-8000-0000000000cd',
        kind: 'intel.match',
        payload: { repo: 'deno-repo' },
        state: 'claimed',
        priority: 0,
        run_after: NOW,
        attempts: 1,
        max_attempts: 3,
        lease_seconds: 900,
        claimed_by: null,
        claimed_at: NOW,
        heartbeat_at: NOW,
        result: null,
        error: null,
        dedupe_key: null,
        created_at: NOW,
        finished_at: null,
      });

      const res = await intelMatch({
        feeds: {
          osv: 'https://osv.test',
          kev: 'https://kev.test',
          kevMirror: 'https://kev-mirror.test',
          epss: 'https://epss.test',
        },
        fetch: fetcher,
        now: () => NOW,
      })(job, { db, heartbeat: () => Promise.resolve(), signal: new AbortController().signal });

      expect(res).toMatchObject({
        queries: 2,
        not_matchable: 1,
        matches_open: 2,
        findings_created: 2,
      });
      expect(queriedPackages).toEqual([
        { ecosystem: 'npm', name: '@jsr/std__path', version: '1.0.8' },
        { ecosystem: 'npm', name: 'lodash', version: '4.17.20' },
      ]);
      const filed = await db<
        {
          rule_id: string;
          ecosystem: string | null;
          pkg: string | null;
          fixed_version: string | null;
        }[]
      >`
        select rule_id, location ->> 'ecosystem' as ecosystem, location ->> 'package' as pkg,
               evidence ->> 'fixed_version' as fixed_version
        from findings where source = 'intel' order by rule_id`;
      expect(filed).toEqual([
        {
          rule_id: 'GHSA-deno-lodash',
          ecosystem: 'deno',
          pkg: 'npm:lodash',
          fixed_version: '4.17.21',
        },
        {
          rule_id: 'GHSA-jsr-std-path',
          ecosystem: 'jsr',
          pkg: '@std/path',
          fixed_version: '1.0.9',
        },
      ]);

      // pullAdvisoryMatcher must also map jsr and npm-backed deno deps through osvTargetFor!
      const matcher = pullAdvisoryMatcher('https://osv.test', fetcher);
      const prOutcome = await matcher(
        db,
        [
          {
            ecosystem: 'jsr',
            package: '@std/path',
            version: '1.0.8',
            previous: null,
            file: 'supabase/functions/deno.lock',
            direct: true,
            prod: true,
          },
          {
            ecosystem: 'deno',
            package: 'npm:lodash',
            version: '4.17.20',
            previous: null,
            file: 'supabase/functions/deno.json',
            direct: true,
            prod: true,
          },
          {
            ecosystem: 'deno',
            package: 'std',
            version: '0.224.0',
            previous: null,
            file: 'supabase/functions/deno.json',
            direct: true,
            prod: true,
          },
        ],
        new AbortController().signal
      );
      expect(prOutcome.ok).toBe(true);
      if (prOutcome.ok) {
        expect(prOutcome.matched[0]?.map((m) => m.key)).toEqual(['GHSA-jsr-std-path']);
        expect(prOutcome.matched[1]?.map((m) => m.key)).toEqual(['GHSA-deno-lodash']);
        expect(prOutcome.matched[2]).toEqual([]);
      }
    }));
});
