// hosts.resolve: each discovered name is resolved once with DNS alone; one that resolves and is on
// no watch list and not dismissed is a low posture finding, closed when it is watched or dismissed.
// No HTTP or TLS request ever goes to a discovered name: the module imports no client for either,
// and the job never calls fetch. Real database, a stand-in resolver.

import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import type { JobContext } from '../loop.js';
import { surfaceCheck } from '../surface/check.js';
import {
  HOST_NOT_WATCHED_RULE,
  type HostResolver,
  RESOLVE_MAX,
  dnsResolver,
  hostsResolve,
  readDnsServers,
} from './resolve.js';

const NOW = new Date('2026-12-11T12:00:00Z');

const JOB_ROW = {
  id: '00000000-0000-4000-8000-0000000000e7',
  kind: 'hosts.resolve',
  payload: {},
  state: 'claimed',
  priority: 0,
  run_after: NOW,
  attempts: 1,
  max_attempts: 3,
  lease_seconds: 300,
  claimed_by: null,
  claimed_at: NOW,
  heartbeat_at: NOW,
  result: null,
  error: null,
  dedupe_key: null,
  created_at: NOW,
  finished_at: null,
};

function dnsError(code: string): Error {
  return Object.assign(new Error(code), { code });
}

function resolver(answers: Record<string, string[] | string>) {
  const asked: string[] = [];
  const answer = (name: string, family: 4 | 6): Promise<string[]> => {
    asked.push(`${name}/${String(family)}`);
    const value = answers[name];
    if (value === undefined) return Promise.reject(dnsError('ENOTFOUND'));
    if (typeof value === 'string') return Promise.reject(dnsError(value));
    return Promise.resolve(
      family === 4
        ? value.filter((one) => !one.includes(':'))
        : value.filter((one) => one.includes(':'))
    );
  };
  const dns: HostResolver = {
    resolve4: (name) => answer(name, 4),
    resolve6: (name) => answer(name, 6),
  };
  return { dns, asked };
}

async function run(db: Sql, dns: HostResolver, on = true, now = NOW) {
  const ctx: JobContext = {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
  const job = jobFromRow(JOB_ROW);
  return z
    .record(z.string(), z.unknown())
    .parse(await hostsResolve({ on, resolver: dns, now: () => now })(job, ctx));
}

async function seed(db: Sql, names: string[]): Promise<void> {
  for (const name of names) {
    await db`
      insert into discovered_hosts (name, parent, sources, first_seen_at, last_seen_at)
      values (${name}, 'example.com',
              ${db.json([{ repo: 'example.com', branch: 'main', kind: 'docs', path: { untrusted: true, text: 'docs/a.md' }, line: 3 }])},
              ${NOW}, ${NOW})`;
  }
}

async function findings(db: Sql): Promise<Record<string, string>> {
  const rows = await db<{ key: string; severity: string; status: string }[]>`
    select a.key, f.severity, f.status from findings f join assets a on a.id = f.asset_id
    where f.rule_id = ${HOST_NOT_WATCHED_RULE} order by a.key`;
  return Object.fromEntries(rows.map((row) => [row.key, `${row.severity} ${row.status}`]));
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('hosts.resolve', () => {
  it('resolves each name once with DNS and files the ones that resolve and are on no list', () =>
    withRuntimeTestDb(async (db) => {
      const fetchSpy = vi.fn(() => Promise.reject(new Error('no request may be made')));
      vi.stubGlobal('fetch', fetchSpy);
      await seed(db, ['a.example.com', 'b.example.com', 'c.example.com', 'hub.example.com']);
      await db`insert into domains (name, added_by_kind) values ('hub.example.com', 'system')`;
      const { dns, asked } = resolver({
        'a.example.com': ['192.0.2.10', '2001:db8::10'],
        'c.example.com': 'ECONNREFUSED',
        'hub.example.com': ['192.0.2.11'],
      });
      expect(await run(db, dns)).toMatchObject({
        resolved: 4,
        resolves: 2,
        nxdomain: 1,
        not_run: 1,
        findings_open: 1,
      });
      const rows = await db<
        { name: string; resolution: string; not_run_class: string | null; addresses: string[] }[]
      >`
        select name, resolution, not_run_class, addresses from discovered_hosts order by name`;
      expect(
        rows.map((row) => [row.name, row.resolution, row.not_run_class, row.addresses])
      ).toEqual([
        ['a.example.com', 'resolves', null, ['192.0.2.10', '2001:db8::10']],
        ['b.example.com', 'nxdomain', null, []],
        ['c.example.com', 'not_run', 'unreachable', []],
        ['hub.example.com', 'resolves', null, ['192.0.2.11']],
      ]);
      expect(await findings(db)).toEqual({ 'domain:a.example.com': 'low open' });
      // Resolved once: a second run asks DNS nothing.
      const before = asked.length;
      await run(db, dns);
      expect(asked.length).toBe(before);
      expect(fetchSpy).not.toHaveBeenCalled();
    }));

  it('closes the finding when the name is watched or dismissed, and resolves nothing when off', () =>
    withRuntimeTestDb(async (db) => {
      await seed(db, ['a.example.com', 'd.example.com']);
      const { dns, asked } = resolver({
        'a.example.com': ['192.0.2.10'],
        'd.example.com': ['192.0.2.12'],
      });
      expect(await run(db, dns, false)).toMatchObject({ off: 1, resolved: 0 });
      expect(asked).toEqual([]);
      await run(db, dns);
      expect(Object.values(await findings(db))).toEqual(['low open', 'low open']);
      await db`insert into domains (name, added_by_kind) values ('a.example.com', 'system')`;
      await db`
        update discovered_hosts set dismissed_reason = 'a vendor runs it', dismissed_at = ${NOW}
        where name = 'd.example.com'`;
      expect(await run(db, dns)).toMatchObject({ findings_closed: 2 });
      expect(await findings(db)).toEqual({
        'domain:a.example.com': 'low fixed',
        'domain:d.example.com': 'low fixed',
      });
    }));

  it('resolves at most RESOLVE_MAX names a run, and asks again a day after DNS did not answer', () =>
    withRuntimeTestDb(async (db, owner) => {
      const names = Array.from({ length: RESOLVE_MAX + 2 }, (_, i) => `n${String(i)}.example.com`);
      await seed(db, names);
      const { dns } = resolver({});
      expect(await run(db, dns)).toMatchObject({ resolved: RESOLVE_MAX, nxdomain: RESOLVE_MAX });
      expect(await run(db, dns)).toMatchObject({ resolved: 2 });
      await owner`delete from discovered_hosts`;
      await seed(db, ['late.example.com']);
      const flaky = resolver({ 'late.example.com': 'ETIMEOUT' });
      expect(await run(db, flaky.dns)).toMatchObject({ resolved: 1, not_run: 1 });
      // Within the day it is left alone; after it, asked again.
      expect(await run(db, flaky.dns, true, new Date(NOW.getTime() + 3_600_000))).toMatchObject({
        resolved: 0,
      });
      const answered = resolver({ 'late.example.com': ['192.0.2.20'] });
      expect(
        await run(db, answered.dns, true, new Date(NOW.getTime() + 25 * 3_600_000))
      ).toMatchObject({ resolved: 1, resolves: 1 });
    }));

  it('never makes a discovered name a website check: no surface.check job, and the check refuses it', () =>
    withRuntimeTestDb(async (db) => {
      await seed(db, ['a.example.com']);
      await run(db, resolver({ 'a.example.com': ['192.0.2.10'] }).dns);
      const jobs = await db`select kind from scan_jobs where kind = 'surface.check'`;
      expect(jobs).toEqual([]);
      const looked: string[] = [];
      const handler = surfaceCheck({
        resolver: {
          lookup: (name) => {
            looked.push(name);
            return Promise.reject(new Error('no lookup may be made'));
          },
          resolveTxt: (name) => {
            looked.push(name);
            return Promise.reject(new Error('no lookup may be made'));
          },
          resolveCaa: (name) => {
            looked.push(name);
            return Promise.reject(new Error('no lookup may be made'));
          },
          resolveMx: (name) => {
            looked.push(name);
            return Promise.reject(new Error('no lookup may be made'));
          },
        },
      });
      const ctx: JobContext = {
        db,
        heartbeat: () => Promise.resolve(),
        signal: new AbortController().signal,
      };
      const job = jobFromRow({
        ...JOB_ROW,
        kind: 'surface.check',
        payload: { domain: 'a.example.com' },
      });
      expect(await handler(job, ctx)).toEqual({ skipped: 1 });
      expect(looked).toEqual([]);
    }));

  it('reads DNS servers and fails within timeout for an unreachable local resolver', async () => {
    expect(readDnsServers({ PANOPTES_SCANNER_DNS_SERVERS: ' 127.0.0.1:9 , 192.0.2.53' })).toEqual([
      '127.0.0.1:9',
      '192.0.2.53',
    ]);
    expect(readDnsServers({})).toEqual([]);
    const dns = dnsResolver(['127.0.0.1:9'], 300);
    const started = Date.now();
    await expect(dns.resolve4('example.invalid')).rejects.toBeInstanceOf(Error);
    expect(Date.now() - started).toBeLessThan(3_000);
  });

  it('imports no HTTP, TLS or socket client and calls no fetch (no request to a name not watched)', async () => {
    const dir = import.meta.dirname;
    const sources = (await readdir(dir)).filter(
      (file) => file.endsWith('.ts') && !file.includes('.test.')
    );
    expect(sources.sort()).toEqual(['discover.ts', 'resolve.ts']);
    for (const file of sources) {
      const text = await readFile(path.join(dir, file), 'utf8');
      expect(text).not.toMatch(/from 'node:(?:https?|http2|tls|net)'|from 'undici'|\bfetch\(/);
    }
  });
});
