// The free address sources: each parsed from a stand-in in its real format, each refused as not
// run with its class when it cannot be read (no answer, a refusal, too large, malformed), keeping
// what it stored before; and a refresh that stores ranges and lists, records a checksum and its
// outcome, and then enriches stored events whose address is still whole. No test reaches the
// internet: the fetcher is a stand-in.

import { gzipSync } from 'node:zlib';
import { jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  ADDRESS_SOURCE_SPECS,
  DEFAULT_ADDRESS_URLS,
  type AddressFetch,
  addressRefreshOn,
  addressesRefresh,
  parseAddressLines,
  parseDropNdjson,
  parseIptoasn,
  readAddressUrls,
  refreshAddressSources,
} from './addresses.js';

const NOW = new Date('2026-12-11T06:00:00.000Z');

const IPTOASN = [
  '1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.',
  '1.0.1.0\t1.0.3.255\t0\tNone\tNot routed',
  '198.51.100.0\t198.51.100.255\t64496\tNZ\tEXAMPLE-NZ - Example Ltd',
  '203.0.113.0\t203.0.113.255\t4294967294\tAU\tBIG-ASN - Big Number',
  '2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64497\tDE\tEXAMPLE-V6',
  'not a line',
].join('\n');
const TOR = '171.25.193.25\n80.67.167.81\n2001:db8:99::1\n';
const FEODO = [
  '################################################################',
  '# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (IPs only)     #',
  '# DstIP',
  '162.243.103.246',
  '178.62.3.223',
  '',
].join('\r\n');
const DROP_V4 = [
  '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}',
  '{"cidr":"192.0.2.0/24","sblid":"SBL1","rir":"arin"}',
  '{"type":"metadata","timestamp":1796916404,"size":107180,"records":2}',
].join('\n');
const DROP_V6 = '{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}\n';

describe('parsing each source', () => {
  it('reads iptoasn ranges, leaving out unrouted space and lines it cannot read', () => {
    const parsed = parseIptoasn(IPTOASN);
    expect(parsed.skipped).toBe(2);
    expect(parsed.ranges).toEqual([
      {
        first: '1.0.0.0',
        last: '1.0.0.255',
        asn: 13335,
        country: 'US',
        name: 'CLOUDFLARENET - Cloudflare, Inc.',
      },
      {
        first: '198.51.100.0',
        last: '198.51.100.255',
        asn: 64496,
        country: 'NZ',
        name: 'EXAMPLE-NZ - Example Ltd',
      },
      {
        first: '203.0.113.0',
        last: '203.0.113.255',
        asn: 4294967294,
        country: 'AU',
        name: 'BIG-ASN - Big Number',
      },
      {
        first: '2001:db8::',
        last: '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff',
        asn: 64497,
        country: 'DE',
        name: 'EXAMPLE-V6',
      },
    ]);
  });

  it('skips reversed ranges and sanitizes NUL and lone surrogates in ASN names', () => {
    const dirty = [
      '198.51.100.255\t198.51.100.0\t64496\tUS\tREVERSED-V4',
      '2001:db8::2\t2001:db8::1\t64497\tDE\tREVERSED-V6',
      `198.51.100.0\t198.51.100.255\t64498\tNZ\tBAD\u0000NAME\uD800END`,
    ].join('\n');
    const parsed = parseIptoasn(dirty);
    expect(parsed.skipped).toBe(2);
    expect(parsed.ranges).toHaveLength(1);
    expect(parsed.ranges[0]?.name.includes('\u0000')).toBe(false);
    expect(parsed.ranges[0]?.name).toBe('BAD\uFFFDNAME\uFFFDEND');
  });

  it('reads address lists with comments and CRLF, and DROP lines without their metadata', () => {
    expect(parseAddressLines(TOR)).toEqual({
      networks: ['171.25.193.25/32', '80.67.167.81/32', '2001:db8:99::1/128'],
      skipped: 0,
    });
    expect(parseAddressLines(FEODO)).toEqual({
      networks: ['162.243.103.246/32', '178.62.3.223/32'],
      skipped: 0,
    });
    expect(parseAddressLines('1.2.3.4\nnot-an-address\n')).toEqual({
      networks: ['1.2.3.4/32'],
      skipped: 1,
    });
    expect(parseDropNdjson(DROP_V4)).toEqual({
      networks: ['1.10.16.0/20', '192.0.2.0/24'],
      skipped: 0,
    });
    expect(parseDropNdjson('{"cidr":"300.1.1.0/24"}\n{"no":"cidr"}\n')).toEqual({
      networks: [],
      skipped: 2,
    });
  });

  it('take each URL from its own setting, with the public default', () => {
    expect(readAddressUrls({})).toEqual(DEFAULT_ADDRESS_URLS);
    const mirrored = readAddressUrls({
      PANOPTES_SCANNER_ADDRESS_TOR_URL: 'https://mirror.example/tor.txt',
    });
    expect(mirrored.tor_exit).toBe('https://mirror.example/tor.txt');
    expect(() => readAddressUrls({ PANOPTES_SCANNER_ADDRESS_FEODO_URL: 'ftp://x' })).toThrow(
      /PANOPTES_SCANNER_ADDRESS_FEODO_URL/
    );
    expect(() =>
      readAddressUrls({
        PANOPTES_SCANNER_ADDRESS_FEODO_URL: 'https://user:pass@mirror.example/list',
      })
    ).toThrow(/PANOPTES_SCANNER_ADDRESS_FEODO_URL/);
    expect(Object.keys(ADDRESS_SOURCE_SPECS).sort()).toEqual(
      Object.keys(DEFAULT_ADDRESS_URLS).sort()
    );
  });

  it('are off by default unless PANOPTES_SCANNER_ADDRESSES_ENABLED=true', async () => {
    expect(addressRefreshOn({})).toBe(false);
    expect(addressRefreshOn({ PANOPTES_SCANNER_ADDRESSES_ENABLED: 'false' })).toBe(false);
    expect(addressRefreshOn({ PANOPTES_SCANNER_ADDRESSES_ENABLED: 'true' })).toBe(true);
    let fetched = 0;
    const handler = addressesRefresh(DEFAULT_ADDRESS_URLS, () => {
      fetched += 1;
      return Promise.reject(new Error('fetched'));
    });
    await withRuntimeTestDb(async (db) => {
      const result = await handler(
        jobFromRow({
          id: '00000000-0000-4000-8000-0000000000ad',
          kind: 'addresses.refresh',
          payload: {},
          state: 'claimed',
          priority: 0,
          run_after: NOW,
          attempts: 1,
          max_attempts: 1,
          lease_seconds: 900,
          claimed_by: null,
          claimed_at: NOW,
          heartbeat_at: NOW,
          result: null,
          error: null,
          dedupe_key: null,
          created_at: NOW,
          finished_at: null,
        }),
        {
          db,
          heartbeat: () => Promise.resolve(),
          signal: new AbortController().signal,
        }
      );
      expect(result).toEqual({ off: true });
      expect(fetched).toBe(0);
      expect(await sources(db)).toEqual([]);
    });
  });
});

type Answer = { status: number; body: Uint8Array | string; length?: number } | 'unreachable';

function standIn(answers: Partial<Record<string, Answer>>): AddressFetch {
  return (url) => {
    const answer = answers[url] ?? { status: 404, body: '' };
    if (answer === 'unreachable') return Promise.reject(new TypeError('fetch failed'));
    const headers = new Headers();
    if (answer.length !== undefined) headers.set('content-length', String(answer.length));
    return Promise.resolve(new Response(answer.body, { status: answer.status, headers }));
  };
}

const ALL_OK = {
  [DEFAULT_ADDRESS_URLS.iptoasn]: { status: 200, body: gzipSync(IPTOASN) },
  [DEFAULT_ADDRESS_URLS.tor_exit]: { status: 200, body: TOR },
  [DEFAULT_ADDRESS_URLS.feodo]: { status: 200, body: FEODO },
  [DEFAULT_ADDRESS_URLS.spamhaus_drop_v4]: { status: 200, body: DROP_V4 },
  [DEFAULT_ADDRESS_URLS.spamhaus_drop_v6]: { status: 200, body: DROP_V6 },
};

const sourceRow = z.object({
  source: z.string(),
  last_outcome: z.string(),
  last_class: z.string().nullable(),
  rows: z.number().nullable(),
  sha256: z.string().nullable(),
});

async function sources(db: Sql): Promise<z.infer<typeof sourceRow>[]> {
  const rows = await db`
    select source, last_outcome, last_class, last_rows as rows, last_sha256 as sha256
    from address_sources order by source`;
  return rows.map((row) => sourceRow.parse(row));
}

describe('refreshing the address sources', () => {
  it('stores ranges and lists with a checksum, and keeps them when a source later fails', () =>
    withRuntimeTestDb(async (db) => {
      const signal = new AbortController().signal;
      const first = await refreshAddressSources({
        db,
        urls: DEFAULT_ADDRESS_URLS,
        fetcher: standIn(ALL_OK),
        now: NOW,
        signal,
      });
      expect(first.sources).toEqual({
        iptoasn: { outcome: 'ok', rows: 4 },
        tor_exit: { outcome: 'ok', rows: 3 },
        feodo: { outcome: 'ok', rows: 2 },
        spamhaus_drop_v4: { outcome: 'ok', rows: 2 },
        spamhaus_drop_v6: { outcome: 'ok', rows: 1 },
      });
      const stored = await sources(db);
      expect(stored.every((row) => /^[0-9a-f]{64}$/.test(row.sha256 ?? ''))).toBe(true);
      const lists = await db<{ list: string; n: number }[]>`
        select list, count(*)::int as n from address_list_entries group by list order by list`;
      expect(lists.map((row) => [row.list, row.n])).toEqual([
        ['feodo', 2],
        ['spamhaus_drop', 3],
        ['tor_exit', 3],
      ]);

      const failing = {
        [DEFAULT_ADDRESS_URLS.iptoasn]: { status: 200, body: 'not gzip' },
        [DEFAULT_ADDRESS_URLS.tor_exit]: 'unreachable' as const,
        [DEFAULT_ADDRESS_URLS.feodo]: { status: 403, body: 'forbidden' },
        [DEFAULT_ADDRESS_URLS.spamhaus_drop_v4]: {
          status: 200,
          body: DROP_V4,
          length: ADDRESS_SOURCE_SPECS.spamhaus_drop_v4.maxBytes + 1,
        },
        [DEFAULT_ADDRESS_URLS.spamhaus_drop_v6]: { status: 200, body: '{"type":"metadata"}\n' },
      };
      const second = await refreshAddressSources({
        db,
        urls: DEFAULT_ADDRESS_URLS,
        fetcher: standIn(failing),
        now: new Date(NOW.getTime() + 86_400_000),
        signal,
      });
      expect(second.sources).toEqual({
        iptoasn: { outcome: 'not_run', class: 'malformed' },
        tor_exit: { outcome: 'not_run', class: 'unreachable' },
        feodo: { outcome: 'not_run', class: 'http_error' },
        spamhaus_drop_v4: { outcome: 'not_run', class: 'too_large' },
        spamhaus_drop_v6: { outcome: 'not_run', class: 'malformed' },
      });
      const after = await db`select count(*)::int as n from address_list_entries`;
      expect(after[0]?.n).toBe(8);
      expect((await db`select count(*)::int as n from address_ranges`)[0]?.n).toBe(4);
      expect(
        (await sources(db)).map((row) => [row.source, row.last_outcome, row.last_class])
      ).toEqual([
        ['feodo', 'not_run', 'http_error'],
        ['iptoasn', 'not_run', 'malformed'],
        ['spamhaus_drop_v4', 'not_run', 'too_large'],
        ['spamhaus_drop_v6', 'not_run', 'malformed'],
        ['tor_exit', 'not_run', 'unreachable'],
      ]);
    }));

  it('enriches events stored before the data whose address is still whole, and counts the rest', () =>
    withRuntimeTestDb(async (db, owner) => {
      await owner`
        insert into events (at, source, actor_kind, actor_id, action, ip, outcome, ingest_key,
                            ip_truncated_at)
        values (${NOW}, 'acme', 'user', 'u1', 'sign_in', '198.51.100.7', 'success', 'e:1', null),
               (${NOW}, 'acme', 'user', 'u2', 'sign_in', '171.25.193.25', 'success', 'e:2', null),
               (${NOW}, 'acme', 'user', 'u3', 'sign_in', '203.0.113.0/24', 'success', 'e:3',
                ${NOW})`;
      const result = await refreshAddressSources({
        db,
        urls: DEFAULT_ADDRESS_URLS,
        fetcher: standIn(ALL_OK),
        now: NOW,
        signal: new AbortController().signal,
      });
      expect(result).toMatchObject({ events_enriched: 2, events_not_enrichable: 1 });
      const rows = await db`
        select actor_id, country, asn, asn_name, address_lists, intel_at is not null as looked
        from events order by id`;
      expect(rows.map((row) => ({ ...row }))).toEqual([
        {
          actor_id: 'u1',
          country: 'NZ',
          asn: 64496,
          asn_name: 'EXAMPLE-NZ - Example Ltd',
          address_lists: [],
          looked: true,
        },
        {
          actor_id: 'u2',
          country: null,
          asn: null,
          asn_name: null,
          address_lists: ['tor_exit'],
          looked: true,
        },
        {
          actor_id: 'u3',
          country: null,
          asn: null,
          asn_name: null,
          address_lists: [],
          looked: false,
        },
      ]);
    }));

  it('stores iptoasn cleanly when the feed contains reversed ranges or NUL/surrogate names', () =>
    withRuntimeTestDb(async (db) => {
      const feed = [
        '198.51.100.255\t198.51.100.0\t64496\tUS\tREVERSED-V4',
        '2001:db8::2\t2001:db8::1\t64497\tDE\tREVERSED-V6',
        '198.51.100.0\t198.51.100.255\t64498\tNZ\tDIRTY\u0000ASN\uD800',
      ].join('\n');
      const result = await refreshAddressSources({
        db,
        urls: DEFAULT_ADDRESS_URLS,
        fetcher: standIn({
          ...ALL_OK,
          [DEFAULT_ADDRESS_URLS.iptoasn]: { status: 200, body: gzipSync(feed) },
        }),
        now: NOW,
        signal: new AbortController().signal,
      });
      expect(result.sources.iptoasn).toEqual({ outcome: 'ok', rows: 1 });
      const rows = await db<{ asn: string; asn_name: string }[]>`
        select asn::text as asn, asn_name from address_ranges`;
      expect(rows.map((row) => ({ ...row }))).toEqual([
        { asn: '64498', asn_name: 'DIRTY\uFFFDASN\uFFFD' },
      ]);
    }));
});
