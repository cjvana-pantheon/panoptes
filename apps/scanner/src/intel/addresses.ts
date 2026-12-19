// Free address intelligence sources, refreshed daily when PANOPTES_SCANNER_ADDRESSES_ENABLED=true:
// iptoasn.com ranges (country and ASN), Tor exit nodes, abuse.ch Feodo Tracker, and Spamhaus DROP
// (v4 and v6). A source that fails keeps its previous data and records not_run with its class.
// After refreshing, events stored before a source loaded whose address is still whole are enriched
// through enrich_event_addresses.

import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { createGunzip } from 'node:zlib';
import { addressBits, isAddress, isAddressOrBlock } from '@panoptes/capabilities';
import {
  ADDRESS_SOURCES,
  type AddressList,
  type AddressSource,
  type AddressSourceClass,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { cutText } from '../close.js';
import type { JobHandler } from '../loop.js';
import { SafeRedirectError, fetchWithSafeRedirects } from '../net.js';

export type AddressFetch = (url: string, init: RequestInit) => Promise<Response>;

export const DEFAULT_ADDRESS_URLS: Readonly<Record<AddressSource, string>> = Object.freeze({
  iptoasn: 'https://iptoasn.com/data/ip2asn-combined.tsv.gz',
  tor_exit: 'https://check.torproject.org/torbulkexitlist',
  feodo: 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt',
  spamhaus_drop_v4: 'https://www.spamhaus.org/drop/drop_v4.json',
  spamhaus_drop_v6: 'https://www.spamhaus.org/drop/drop_v6.json',
});

export const ADDRESS_TIMEOUT_MS = 120_000;

const MIB = 1024 * 1024;

export const ADDRESS_SOURCE_SPECS = Object.freeze({
  iptoasn: {
    setting: 'PANOPTES_SCANNER_ADDRESS_IPTOASN_URL',
    list: null,
    maxBytes: 64 * MIB,
    form: 'iptoasn',
  },
  tor_exit: {
    setting: 'PANOPTES_SCANNER_ADDRESS_TOR_URL',
    list: 'tor_exit',
    maxBytes: 5 * MIB,
    form: 'lines',
  },
  feodo: {
    setting: 'PANOPTES_SCANNER_ADDRESS_FEODO_URL',
    list: 'feodo',
    maxBytes: 5 * MIB,
    form: 'lines',
  },
  spamhaus_drop_v4: {
    setting: 'PANOPTES_SCANNER_ADDRESS_DROP_V4_URL',
    list: 'spamhaus_drop',
    maxBytes: 10 * MIB,
    form: 'drop',
  },
  spamhaus_drop_v6: {
    setting: 'PANOPTES_SCANNER_ADDRESS_DROP_V6_URL',
    list: 'spamhaus_drop',
    maxBytes: 10 * MIB,
    form: 'drop',
  },
} satisfies Record<
  AddressSource,
  {
    setting: string;
    list: AddressList | null;
    maxBytes: number;
    form: 'iptoasn' | 'lines' | 'drop';
  }
>);

export const ADDRESS_TEXT_MAX_BYTES = 256 * MIB;

/** Each source's URL from its setting, or the public default. Refuses non-http(s) or credentials. */
export function readAddressUrls(
  env: Readonly<Record<string, string | undefined>>
): Record<AddressSource, string> {
  const urls = { ...DEFAULT_ADDRESS_URLS };
  for (const source of ADDRESS_SOURCES) {
    const { setting } = ADDRESS_SOURCE_SPECS[source];
    const value = env[setting];
    if (value === undefined || value === '') continue;
    let parsed: URL;
    try {
      parsed = new URL(value);
    } catch {
      throw new Error(`${setting} is not a URL`);
    }
    const local =
      parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1' ||
      !parsed.hostname.includes('.');
    if (
      (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && local)) ||
      parsed.username !== '' ||
      parsed.password !== ''
    ) {
      throw new Error(`${setting} must be an https URL without credentials`);
    }
    urls[source] = value;
  }
  return urls;
}

export interface AddressRange {
  first: string;
  last: string;
  asn: number;
  country: string | null;
  name: string;
}

function lines(text: string): string[] {
  return text.split('\n').map((line) => line.replace(/\r$/, '').trim());
}

function parseIptoasnLine(line: string): AddressRange | 'empty' | 'skip' {
  if (line.trim() === '') return 'empty';
  const fields = line.replace(/\r$/, '').split('\t');
  const [first = '', last = '', asnText = '', country = '', name = ''] = fields;
  const asn = Number(asnText);
  const firstBits = addressBits(first);
  const lastBits = addressBits(last);
  if (
    fields.length < 5 ||
    firstBits === undefined ||
    lastBits === undefined ||
    firstBits.family !== lastBits.family ||
    firstBits.value > lastBits.value ||
    !/^[0-9]{1,10}$/.test(asnText) ||
    asn < 1 ||
    asn > 4_294_967_295
  ) {
    return 'skip';
  }
  return {
    first,
    last,
    asn,
    country: /^[A-Z]{2}$/.test(country) ? country : null,
    name: cutText(name.trim(), 300),
  };
}

export function parseIptoasn(text: string): { ranges: AddressRange[]; skipped: number } {
  const ranges: AddressRange[] = [];
  let skipped = 0;
  for (const line of text.split('\n')) {
    const parsed = parseIptoasnLine(line);
    if (parsed === 'empty') continue;
    if (parsed === 'skip') skipped += 1;
    else ranges.push(parsed);
  }
  return { ranges, skipped };
}

export function parseAddressLines(text: string): { networks: string[]; skipped: number } {
  const networks: string[] = [];
  let skipped = 0;
  for (const line of lines(text)) {
    if (line === '' || line.startsWith('#')) continue;
    if (isAddress(line)) networks.push(`${line}/${line.includes(':') ? 128 : 32}`);
    else skipped += 1;
  }
  return { networks, skipped };
}

const dropLineSchema = z.object({ cidr: z.string() });

export function parseDropNdjson(text: string): { networks: string[]; skipped: number } {
  const networks: string[] = [];
  let skipped = 0;
  for (const line of lines(text)) {
    if (line === '') continue;
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch {
      skipped += 1;
      continue;
    }
    if (
      typeof value === 'object' &&
      value !== null &&
      'type' in value &&
      value.type === 'metadata'
    ) {
      continue;
    }
    const parsed = dropLineSchema.safeParse(value);
    if (parsed.success && parsed.data.cidr.includes('/') && isAddressOrBlock(parsed.data.cidr)) {
      networks.push(parsed.data.cidr);
    } else skipped += 1;
  }
  return { networks, skipped };
}

export class AddressSourceFailed extends Error {
  readonly cls: AddressSourceClass;

  constructor(cls: AddressSourceClass) {
    super(`the address source did not run: ${cls}`);
    this.name = 'AddressSourceFailed';
    this.cls = cls;
  }
}

export async function fetchSource(
  fetcher: AddressFetch,
  url: string,
  maxBytes: number,
  signal: AbortSignal,
  timeoutMs = ADDRESS_TIMEOUT_MS
): Promise<Uint8Array> {
  let response: Response;
  try {
    response = await fetchWithSafeRedirects(
      fetcher,
      url,
      {
        signal: AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]),
        headers: { 'user-agent': 'panoptes' },
      },
      { maxRedirects: 3 }
    );
  } catch (error) {
    if (signal.aborted) throw error;
    if (error instanceof SafeRedirectError) throw new AddressSourceFailed('http_error');
    throw new AddressSourceFailed('unreachable');
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new AddressSourceFailed('http_error');
  }
  const stated = Number(response.headers.get('content-length') ?? Number.NaN);
  if (Number.isFinite(stated) && stated > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw new AddressSourceFailed('too_large');
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  if (response.body !== null) {
    const reader: ReadableStreamDefaultReader<Uint8Array> = response.body.getReader();
    for (;;) {
      let read: Awaited<ReturnType<typeof reader.read>>;
      try {
        read = await reader.read();
      } catch (error) {
        if (signal.aborted) throw error;
        throw new AddressSourceFailed('unreachable');
      }
      if (read.done) break;
      length += read.value.byteLength;
      if (length > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new AddressSourceFailed('too_large');
      }
      chunks.push(read.value);
    }
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

/**
 * Streams a gzipped iptoasn TSV buffer through `createGunzip()` line-by-line with an explicit
 * decompressed byte cap (`ADDRESS_TEXT_MAX_BYTES`), avoiding synchronous `gunzipSync` event-loop
 * stalls and multi-hundred-MiB full-string heap allocations.
 */
export async function parseGzippedIptoasn(
  bytes: Uint8Array,
  maxOutputBytes = ADDRESS_TEXT_MAX_BYTES
): Promise<{ ranges: AddressRange[]; skipped: number }> {
  const ranges: AddressRange[] = [];
  let skipped = 0;
  let decompressedBytes = 0;
  let tail = '';
  const decoder = new TextDecoder();
  const gunzip = createGunzip();
  const source = Readable.from([bytes]);
  source.pipe(gunzip);
  try {
    for await (const chunk of gunzip as AsyncIterable<Buffer>) {
      decompressedBytes += chunk.byteLength;
      if (decompressedBytes > maxOutputBytes) {
        gunzip.destroy();
        source.destroy();
        throw new AddressSourceFailed('too_large');
      }
      const text = tail + decoder.decode(chunk, { stream: true });
      const parts = text.split('\n');
      tail = parts.pop() ?? '';
      for (const line of parts) {
        const parsed = parseIptoasnLine(line);
        if (parsed === 'empty') continue;
        if (parsed === 'skip') skipped += 1;
        else ranges.push(parsed);
      }
    }
    const finalText = tail + decoder.decode();
    if (finalText !== '') {
      const parsed = parseIptoasnLine(finalText);
      if (parsed === 'skip') skipped += 1;
      else if (parsed !== 'empty') ranges.push(parsed);
    }
  } catch (error) {
    if (error instanceof AddressSourceFailed) throw error;
    const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : null;
    throw new AddressSourceFailed(code === 'ERR_BUFFER_TOO_LARGE' ? 'too_large' : 'malformed');
  }
  return { ranges, skipped };
}

const INSERT_BATCH = 10_000;

async function storeRanges(db: Sql, ranges: readonly AddressRange[]): Promise<void> {
  await db.begin(async (tx) => {
    await tx`delete from address_ranges`;
    for (let start = 0; start < ranges.length; start += INSERT_BATCH) {
      const part = ranges.slice(start, start + INSERT_BATCH);
      await tx`
        insert into address_ranges (first_ip, last_ip, country, asn, asn_name)
        select * from unnest(${part.map((r) => r.first)}::inet[], ${part.map((r) => r.last)}::inet[],
                             ${part.map((r) => r.country)}::text[],
                             ${part.map((r) => r.asn)}::bigint[], ${part.map((r) => r.name)}::text[])`;
    }
  });
}

async function storeList(
  db: Sql,
  source: AddressSource,
  list: AddressList,
  networks: readonly string[]
): Promise<void> {
  await db.begin(async (tx) => {
    await tx`delete from address_list_entries where source = ${source}`;
    for (let start = 0; start < networks.length; start += INSERT_BATCH) {
      const part = networks.slice(start, start + INSERT_BATCH);
      await tx`
        insert into address_list_entries (list, source, network)
        select ${list}, ${source}, network(n) from unnest(${[...part]}::inet[]) as n`;
    }
  });
}

export type SourceOutcome =
  { outcome: 'ok'; rows: number } | { outcome: 'not_run'; class: AddressSourceClass };

export interface AddressRefresh {
  sources: Record<AddressSource, SourceOutcome>;
  events_enriched: number;
  events_not_enrichable: number;
}

const ENRICH_BATCH = 5_000;
const ENRICH_CALLS_MAX = 200;

const enrichRowSchema = z.object({ enriched: z.number(), not_enrichable: z.number() });

export async function refreshAddressSources(options: {
  db: Sql;
  urls: Readonly<Record<AddressSource, string>>;
  fetcher: AddressFetch;
  now: Date;
  signal: AbortSignal;
  heartbeat?: () => Promise<void>;
}): Promise<AddressRefresh> {
  const { db, now } = options;
  const outcomes: Partial<Record<AddressSource, SourceOutcome>> = {};
  for (const source of ADDRESS_SOURCES) {
    const spec = ADDRESS_SOURCE_SPECS[source];
    try {
      const bytes = await fetchSource(
        options.fetcher,
        options.urls[source],
        spec.maxBytes,
        options.signal
      );
      let rows: number;
      if (spec.form === 'iptoasn') {
        const { ranges } = await parseGzippedIptoasn(bytes);
        if (ranges.length === 0) throw new AddressSourceFailed('malformed');
        await storeRanges(db, ranges);
        rows = ranges.length;
      } else {
        const text = new TextDecoder().decode(bytes);
        const { networks } =
          spec.form === 'lines' ? parseAddressLines(text) : parseDropNdjson(text);
        if (networks.length === 0 || spec.list === null) throw new AddressSourceFailed('malformed');
        await storeList(db, source, spec.list, networks);
        rows = networks.length;
      }
      const sha256 = createHash('sha256').update(bytes).digest('hex');
      await db`
        insert into address_sources (source, last_run_at, last_outcome, last_class, last_ok_at,
                                     last_rows, last_bytes, last_sha256)
        values (${source}, ${now}, 'ok', null, ${now}, ${rows}, ${bytes.byteLength}, ${sha256})
        on conflict (source) do update set
          last_run_at = excluded.last_run_at, last_outcome = 'ok', last_class = null,
          last_ok_at = excluded.last_ok_at, last_rows = excluded.last_rows,
          last_bytes = excluded.last_bytes, last_sha256 = excluded.last_sha256`;
      outcomes[source] = { outcome: 'ok', rows };
    } catch (error) {
      if (!(error instanceof AddressSourceFailed)) throw error;
      await db`
        insert into address_sources (source, last_run_at, last_outcome, last_class)
        values (${source}, ${now}, 'not_run', ${error.cls})
        on conflict (source) do update set
          last_run_at = excluded.last_run_at, last_outcome = 'not_run',
          last_class = excluded.last_class`;
      outcomes[source] = { outcome: 'not_run', class: error.cls };
    }
    await options.heartbeat?.();
  }
  let enriched = 0;
  let notEnrichable = 0;
  for (let call = 0; call < ENRICH_CALLS_MAX; call += 1) {
    const rows = await db`select * from enrich_event_addresses(${ENRICH_BATCH})`;
    const result = enrichRowSchema.parse(rows[0]);
    enriched += result.enriched;
    notEnrichable = result.not_enrichable;
    if (result.enriched < ENRICH_BATCH) break;
  }
  const outcomeOf = (source: AddressSource): SourceOutcome =>
    outcomes[source] ?? { outcome: 'not_run', class: 'unreachable' };
  const sources: Record<AddressSource, SourceOutcome> = {
    iptoasn: outcomeOf('iptoasn'),
    tor_exit: outcomeOf('tor_exit'),
    feodo: outcomeOf('feodo'),
    spamhaus_drop_v4: outcomeOf('spamhaus_drop_v4'),
    spamhaus_drop_v6: outcomeOf('spamhaus_drop_v6'),
  };
  return { sources, events_enriched: enriched, events_not_enrichable: notEnrichable };
}

/** The daily address refresh job. Off by default unless `on` is explicitly true. */
export function addressesRefresh(
  urls: Readonly<Record<AddressSource, string>>,
  fetcher: AddressFetch = fetch,
  on = false
): JobHandler {
  return async (_job, ctx) => {
    if (!on) return { off: true };
    return refreshAddressSources({
      db: ctx.db,
      urls,
      fetcher,
      now: new Date(),
      signal: ctx.signal,
      heartbeat: ctx.heartbeat,
    });
  };
}

/** Opt-in gate for the address refresh engine: strictly off unless set to `true`. */
export function addressRefreshOn(env: Readonly<Record<string, string | undefined>>): boolean {
  return env.PANOPTES_SCANNER_ADDRESSES_ENABLED === 'true';
}
