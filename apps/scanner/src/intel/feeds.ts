// Clients for the vulnerability feeds:
//   OSV         POST /v1/querybatch, GET /v1/vulns/{id}
//   CISA KEV    known_exploited_vulnerabilities.json
//   EPSS        GET /data/v1/epss?cve=a,b
// Every answer is outside data: validated with a schema here, stored and returned as untrusted.
// No request carries a credential.

import { z } from 'zod';
import { SafeRedirectError, fetchWithSafeRedirects } from '../net.js';

export interface FeedUrls {
  osv: string;
  kev: string;
  /**
   * The same catalog from CISA's mirror on GitHub (cisagov/kev-data), read when the CISA host
   * refuses (403) or cannot be reached.
   */
  kevMirror: string;
  epss: string;
}

export const DEFAULT_FEED_URLS: FeedUrls = Object.freeze({
  osv: 'https://api.osv.dev',
  kev: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  kevMirror:
    'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
  epss: 'https://api.first.org/data/v1/epss',
});

/** How long one feed request may take. */
export const FEED_TIMEOUT_MS = 60_000;
/** The most queries one querybatch request carries. */
export const OSV_BATCH = 500;
/** EPSS takes at most 2000 characters of CVE ids, commas included, per request. */
export const EPSS_CHARACTERS = 1_900;

export type Fetch = typeof fetch;

/** A feed that answered with something other than what its documentation describes. */
export class FeedFailed extends Error {
  readonly status: number | null;

  constructor(message: string, status: number | null = null) {
    super(message);
    this.name = 'FeedFailed';
    this.status = status;
  }
}

/** A feed that answered with a body larger than its limit (the body was not read whole). */
export class FeedTooLarge extends FeedFailed {
  constructor(feed: string, maxBytes: number) {
    super(`${feed} answered with a body larger than ${maxBytes} bytes`);
    this.name = 'FeedTooLarge';
  }
}

/** A request that got no answer at all: refused, reset, unresolvable, or timed out. */
export class FeedUnreachable extends Error {
  constructor(feed: string) {
    super(`${feed} could not be reached`);
    this.name = 'FeedUnreachable';
  }
}

const MIB = 1024 * 1024;

export const FEED_LIMITS = Object.freeze({
  osvRecord: 5 * MIB,
  osvBatch: 20 * MIB,
  kev: 50 * MIB,
  epss: 5 * MIB,
});

/**
 * The JSON of `response`'s body, read only up to `maxBytes`: refused at once when Content-Length
 * says more, and cancelled as soon as bytes read pass the limit.
 */
export async function readJsonWithin(
  response: Response,
  maxBytes: number,
  feed: string
): Promise<unknown> {
  const tooLarge = (): FeedFailed => new FeedTooLarge(feed, maxBytes);
  const stated = Number(response.headers.get('content-length') ?? Number.NaN);
  if (Number.isFinite(stated) && stated > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  if (response.body !== null) {
    const reader: ReadableStreamDefaultReader<Uint8Array> = response.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw tooLarge();
      }
      chunks.push(value);
    }
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(bytes));
    return value;
  } catch {
    throw new FeedFailed(`${feed} answered with something that is not JSON`);
  }
}

async function getJson(
  fetcher: Fetch,
  url: string,
  init: RequestInit,
  feed: string,
  signal: AbortSignal,
  maxBytes: number
): Promise<unknown> {
  let response: Response;
  try {
    response = await fetchWithSafeRedirects(
      (target, reqInit) => fetcher(target, reqInit),
      url,
      {
        ...init,
        signal: AbortSignal.any([signal, AbortSignal.timeout(FEED_TIMEOUT_MS)]),
      },
      { maxRedirects: 3 }
    );
  } catch (error) {
    if (signal.aborted) throw error;
    if (error instanceof SafeRedirectError) {
      throw new FeedFailed(`${feed} redirect refused (${error.code})`);
    }
    throw new FeedUnreachable(feed);
  }
  if (response.status === 404) {
    await response.body?.cancel().catch(() => undefined);
    return undefined;
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new FeedFailed(`${feed} answered ${response.status}`, response.status);
  }
  return readJsonWithin(response, maxBytes, feed);
}

export interface OsvQuery {
  ecosystem: string;
  name: string;
  version: string;
}

const batchSchema = z.object({
  results: z.array(
    z.object({
      vulns: z.array(z.object({ id: z.string(), modified: z.string() })).nullish(),
      next_page_token: z.string().nullish(),
    })
  ),
});

export type OsvHits = { id: string; modified: string }[];

export async function osvQueryBatch(
  fetcher: Fetch,
  base: string,
  queries: readonly OsvQuery[],
  signal: AbortSignal,
  counter: { requests: number }
): Promise<OsvHits[]> {
  type Pending = { index: number; query: OsvQuery; token?: string };
  const hits: OsvHits[] = queries.map(() => []);
  for (let start = 0; start < queries.length; start += OSV_BATCH) {
    let pending = queries
      .slice(start, start + OSV_BATCH)
      .map((query, offset): Pending => ({ index: start + offset, query }));
    for (let page = 0; pending.length > 0 && page < 20; page += 1) {
      counter.requests += 1;
      const body = {
        queries: pending.map(({ query, token }) => ({
          package: { name: query.name, ecosystem: query.ecosystem },
          version: query.version,
          ...(token === undefined ? {} : { page_token: token }),
        })),
      };
      const answer = batchSchema.safeParse(
        await getJson(
          fetcher,
          `${base}/v1/querybatch`,
          {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(body),
          },
          'OSV',
          signal,
          FEED_LIMITS.osvBatch
        )
      );
      if (!answer.success || answer.data.results.length !== pending.length) {
        throw new FeedFailed('OSV answered a batch query in a shape it does not document');
      }
      const next: Pending[] = [];
      answer.data.results.forEach((result, position) => {
        const asked = pending[position];
        if (asked === undefined) return;
        hits[asked.index]?.push(...(result.vulns ?? []));
        if (typeof result.next_page_token === 'string' && result.next_page_token !== '') {
          next.push({ ...asked, token: result.next_page_token });
        }
      });
      pending = next;
    }
  }
  return hits;
}

const osvEventSchema = z.record(z.string(), z.unknown());

export const osvRecordSchema = z.object({
  id: z.string().regex(/^[A-Za-z0-9:_.-]{1,200}$/),
  modified: z.string(),
  published: z.string().nullish(),
  withdrawn: z.string().nullish(),
  aliases: z.array(z.string()).nullish(),
  summary: z.string().nullish(),
  details: z.string().nullish(),
  database_specific: z.record(z.string(), z.unknown()).nullish(),
  affected: z
    .array(
      z.object({
        package: z.object({ ecosystem: z.string(), name: z.string() }).nullish(),
        ranges: z
          .array(z.object({ type: z.string(), events: z.array(osvEventSchema).nullish() }))
          .nullish(),
        versions: z.array(z.string()).nullish(),
      })
    )
    .nullish(),
});
export type OsvRecord = z.infer<typeof osvRecordSchema>;

export async function osvRecord(
  fetcher: Fetch,
  base: string,
  id: string,
  signal: AbortSignal
): Promise<OsvRecord | undefined> {
  if (id === '.' || id === '..' || !/^[A-Za-z0-9:_.-]{1,200}$/.test(id)) {
    throw new FeedFailed('OSV advisory id is invalid');
  }
  const answer = await getJson(
    fetcher,
    `${base}/v1/vulns/${encodeURIComponent(id)}`,
    { method: 'GET' },
    'OSV',
    signal,
    FEED_LIMITS.osvRecord
  );
  if (answer === undefined) return undefined;
  const parsed = osvRecordSchema.safeParse(answer);
  if (!parsed.success)
    throw new FeedFailed('OSV answered a record in a shape it does not document');
  return parsed.data;
}

/** The CVE id format, as the KEV schema defines it. */
export const CVE_PATTERN = /^CVE-[0-9]{4}-[0-9]{4,19}$/;

const kevSchema = z.object({
  catalogVersion: z.string(),
  vulnerabilities: z.array(
    z.object({
      cveID: z.string(),
      dateAdded: z.string(),
      knownRansomwareCampaignUse: z.string().nullish(),
    })
  ),
});

export interface KevEntry {
  cve: string;
  addedAt: Date | null;
  ransomware: boolean;
}

export type KevSource = 'cisa' | 'mirror' | 'none';

export async function kevCatalogWithFallback(
  fetcher: Fetch,
  urls: Pick<FeedUrls, 'kev' | 'kevMirror'>,
  signal: AbortSignal
): Promise<{ entries: KevEntry[]; source: Exclude<KevSource, 'none'>; requests: number }> {
  try {
    return { entries: await kevCatalog(fetcher, urls.kev, signal), source: 'cisa', requests: 1 };
  } catch (error) {
    const fallBack =
      !signal.aborted &&
      (error instanceof FeedUnreachable || (error instanceof FeedFailed && error.status === 403));
    if (!fallBack) throw error;
  }
  return {
    entries: await kevCatalog(fetcher, urls.kevMirror, signal),
    source: 'mirror',
    requests: 2,
  };
}

export async function kevCatalog(
  fetcher: Fetch,
  url: string,
  signal: AbortSignal
): Promise<KevEntry[]> {
  const parsed = kevSchema.safeParse(
    await getJson(fetcher, url, { method: 'GET' }, 'CISA KEV', signal, FEED_LIMITS.kev)
  );
  if (!parsed.success)
    throw new FeedFailed('CISA KEV answered in a shape its schema does not describe');
  const entries: KevEntry[] = [];
  for (const entry of parsed.data.vulnerabilities) {
    if (!CVE_PATTERN.test(entry.cveID)) continue;
    const added = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(entry.dateAdded)
      ? new Date(`${entry.dateAdded}T00:00:00Z`)
      : null;
    entries.push({
      cve: entry.cveID,
      addedAt: added !== null && !Number.isNaN(added.getTime()) ? added : null,
      ransomware: entry.knownRansomwareCampaignUse === 'Known',
    });
  }
  return entries;
}

const epssSchema = z.object({
  data: z.array(
    z.object({ cve: z.string(), epss: z.string(), percentile: z.string(), date: z.string() })
  ),
});

export interface EpssScore {
  cve: string;
  epss: number;
  percentile: number;
  at: Date | null;
}

export async function epssScores(
  fetcher: Fetch,
  url: string,
  cves: readonly string[],
  signal: AbortSignal,
  counter: { requests: number }
): Promise<EpssScore[]> {
  const batches: string[][] = [];
  let batch: string[] = [];
  let length = 0;
  for (const cve of cves) {
    if (!CVE_PATTERN.test(cve)) continue;
    if (batch.length === 100 || length + cve.length + 1 > EPSS_CHARACTERS) {
      batches.push(batch);
      batch = [];
      length = 0;
    }
    batch.push(cve);
    length += cve.length + 1;
  }
  if (batch.length > 0) batches.push(batch);
  const scores: EpssScore[] = [];
  for (const cveList of batches) {
    counter.requests += 1;
    const query = new URLSearchParams({ cve: cveList.join(',') });
    const parsed = epssSchema.safeParse(
      await getJson(
        fetcher,
        `${url}?${query.toString()}`,
        { method: 'GET' },
        'EPSS',
        signal,
        FEED_LIMITS.epss
      )
    );
    if (!parsed.success) throw new FeedFailed('EPSS answered in a shape it does not document');
    for (const row of parsed.data.data) {
      const epss = Number(row.epss);
      const percentile = Number(row.percentile);
      if (!CVE_PATTERN.test(row.cve) || !Number.isFinite(epss) || !Number.isFinite(percentile)) {
        continue;
      }
      const at = new Date(`${row.date}T00:00:00Z`);
      scores.push({
        cve: row.cve,
        epss,
        percentile,
        at: Number.isNaN(at.getTime()) ? null : at,
      });
    }
  }
  return scores;
}
