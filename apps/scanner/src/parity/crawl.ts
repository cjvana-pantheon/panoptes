// Opt-in bounded same-origin read-only site crawl scaffold (`crawl.site`,
// PANOPTES_SCANNER_CRAWL_ENABLED=false).
// Strictly off by default, requires an explicit host allowlist and SSRF guard
// (including IP-literal refusal), stays strictly same-origin, enforces hard
// page/depth/byte caps, performs GET-only reads without executing scripts or
// submitting forms, and files or closes `crawl:*` posture findings.

import { fileFinding } from '@panoptes/capabilities';
import { type Severity, fingerprint } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import {
  type FetchFn,
  type ResolveHost,
  SsrfRefusedError,
  assertSafeExternalUrl,
  safeFetch,
} from './net.js';
import { boundedAssetKey, sanitizeJsonObject } from './sanitize.js';

export const CRAWL_MAX_PAGES_CAP = 100;
export const CRAWL_MAX_DEPTH_CAP = 5;
export const CRAWL_MAX_PAGE_BYTES = 256 * 1024;
export const CRAWL_MAX_TOTAL_BYTES = 5 * 1024 * 1024;

export const CRAWL_RULES = [
  'missing_csp',
  'missing_security_headers',
  'server_error',
  'sensitive_exposure',
] as const;
export type CrawlRule = (typeof CRAWL_RULES)[number];

interface RuleMeta {
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
}

const RULE_META: Readonly<Record<CrawlRule, RuleMeta>> = {
  missing_csp: {
    severity: 'high',
    title: 'Crawled routes missing Content-Security-Policy header',
    description:
      'One or more HTML routes visited by the bounded crawler returned no Content-Security-Policy header.',
    remediation: 'Enforce a nonce- or hash-based Content-Security-Policy on all HTML responses.',
  },
  missing_security_headers: {
    severity: 'medium',
    title: 'Crawled routes missing baseline security headers',
    description:
      'One or more crawled routes omitted Strict-Transport-Security, X-Content-Type-Options or X-Frame-Options.',
    remediation: 'Configure baseline security headers on all routes served by the site.',
  },
  server_error: {
    severity: 'medium',
    title: 'Crawled routes returned 5xx server errors',
    description:
      'One or more same-origin routes returned a 5xx response during the read-only crawl.',
    remediation: 'Investigate the failing route handlers and error responses.',
  },
  sensitive_exposure: {
    severity: 'high',
    title: 'Crawled route exposed sensitive configuration or stack markers',
    description:
      'A crawled route response matched sensitive configuration or internal stack trace patterns.',
    remediation:
      'Block public access to configuration files and suppress internal stack traces from responses.',
  },
};

const SENSITIVE_PATTERNS: readonly { name: string; re: RegExp }[] = [
  {
    name: 'dotenv_markers',
    re: /^(?:POSTGRES_PASSWORD|DATABASE_URL|SUPABASE_SERVICE_ROLE_KEY|STRIPE_SECRET_KEY)=/m,
  },
  { name: 'pem_private_key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'stack_trace', re: /\bat\s+[A-Za-z0-9_$.<>]+\s+\([^)]+:\d+:\d+\)/ },
];

export interface CrawlPageReport {
  url: string;
  status: number;
  missing_csp: boolean;
  missing_headers: string[];
  sensitive_markers: string[];
}

export interface CrawlSummary {
  origin: string;
  pages_visited: number;
  bytes_read: number;
  refused_reason?: string;
  pages: CrawlPageReport[];
}

function extractSameOriginLinks(html: string, currentUrl: URL): string[] {
  const links: string[] = [];
  for (const match of html.matchAll(
    /<(?:a|link)\b[^>]{0,1000}\bhref\s*=\s*(?:"([^"]{1,500})"|'([^']{1,500})')/gi
  )) {
    const raw = (match[1] ?? match[2] ?? '').trim();
    const lower = raw.toLowerCase();
    if (
      raw === '' ||
      raw.startsWith('#') ||
      lower.startsWith('mailto:') ||
      lower.startsWith('javascript:') ||
      lower.startsWith('vbscript:') ||
      lower.startsWith('data:')
    ) {
      continue;
    }
    try {
      const resolved = new URL(raw, currentUrl);
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') continue;
      if (resolved.origin !== currentUrl.origin) continue;
      resolved.hash = '';
      links.push(resolved.toString());
    } catch {
      // Ignore invalid relative hrefs.
    }
  }
  return links;
}

/**
 * Runs a strictly bounded, same-origin, read-only GET crawl starting from `startUrl`.
 */
export async function runBoundedCrawl(
  startUrl: string,
  options: {
    allowlist: readonly string[];
    signal: AbortSignal;
    maxPages?: number;
    maxDepth?: number;
    maxPageBytes?: number;
    maxTotalBytes?: number;
    fetch?: FetchFn;
    resolve?: ResolveHost;
  }
): Promise<CrawlSummary> {
  const maxPages = Math.min(Math.max(options.maxPages ?? 20, 1), CRAWL_MAX_PAGES_CAP);
  const maxDepth = Math.min(Math.max(options.maxDepth ?? 2, 0), CRAWL_MAX_DEPTH_CAP);
  const maxPageBytes = Math.min(options.maxPageBytes ?? CRAWL_MAX_PAGE_BYTES, 1024 * 1024);
  const maxTotalBytes = Math.min(options.maxTotalBytes ?? CRAWL_MAX_TOTAL_BYTES, 10 * 1024 * 1024);

  let root: URL;
  try {
    root = await assertSafeExternalUrl(startUrl, options.allowlist, options.resolve);
  } catch (error) {
    return {
      origin: '',
      pages_visited: 0,
      bytes_read: 0,
      refused_reason:
        error instanceof SsrfRefusedError ? `${error.code}: ${error.message}` : 'invalid start URL',
      pages: [],
    };
  }
  root.hash = '';

  const queue: { url: string; depth: number }[] = [{ url: root.toString(), depth: 0 }];
  const seen = new Set<string>([root.toString()]);
  const pages: CrawlPageReport[] = [];
  let bytesRead = 0;

  while (queue.length > 0 && pages.length < maxPages && bytesRead < maxTotalBytes) {
    if (options.signal.aborted) throw new Error('the site crawl was stopped');
    const current = queue.shift()!;
    let res;
    try {
      res = await safeFetch(current.url, {
        allowlist: options.allowlist,
        method: 'GET',
        signal: options.signal,
        timeoutMs: 10_000,
        maxBytes: Math.min(maxPageBytes, maxTotalBytes - bytesRead),
        ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
        ...(options.resolve === undefined ? {} : { resolve: options.resolve }),
      });
    } catch (error) {
      if (error instanceof SsrfRefusedError) continue;
      if (options.signal.aborted) throw new Error('the site crawl was stopped', { cause: error });
      continue;
    }
    bytesRead += res.bytes;

    // Handle same-origin redirects explicitly without following blindly
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      if (loc && current.depth < maxDepth) {
        try {
          const next = new URL(loc, res.url);
          next.hash = '';
          if (next.origin === root.origin && !seen.has(next.toString())) {
            seen.add(next.toString());
            queue.push({ url: next.toString(), depth: current.depth + 1 });
          }
        } catch {
          // Ignore malformed redirect Location
        }
      }
      continue;
    }

    const contentType = res.headers.get('content-type')?.toLowerCase() ?? '';
    const isHtml = contentType.includes('text/html') || contentType === '';
    const missingCsp = isHtml && !res.headers.get('content-security-policy')?.trim();
    const missingHeaders: string[] = [];
    if (!res.headers.get('strict-transport-security'))
      missingHeaders.push('strict-transport-security');
    if (!res.headers.get('x-content-type-options')) missingHeaders.push('x-content-type-options');
    if (isHtml && !res.headers.get('x-frame-options')) missingHeaders.push('x-frame-options');

    const sensitiveMarkers: string[] = [];
    for (const p of SENSITIVE_PATTERNS) {
      if (p.re.test(res.text)) sensitiveMarkers.push(p.name);
    }

    pages.push({
      url: res.url.toString(),
      status: res.status,
      missing_csp: missingCsp,
      missing_headers: missingHeaders,
      sensitive_markers: sensitiveMarkers,
    });

    if (isHtml && current.depth < maxDepth) {
      for (const nextUrl of extractSameOriginLinks(res.text, res.url)) {
        if (!seen.has(nextUrl) && seen.size < maxPages * 4) {
          seen.add(nextUrl);
          queue.push({ url: nextUrl, depth: current.depth + 1 });
        }
      }
    }
  }

  return {
    origin: root.origin,
    pages_visited: pages.length,
    bytes_read: bytesRead,
    pages,
  };
}

const payloadSchema = z.object({
  start_url: z.string().min(1).max(2000).optional(),
  max_pages: z.int().min(1).max(CRAWL_MAX_PAGES_CAP).optional(),
  max_depth: z.int().min(0).max(CRAWL_MAX_DEPTH_CAP).optional(),
});

async function ensureSiteAsset(tx: TransactionSql, host: string, at: Date): Promise<string> {
  const key = boundedAssetKey('site', host);
  const safeName = cutText(host, 300);
  await tx`
    insert into assets (kind, key, name, first_seen_at, last_seen_at)
    values ('site', ${key}, ${safeName}, ${at}, ${at})
    on conflict (key) do update set last_seen_at = greatest(assets.last_seen_at, excluded.last_seen_at)
    where assets.retired_at is null`;
  return key;
}

export interface CrawlConfig {
  enabled: boolean;
  allowlist: readonly string[];
  fetch?: FetchFn;
  resolve?: ResolveHost;
  now?: () => Date;
}

export function crawlSite(config: CrawlConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    if (!config.enabled) {
      return { skipped: 1, reason: 'crawl engine is disabled' };
    }
    if (config.allowlist.length === 0) {
      return { skipped: 1, reason: 'no crawl hosts are allowlisted' };
    }
    const payload = readPayload(job.payload.text, payloadSchema);
    const urls: string[] = [];
    if (payload.start_url !== undefined) {
      urls.push(payload.start_url);
    } else {
      const baselines = await ctx.db<{ target_url: string }[]>`
        select target_url from hosted_baselines
        where enabled and provider = 'netlify_headers' and target_url is not null
        order by target_key limit 20`;
      for (const row of baselines) urls.push(row.target_url);
    }
    if (urls.length === 0) {
      return { sites_crawled: 0, pages_visited: 0, findings_created: 0, findings_closed: 0 };
    }

    const at = now();
    let sitesCrawled = 0;
    let sitesRefused = 0;
    let totalPages = 0;
    let findingsCreated = 0;
    let findingsClosed = 0;

    // Aggregate crawl outcomes per host so multiple baselines sharing a host never clobber
    // or prematurely close findings opened by another start URL on the same host.
    const byHost = new Map<
      string,
      { origin: string; pagesVisited: number; byRule: Map<CrawlRule, string[]> }
    >();

    for (const startUrl of urls) {
      const summary = await runBoundedCrawl(startUrl, {
        allowlist: config.allowlist,
        signal: ctx.signal,
        ...(payload.max_pages === undefined ? {} : { maxPages: payload.max_pages }),
        ...(payload.max_depth === undefined ? {} : { maxDepth: payload.max_depth }),
        ...(config.fetch === undefined ? {} : { fetch: config.fetch }),
        ...(config.resolve === undefined ? {} : { resolve: config.resolve }),
      });
      if (summary.refused_reason !== undefined) {
        sitesRefused += 1;
        continue;
      }
      sitesCrawled += 1;
      totalPages += summary.pages_visited;
      if (summary.pages_visited === 0) continue;

      const host = new URL(summary.origin).hostname;
      let hostAgg = byHost.get(host);
      if (hostAgg === undefined) {
        hostAgg = { origin: summary.origin, pagesVisited: 0, byRule: new Map() };
        byHost.set(host, hostAgg);
      }
      hostAgg.pagesVisited += summary.pages_visited;
      const add = (rule: CrawlRule, detail: string) => {
        const list = hostAgg.byRule.get(rule) ?? [];
        if (!list.includes(detail)) list.push(detail);
        hostAgg.byRule.set(rule, list);
      };
      for (const page of summary.pages) {
        if (page.missing_csp) add('missing_csp', page.url);
        if (page.missing_headers.length > 0) {
          add('missing_security_headers', `${page.url} (${page.missing_headers.join(', ')})`);
        }
        if (page.status >= 500) add('server_error', `${page.url} (HTTP ${page.status})`);
        if (page.sensitive_markers.length > 0) {
          add('sensitive_exposure', `${page.url} (${page.sensitive_markers.join(', ')})`);
        }
      }
    }

    for (const [host, hostAgg] of byHost) {
      await ctx.db.begin(async (tx) => {
        const assetKey = await ensureSiteAsset(tx, host, at);
        for (const rule of CRAWL_RULES) {
          const ruleId = `crawl:${rule}`;
          const hits = hostAgg.byRule.get(rule) ?? [];
          const meta = RULE_META[rule];
          if (hits.length > 0) {
            const filed = await fileFinding(tx, at, {
              source: 'posture',
              rule_id: ruleId,
              asset_key: assetKey,
              anchor: host,
              severity: meta.severity,
              title: cutText(`${meta.title} (${host})`, 500),
              description: meta.description,
              remediation: meta.remediation,
              location: { host: cutText(host, 255), pages: hits.length },
              evidence: sanitizeJsonObject({
                origin: hostAgg.origin,
                pages_visited: hostAgg.pagesVisited,
                matches: hits.slice(0, 50),
              }),
            });
            if (filed.filed.created) findingsCreated += 1;
          } else {
            const fp = fingerprint({ source: 'posture', ruleId, assetKey, anchor: host });
            const open = await tx<{ id: string }[]>`
              select id from findings where fingerprint = ${fp} and status in ('open', 'awaiting_promotion')`;
            for (const row of open) {
              if (
                await closeFinding(
                  tx,
                  row.id,
                  at,
                  `Closed as fixed by the scanner: crawl ${ruleId} found no issues on ${host}.`
                )
              ) {
                findingsClosed += 1;
              }
            }
          }
        }
      });
    }

    return {
      sites_crawled: sitesCrawled,
      sites_refused: sitesRefused,
      pages_visited: totalPages,
      findings_created: findingsCreated,
      findings_closed: findingsClosed,
    };
  };
}
