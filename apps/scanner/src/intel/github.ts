// GitHub's advisory database as a second source beside OSV, read through the REST API with the
// scanner's GitHub token (GET /advisories). Each advisory is converted into the OSV shape the
// scanner stores so the matcher evaluates package and range the same way as OSV.

import { z } from 'zod';
import {
  type Fetch,
  FEED_LIMITS,
  FEED_TIMEOUT_MS,
  type OsvRecord,
  readJsonWithin,
} from './feeds.js';
import type { MatchableEcosystem } from './range.js';

export const GITHUB_ECOSYSTEMS: Record<MatchableEcosystem, string> = {
  npm: 'npm',
  cargo: 'rust',
  pypi: 'pip',
  github_actions: 'actions',
};

const ECOSYSTEM_ORDER: readonly MatchableEcosystem[] = ['npm', 'cargo', 'pypi', 'github_actions'];

const OSV_BY_GITHUB: Record<string, string> = {
  npm: 'npm',
  rust: 'crates.io',
  pip: 'PyPI',
  actions: 'GitHub Actions',
};

export const GITHUB_ADVISORY_TYPES = ['reviewed', 'unreviewed'] as const;
export const GITHUB_REQUESTS_MAX = 60;
const PAGES_MAX = 10;
export const AFFECTS_CHARACTERS = 6_000;
const AFFECTS_MAX = 1_000;
export const GITHUB_API_VERSION = '2022-11-28';

export interface GithubSource {
  apiUrl: string;
  token: string;
}

const advisorySchema = z.object({
  ghsa_id: z.string().regex(/^GHSA-[a-z0-9-]{4,40}$/),
  cve_id: z.string().nullish(),
  type: z.string(),
  severity: z.string().nullish(),
  summary: z.string().nullish(),
  description: z.string().nullish(),
  identifiers: z.array(z.object({ type: z.string(), value: z.string() })).nullish(),
  published_at: z.string().nullish(),
  updated_at: z.string(),
  withdrawn_at: z.string().nullish(),
  vulnerabilities: z
    .array(
      z.object({
        package: z.object({ ecosystem: z.string(), name: z.string().nullish() }).nullish(),
        vulnerable_version_range: z.string().nullish(),
      })
    )
    .nullish(),
});
type GithubAdvisory = z.infer<typeof advisorySchema>;

export function rangeEvents(range: string): OsvEvent[] | undefined {
  const events: OsvEvent[] = [];
  let lower: string | undefined;
  for (const part of range.split(',')) {
    const comparator = /^\s*(>=|<=|<|=)\s*([^\s,]+)\s*$/.exec(part);
    if (comparator?.[1] === undefined || comparator[2] === undefined) return undefined;
    const [, operator, version] = comparator;
    if (operator === '>=') lower = version;
    else if (operator === '<') events.push({ fixed: version });
    else if (operator === '<=') events.push({ last_affected: version });
    else {
      lower = version;
      events.push({ last_affected: version });
    }
  }
  return [{ introduced: lower ?? '0' }, ...events];
}

type OsvEvent = { introduced: string } | { fixed: string } | { last_affected: string };

export function osvShape(advisory: GithubAdvisory): OsvRecord {
  const aliases = new Set<string>();
  if (advisory.cve_id !== null && advisory.cve_id !== undefined) aliases.add(advisory.cve_id);
  for (const identifier of advisory.identifiers ?? []) {
    if (identifier.value !== advisory.ghsa_id) aliases.add(identifier.value);
  }
  const severity = (advisory.severity ?? '').toUpperCase();
  return {
    id: advisory.ghsa_id,
    modified: advisory.updated_at,
    published: advisory.published_at ?? null,
    withdrawn: advisory.withdrawn_at ?? null,
    aliases: [...aliases],
    summary: advisory.summary ?? null,
    details: advisory.description ?? null,
    database_specific: severity === '' || severity === 'UNKNOWN' ? {} : { severity },
    affected: (advisory.vulnerabilities ?? []).flatMap((vulnerability) => {
      const pkg = vulnerability.package;
      const ecosystem =
        pkg === null || pkg === undefined ? undefined : OSV_BY_GITHUB[pkg.ecosystem];
      if (ecosystem === undefined || pkg?.name === null || pkg?.name === undefined) return [];
      const range = vulnerability.vulnerable_version_range ?? '';
      const events = rangeEvents(range);
      return [
        {
          package: { ecosystem, name: pkg.name },
          ranges:
            events === undefined
              ? [{ type: 'GITHUB_RANGE', events: [] }]
              : [{ type: 'ECOSYSTEM', events }],
          versions: null,
        },
      ];
    }),
  };
}

function nextPage(link: string | null, apiUrl: string): string | undefined {
  for (const part of (link ?? '').split(',')) {
    const match = /<([^>]+)>;\s*rel="next"/.exec(part);
    if (match?.[1] !== undefined && match[1].startsWith(`${apiUrl}/`)) return match[1];
  }
  return undefined;
}

export interface GithubResult {
  records: OsvRecord[];
  requests: number;
  failed: number;
  truncated: number;
}

export async function githubAdvisories(
  fetcher: Fetch,
  source: GithubSource,
  queries: readonly { ecosystem: MatchableEcosystem; name: string; version: string }[],
  signal: AbortSignal
): Promise<GithubResult> {
  const apiUrl = source.apiUrl.replace(/\/+$/, '');
  const result: GithubResult = { records: [], requests: 0, failed: 0, truncated: 0 };
  const seen = new Set<string>();
  const batches: { ecosystem: string; affects: string[] }[] = [];
  for (const ecosystem of ECOSYSTEM_ORDER) {
    const wanted = [
      ...new Set(
        queries
          .filter((query) => query.ecosystem === ecosystem)
          .map((query) => `${query.name}@${query.version}`)
      ),
    ].sort();
    let batch: string[] = [];
    let length = 0;
    for (const spec of wanted) {
      const encoded = encodeURIComponent(spec).length + 3;
      if (
        batch.length > 0 &&
        (batch.length >= AFFECTS_MAX || length + encoded > AFFECTS_CHARACTERS)
      ) {
        batches.push({ ecosystem: GITHUB_ECOSYSTEMS[ecosystem], affects: batch });
        batch = [];
        length = 0;
      }
      batch.push(spec);
      length += encoded;
    }
    if (batch.length > 0) batches.push({ ecosystem: GITHUB_ECOSYSTEMS[ecosystem], affects: batch });
  }
  for (const batch of batches) {
    for (const type of GITHUB_ADVISORY_TYPES) {
      const query = new URLSearchParams({
        ecosystem: batch.ecosystem,
        type,
        affects: batch.affects.join(','),
        per_page: '100',
      });
      let url: string | undefined = `${apiUrl}/advisories?${query.toString()}`;
      for (let page = 0; url !== undefined && page < PAGES_MAX; page += 1) {
        if (result.requests >= GITHUB_REQUESTS_MAX) {
          result.truncated = 1;
          return result;
        }
        result.requests += 1;
        let response: Response;
        try {
          response = await fetcher(url, {
            headers: {
              Accept: 'application/vnd.github+json',
              Authorization: `Bearer ${source.token}`,
              'X-GitHub-Api-Version': GITHUB_API_VERSION,
              'User-Agent': 'panoptes',
            },
            signal: AbortSignal.any([signal, AbortSignal.timeout(FEED_TIMEOUT_MS)]),
            redirect: 'manual',
          });
        } catch (error) {
          if (signal.aborted) throw error;
          result.failed = 1;
          break;
        }
        if (response.status !== 200) {
          await response.body?.cancel().catch(() => undefined);
          result.failed = 1;
          break;
        }
        let parsed: z.ZodSafeParseResult<unknown[]>;
        try {
          parsed = z
            .array(z.unknown())
            .safeParse(await readJsonWithin(response, FEED_LIMITS.osvBatch, 'GitHub advisories'));
        } catch {
          result.failed = 1;
          break;
        }
        if (!parsed.success) {
          result.failed = 1;
          break;
        }
        for (const raw of parsed.data) {
          const advisory = advisorySchema.safeParse(raw);
          if (!advisory.success || seen.has(advisory.data.ghsa_id)) continue;
          seen.add(advisory.data.ghsa_id);
          result.records.push(osvShape(advisory.data));
        }
        url = nextPage(response.headers.get('link'), apiUrl);
      }
    }
  }
  return result;
}
