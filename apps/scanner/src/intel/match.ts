// The `intel.match` job: matches one repository's inventory (every watched branch) against OSV
// (and GitHub's advisory database when a token is configured), refines severity by KEV/EPSS/public
// exploits and prod/dev shipping scope, handles pnpm overrides/patches and awaiting_promotion, and
// files, updates and closes `intel` findings through fileFinding, setStatus and closeFinding.

import path from 'node:path';
import { fileFinding, repoNameSchema, repositoryAsset, setStatus } from '@panoptes/capabilities';
import { DEPENDENCY_SCOPES, type IntelMatchState, SEVERITIES, type Severity } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import semver from 'semver';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { fileEolFindings } from './eol.js';
import {
  type Fetch,
  type FeedUrls,
  type OsvQuery,
  type OsvRecord,
  CVE_PATTERN,
  osvQueryBatch,
  osvRecord,
} from './feeds.js';
import { githubAdvisories } from './github.js';
import {
  type Affected,
  type ExtendedEcosystem,
  type MatchableEcosystem,
  type OsvPackageTarget,
  type Verdict,
  OSV_ECOSYSTEMS,
  affectedSchema,
  fixedVersions,
  isExtendedEcosystem,
  isMatchableEcosystem,
  normalisedName,
  osvTargetFor,
  verdict,
} from './range.js';
import { lowestFix, refinedSeverity, shipping } from './refine.js';

const MATCHABLE_BY_OSV: ReadonlyMap<string, MatchableEcosystem> = new Map(
  Object.entries(OSV_ECOSYSTEMS).flatMap(([id, osv]) =>
    isMatchableEcosystem(id) ? [[osv, id] as const] : []
  )
);

export interface MatchGithubConfig {
  apiUrl: string;
  /** Either a literal token (tests) or a per-job token reader (production scanner). */
  token: string | (() => Promise<string | undefined>);
}

export interface MatchConfig {
  feeds: FeedUrls;
  /** GitHub's advisory database, asked as a second source when a token is available. */
  github?: MatchGithubConfig;
  /** Optional chain recomputation hook (provided when the attack-path graph engine is present). */
  recomputeChains?: (db: Sql, repoName: string, now: Date) => Promise<number>;
  fetch?: Fetch;
  now?: () => Date;
}

const FETCH_CONCURRENCY = 8;
export const EPSS_RAISE = 0.1;
const IDENTIFIER = /^[A-Za-z0-9:_.-]{1,200}$/;
const NUL = String.fromCharCode(0);

const payloadSchema = z.object({ repo: repoNameSchema });

const repoRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
  sync_state: z.record(z.string(), z.unknown()),
  not_shipped_roots: z.array(z.string()),
});

const inventoryRowSchema = z.object({
  branch: z.string(),
  commit_sha: z.string(),
  scope: z.enum(DEPENDENCY_SCOPES),
  ecosystem: z.string(),
  kind: z.string(),
  package: z.string(),
  version: z.string(),
  source_path: z.string(),
  attrs: z.record(z.string(), z.unknown()),
});
type InventoryRow = z.infer<typeof inventoryRowSchema>;

function jsonSafe(text: string): boolean {
  return !text.includes(NUL) && text.isWellFormed();
}

const GHSA_SEVERITY: Record<string, Severity> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MODERATE: 'medium',
  MEDIUM: 'medium',
  LOW: 'low',
};

function baseSeverity(record: OsvRecord): Severity | null {
  const rated = record.database_specific?.severity;
  if (typeof rated === 'string') {
    const mapped = GHSA_SEVERITY[rated.toUpperCase()];
    if (mapped !== undefined) return mapped;
  }
  const ids = [record.id, ...(record.aliases ?? [])];
  return ids.some((id) => id.startsWith('MAL-')) ? 'critical' : null;
}

function eventOf(
  raw: Record<string, unknown>
): Affected['ranges'][number]['events'][number] | undefined {
  for (const key of ['introduced', 'fixed', 'last_affected', 'limit'] as const) {
    const value = raw[key];
    if (typeof value === 'string' && value.length <= 200 && jsonSafe(value)) {
      if (key === 'introduced') return { introduced: value };
      if (key === 'fixed') return { fixed: value };
      if (key === 'last_affected') return { last_affected: value };
      return { limit: value };
    }
  }
  return undefined;
}

const OSV_NAMES: ReadonlySet<string> = new Set([...Object.values(OSV_ECOSYSTEMS), 'JSR', 'Deno']);
const OS_ECOSYSTEM = /^(?:Debian|Ubuntu|Alpine):[A-Za-z0-9.:]{1,40}$/;

function affectedOf(record: OsvRecord): Affected[] {
  const kept: Affected[] = [];
  for (const entry of record.affected ?? []) {
    const pkg = entry.package;
    if (pkg === null || pkg === undefined) continue;
    if (!OSV_NAMES.has(pkg.ecosystem) && !OS_ECOSYSTEM.test(pkg.ecosystem)) continue;
    if (!jsonSafe(pkg.name) || pkg.name.length > 500) continue;
    kept.push({
      ecosystem: pkg.ecosystem,
      package: pkg.name,
      ranges: (entry.ranges ?? [])
        .filter((range) => ['SEMVER', 'ECOSYSTEM', 'GIT', 'GITHUB_RANGE'].includes(range.type))
        .slice(0, 100)
        .map((range) => ({
          type: range.type,
          events: (range.events ?? [])
            .map(eventOf)
            .filter((event) => event !== undefined)
            .slice(0, 200),
        })),
      versions: (entry.versions ?? [])
        .filter((found) => found.length <= 200 && jsonSafe(found))
        .slice(0, 5_000),
    });
  }
  return kept.slice(0, 200);
}

function timeOrNull(text: string | null | undefined): Date | null {
  if (text === null || text === undefined) return null;
  const time = new Date(text);
  return Number.isNaN(time.getTime()) ? null : time;
}

async function storeAdvisory(
  db: Sql | TransactionSql,
  record: OsvRecord,
  source: 'osv' | 'github' = 'osv'
): Promise<void> {
  const aliases = (record.aliases ?? []).filter((alias) => IDENTIFIER.test(alias)).slice(0, 50);
  const affected = affectedOf(record);
  const usable = affected.some(
    (entry) => entry.versions.length > 0 || entry.ranges.some((range) => range.type !== 'GIT')
  );
  const reviewState =
    record.withdrawn !== null && record.withdrawn !== undefined
      ? 'ignored'
      : usable
        ? 'matched'
        : 'needs_range';
  const summary = record.summary ?? '';
  const details = record.details ?? '';
  await db`
    insert into intel_items (key, identifiers, title, summary, affected, severity, sources,
                             review_state, published_at, modified_at)
    values (${record.id}, ${db.json([record.id, ...aliases])}::jsonb,
            ${cutText(summary === '' ? record.id : summary, 500)},
            ${details === '' ? null : cutText(details, 20_000)}, ${db.json(affected)}::jsonb,
            ${baseSeverity(record)}, ${db.json([source])}::jsonb, ${reviewState},
            ${timeOrNull(record.published)}, ${timeOrNull(record.modified)})
    on conflict (key) do update set
      sources = (select coalesce(jsonb_agg(distinct value), '[]'::jsonb)
                 from jsonb_array_elements(intel_items.sources || excluded.sources)),
      identifiers = excluded.identifiers,
      title = excluded.title,
      summary = excluded.summary,
      affected = excluded.affected,
      severity = excluded.severity,
      review_state = excluded.review_state,
      published_at = excluded.published_at,
      modified_at = excluded.modified_at`;
}

const storedSchema = z.object({
  id: z.guid(),
  key: z.string(),
  identifiers: z.array(z.unknown()),
  title: z.string(),
  summary: z.string().nullable(),
  affected: z.array(z.unknown()),
  severity: z.enum(SEVERITIES).nullable(),
  review_state: z.string(),
  modified_at: z.date().nullable(),
});

interface Advisory {
  id: string;
  key: string;
  aliases: string[];
  title: string;
  summary: string | null;
  affected: Affected[];
  severity: Severity | null;
  withdrawn: boolean;
}

function advisoryOf(row: unknown): Advisory {
  const stored = storedSchema.parse(row);
  return {
    id: stored.id,
    key: stored.key,
    aliases: stored.identifiers.filter((value): value is string => typeof value === 'string'),
    title: stored.title,
    summary: stored.summary,
    affected: stored.affected.flatMap((entry) => {
      const parsed = affectedSchema.safeParse(entry);
      return parsed.success ? [parsed.data] : [];
    }),
    severity: stored.severity,
    withdrawn: stored.review_state === 'ignored',
  };
}

function canonicalIds(advisories: ReadonlyMap<string, Advisory>): Map<string, string> {
  const parent = new Map<string, string>();
  const find = (id: string): string => {
    let root = id;
    while (parent.get(root) !== undefined && parent.get(root) !== root)
      root = parent.get(root) ?? root;
    parent.set(id, root);
    return root;
  };
  const join = (a: string, b: string): void => {
    const ra = find(a);
    const rb = find(b);
    if (ra === rb) return;
    if (ra < rb) parent.set(rb, ra);
    else parent.set(ra, rb);
  };
  for (const id of advisories.keys()) parent.set(id, id);
  for (const advisory of advisories.values()) {
    for (const alias of advisory.aliases) {
      if (advisories.has(alias)) join(advisory.key, alias);
    }
  }
  const canonical = new Map<string, string>();
  for (const id of advisories.keys()) canonical.set(id, find(id));
  return canonical;
}

export function suppression(
  dependency: InventoryRow,
  affected: readonly Affected[],
  rows: readonly InventoryRow[]
): string | undefined {
  if (dependency.ecosystem !== 'npm') return undefined;
  const dir = path.posix.dirname(dependency.source_path);
  const beside = rows.filter(
    (row) =>
      row.branch === dependency.branch &&
      row.package === dependency.package &&
      path.posix.dirname(row.source_path) === dir
  );
  for (const patch of beside.filter((row) => row.kind === 'patch')) {
    if (patch.version !== dependency.version && patch.version !== '*') continue;
    const file = typeof patch.attrs.patch_file === 'string' ? patch.attrs.patch_file : 'a patch';
    return `patched by ${file} (pnpm patchedDependencies in ${patch.source_path}); check that the patch addresses this advisory`;
  }
  for (const override of beside.filter((row) => row.kind === 'override')) {
    if (typeof override.attrs.parent === 'string') continue;
    const selector = typeof override.attrs.selector === 'string' ? override.attrs.selector : '';
    if (selector !== '') {
      if (semver.validRange(selector) === null) continue;
      if (!semver.satisfies(dependency.version, selector, { includePrerelease: true })) continue;
    }
    const target = override.version;
    const lowest =
      semver.valid(target) ??
      (semver.validRange(target) === null ? null : (semver.minVersion(target)?.version ?? null));
    if (lowest === null) continue;
    if (verdict(affected, 'npm', dependency.package, lowest) !== 'unaffected') continue;
    return `overridden to ${target} by pnpm overrides in ${override.source_path}${selector === '' ? '' : ` for ${selector}`}; this advisory does not affect ${lowest}`;
  }
  return undefined;
}

function raise(severity: Severity): Severity {
  const index = SEVERITIES.indexOf(severity);
  return SEVERITIES[Math.min(index + 1, SEVERITIES.length - 1)] ?? severity;
}

export function prioritised(
  base: Severity | null,
  kev: boolean,
  epss: number | null,
  exploit = false
): Severity {
  if (kev) return 'critical';
  const severity = base ?? 'medium';
  return (epss !== null && epss >= EPSS_RAISE) || exploit ? raise(severity) : severity;
}

export function exploitSourcesOf(
  cves: readonly string[],
  signals: ReadonlyMap<string, { kev: boolean; exploit_sources: readonly string[] }>
): string[] {
  let kev = false;
  const held = new Set<string>();
  for (const cve of cves) {
    const signal = signals.get(cve);
    if (signal === undefined) continue;
    if (signal.kev) kev = true;
    for (const source of signal.exploit_sources) held.add(source);
  }
  return [...(kev ? ['cisa_kev'] : []), ...[...held].sort()];
}

export interface VersionQuery {
  ecosystem: ExtendedEcosystem;
  name: string;
  version: string;
}

export interface MatchedAdvisory {
  key: string;
  title: string;
  summary: string | null;
  aliases: string[];
  severity: Severity;
  kev: boolean;
  exploitSources: string[];
  fixed: string[];
  rangeChecked: boolean;
}

export async function matchVersions(
  db: Sql,
  fetcher: Fetch,
  osvBase: string,
  queries: readonly VersionQuery[],
  signal: AbortSignal
): Promise<MatchedAdvisory[][]> {
  const asked: OsvQuery[] = [];
  const askedToQuery: number[] = [];
  const queryToAsked: (number | null)[] = queries.map((query, queryIndex) => {
    const target = osvTargetFor(query.ecosystem, query.name, query.version);
    if (target === undefined) return null;
    const askedIndex = asked.length;
    asked.push({
      ecosystem: target.osvEcosystem,
      name: target.name,
      version: target.version,
    });
    askedToQuery[askedIndex] = queryIndex;
    return askedIndex;
  });
  if (asked.length === 0) return queries.map(() => []);
  const done = await matchOsvQueries(db, fetcher, osvBase, asked, signal, (affected, index) => {
    const queryIndex = askedToQuery[index];
    const query = queryIndex === undefined ? undefined : queries[queryIndex];
    if (query === undefined) return { verdict: 'unaffected', fixed: [] };
    return {
      verdict: verdict(affected, query.ecosystem, query.name, query.version),
      fixed: fixedVersions(affected, query.ecosystem, query.name),
    };
  });
  return queryToAsked.map((askedIndex) =>
    askedIndex === null ? [] : (done.matched[askedIndex] ?? [])
  );
}

export async function matchOsvQueries(
  db: Sql,
  fetcher: Fetch,
  osvBase: string,
  asked: readonly OsvQuery[],
  signal: AbortSignal,
  judge: (affected: readonly Affected[], index: number) => { verdict: Verdict; fixed: string[] },
  maxRecords = Number.POSITIVE_INFINITY
): Promise<{ matched: MatchedAdvisory[][]; recordsFetched: number; recordsLeft: number }> {
  const hits = await osvQueryBatch(fetcher, osvBase, asked, signal, { requests: 0 });
  const ids = [...new Set(hits.flat().map((hit) => hit.id))].filter((id) => IDENTIFIER.test(id));
  if (ids.length === 0) return { matched: asked.map(() => []), recordsFetched: 0, recordsLeft: 0 };
  const stored = new Set(
    (await db<{ key: string }[]>`select key from intel_items where key = any(${ids}::text[])`).map(
      (row) => row.key
    )
  );
  const missing = ids.filter((key) => !stored.has(key));
  let recordsFetched = 0;
  for (const id of missing.slice(0, maxRecords)) {
    const record = await osvRecord(fetcher, osvBase, id, signal);
    recordsFetched += 1;
    if (record !== undefined) await storeAdvisory(db, record);
  }
  const recordsLeft = Math.max(0, missing.length - recordsFetched);
  const advisories = new Map(
    (
      await db`
        select id, key, identifiers, title, summary, affected, severity, review_state, modified_at
        from intel_items where key = any(${ids}::text[])`
    ).map((row) => {
      const advisory = advisoryOf(row);
      return [advisory.key, advisory];
    })
  );
  const cves = [...advisories.values()].flatMap((a) =>
    a.aliases.filter((x) => CVE_PATTERN.test(x))
  );
  const signals = new Map(
    (cves.length === 0
      ? []
      : await db`
          select cve, kev, epss, exploit_sources from intel_signals
          where cve = any(${cves}::text[])`
    ).map((row) => {
      const parsed = signalSchema.parse(row);
      return [parsed.cve, parsed];
    })
  );
  const matched = asked.map((_query, index) => {
    const found: MatchedAdvisory[] = [];
    for (const hit of hits[index] ?? []) {
      const advisory = advisories.get(hit.id);
      if (advisory === undefined || advisory.withdrawn) continue;
      const judged = judge(advisory.affected, index);
      const decided = judged.verdict;
      if (decided === 'unaffected') continue;
      const groupCves = advisory.aliases.filter((alias) => CVE_PATTERN.test(alias));
      const kev = groupCves.some((cve) => signals.get(cve)?.kev === true);
      const exploitSources = exploitSourcesOf(groupCves, signals);
      const scores = groupCves
        .map((cve) => signals.get(cve)?.epss)
        .filter((score) => typeof score === 'number');
      const base =
        advisory.severity ??
        ([advisory.key, ...advisory.aliases].some((id) => id.startsWith('MAL-'))
          ? 'critical'
          : null);
      found.push({
        key: advisory.key,
        title: advisory.title,
        summary: advisory.summary,
        aliases: advisory.aliases,
        severity: prioritised(
          base,
          kev,
          scores.length === 0 ? null : Math.max(...scores),
          exploitSources.length > 0
        ),
        kev,
        exploitSources,
        fixed: judged.fixed,
        rangeChecked: decided === 'affected',
      });
    }
    return found;
  });
  return { matched, recordsFetched, recordsLeft };
}

interface BranchHits {
  versions: Set<string>;
  active: Set<string>;
  files: Set<string>;
  reasons: Set<string>;
  activeRows: InventoryRow[];
}

interface Group {
  canonical: string;
  ecosystem: ExtendedEcosystem;
  package: string;
  members: Set<string>;
  branches: Map<string, BranchHits>;
  unverified: boolean;
}

const existingSchema = z.object({
  id: z.guid(),
  intel_item_id: z.guid(),
  ecosystem: z.string(),
  package: z.string(),
  state: z.string(),
  finding_id: z.guid().nullable(),
  sources: z.array(z.string()).default([]),
});

const signalSchema = z.object({
  cve: z.string(),
  kev: z.boolean(),
  epss: z.number().nullable(),
  exploit_sources: z.array(z.string()),
});

const CLOSE_COMMENT_GONE =
  'Closed as fixed by the platform: no affected version is left in the inventory of any watched branch.';

export function intelMatch(config: MatchConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  const fetcher = config.fetch ?? fetch;
  return async (job, ctx) => {
    const { repo: name } = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`
      select id, name, branches, enabled, sync_state, not_shipped_roots from repos
      where name = ${name}`;
    if (found[0] === undefined) return { skipped: 1 };
    const repo = repoRowSchema.parse(found[0]);
    if (!repo.enabled) return { skipped: 1 };

    const rows = (
      await ctx.db`
        select branch, commit_sha, scope, ecosystem, kind, package, version, source_path, attrs
        from inventory_items
        where repo_id = ${repo.id} and branch = any(${repo.branches}::text[])`
    ).map((row) => inventoryRowSchema.parse(row));

    // 1. Queries: one per distinct comparable (ecosystem, name, version), including npm-backed jsr/deno.
    const queries: OsvQuery[] = [];
    const queryIndex = new Map<string, number>();
    const asked: {
      row: InventoryRow;
      ecosystem: ExtendedEcosystem;
      target: OsvPackageTarget;
      query: number;
    }[] = [];
    let notMatchable = 0;
    for (const row of rows) {
      if (row.kind !== 'dependency' && row.kind !== 'action') continue;
      if (!isExtendedEcosystem(row.ecosystem)) continue;
      const ecosystem = row.ecosystem;
      const target = osvTargetFor(ecosystem, row.package, row.version);
      if (target === undefined) {
        notMatchable += 1;
        continue;
      }
      const query: OsvQuery = {
        ecosystem: target.osvEcosystem,
        name: target.name,
        version: target.version,
      };
      const key = JSON.stringify([query.ecosystem, query.name, query.version]);
      let index = queryIndex.get(key);
      if (index === undefined) {
        index = queries.length;
        queries.push(query);
        queryIndex.set(key, index);
      }
      asked.push({ row, ecosystem, target, query: index });
    }

    const counter = { requests: 0 };
    const hits = await osvQueryBatch(fetcher, config.feeds.osv, queries, ctx.signal, counter);
    await ctx.heartbeat();

    const newest = new Map<string, Date>();
    for (const list of hits) {
      for (const hit of list) {
        if (!IDENTIFIER.test(hit.id)) continue;
        const modified = timeOrNull(hit.modified) ?? new Date(0);
        const seen = newest.get(hit.id);
        if (seen === undefined || modified > seen) newest.set(hit.id, modified);
      }
    }
    const ids = [...newest.keys()];
    const storedRows =
      ids.length === 0
        ? []
        : await ctx.db`
            select id, key, identifiers, title, summary, affected, severity, review_state, modified_at
            from intel_items where key = any(${ids}::text[])`;
    const modifiedAt = new Map(
      storedRows.map((row) => {
        const stored = storedSchema.parse(row);
        return [stored.key, stored.modified_at];
      })
    );
    const stale = ids.filter((id) => {
      const at = modifiedAt.get(id);
      const wanted = newest.get(id);
      return at === undefined || at === null || (wanted !== undefined && wanted > at);
    });
    let fetched = 0;
    for (let start = 0; start < stale.length; start += FETCH_CONCURRENCY) {
      const records = await Promise.all(
        stale
          .slice(start, start + FETCH_CONCURRENCY)
          .map((id) => osvRecord(fetcher, config.feeds.osv, id, ctx.signal))
      );
      counter.requests += records.length;
      for (const record of records) {
        if (record === undefined) continue;
        await storeAdvisory(ctx.db, record);
        fetched += 1;
      }
      await ctx.heartbeat();
    }
    const advisoryRows =
      ids.length === 0
        ? []
        : await ctx.db`
            select id, key, identifiers, title, summary, affected, severity, review_state, modified_at
            from intel_items where key = any(${ids}::text[])`;
    const advisories = new Map(
      advisoryRows.map((row) => {
        const advisory = advisoryOf(row);
        return [advisory.key, advisory];
      })
    );

    // 1b. GitHub advisory database as second source when a token is available.
    const github = {
      github_requests: 0,
      github_advisories: 0,
      github_failed: 0,
      github_skipped: 0,
    };
    const githubToken =
      config.github === undefined
        ? undefined
        : typeof config.github.token === 'string'
          ? config.github.token
          : await config.github.token();
    if (config.github === undefined || githubToken === undefined) {
      github.github_skipped = 1;
    } else if (queries.length > 0) {
      const known = new Set<string>();
      for (const advisory of advisories.values()) {
        known.add(advisory.key);
        for (const alias of advisory.aliases) known.add(alias);
      }
      const answer = await githubAdvisories(
        fetcher,
        { apiUrl: config.github.apiUrl, token: githubToken },
        asked.map(({ target }) => ({
          ecosystem: target.ecosystem,
          name: target.name,
          version: target.version,
        })),
        ctx.signal
      );
      await ctx.heartbeat();
      github.github_requests = answer.requests;
      github.github_failed = answer.failed === 1 || answer.truncated === 1 ? 1 : 0;
      const added: string[] = [];
      for (const record of answer.records) {
        if (known.has(record.id) || (record.aliases ?? []).some((alias) => known.has(alias))) {
          continue;
        }
        const stored = await ctx.db<{ modified_at: Date | null }[]>`
          select modified_at from intel_items where key = ${record.id}`;
        const at = timeOrNull(record.modified);
        const storedAt = stored[0]?.modified_at ?? null;
        if (stored[0] === undefined || storedAt === null || (at !== null && at > storedAt)) {
          await storeAdvisory(ctx.db, record, 'github');
        }
        added.push(record.id);
        for (const entry of record.affected ?? []) {
          const pkg = entry.package;
          if (pkg === null || pkg === undefined) continue;
          queries.forEach((query, index) => {
            const ecosystem = MATCHABLE_BY_OSV.get(query.ecosystem);
            if (
              ecosystem !== undefined &&
              query.ecosystem === pkg.ecosystem &&
              normalisedName(ecosystem, query.name) === normalisedName(ecosystem, pkg.name)
            ) {
              hits[index]?.push({ id: record.id, modified: record.modified });
            }
          });
        }
      }
      github.github_advisories = added.length;
      if (added.length > 0) {
        const githubRows = await ctx.db`
          select id, key, identifiers, title, summary, affected, severity, review_state, modified_at
          from intel_items where key = any(${added}::text[])`;
        for (const row of githubRows) {
          const advisory = advisoryOf(row);
          advisories.set(advisory.key, advisory);
        }
      }
    }
    const canonical = canonicalIds(advisories);

    // 2-4. Decide each asked version against each advisory and group by canonical id.
    const groups = new Map<string, Group>();
    for (const { row, ecosystem, query } of asked) {
      for (const hit of hits[query] ?? []) {
        const advisory = advisories.get(hit.id);
        if (advisory === undefined || advisory.withdrawn) continue;
        const decided = verdict(advisory.affected, ecosystem, row.package, row.version);
        if (decided === 'unaffected') continue;
        const root = canonical.get(advisory.key) ?? advisory.key;
        const packageKey = normalisedName(ecosystem, row.package);
        const groupKey = JSON.stringify([root, ecosystem, packageKey]);
        let group = groups.get(groupKey);
        if (group === undefined) {
          group = {
            canonical: root,
            ecosystem,
            package: row.package,
            members: new Set(),
            branches: new Map(),
            unverified: false,
          };
          groups.set(groupKey, group);
        }
        group.members.add(advisory.key);
        if (decided === 'unknown') group.unverified = true;
        let hitsOnBranch = group.branches.get(row.branch);
        if (hitsOnBranch === undefined) {
          hitsOnBranch = {
            versions: new Set(),
            active: new Set(),
            files: new Set(),
            reasons: new Set(),
            activeRows: [],
          };
          group.branches.set(row.branch, hitsOnBranch);
        }
        hitsOnBranch.versions.add(row.version);
        hitsOnBranch.files.add(row.source_path);
        const reason = suppression(row, advisory.affected, rows);
        if (reason === undefined) {
          hitsOnBranch.active.add(row.version);
          if (!hitsOnBranch.activeRows.includes(row)) hitsOnBranch.activeRows.push(row);
        } else {
          hitsOnBranch.reasons.add(reason);
        }
      }
    }

    const cves = new Set<string>();
    for (const group of groups.values()) {
      for (const member of group.members) {
        for (const alias of advisories.get(member)?.aliases ?? []) {
          if (CVE_PATTERN.test(alias)) cves.add(alias);
        }
      }
    }
    const signals = new Map(
      (cves.size === 0
        ? []
        : await ctx.db`
            select cve, kev, epss, exploit_sources from intel_signals
            where cve = any(${[...cves]}::text[])`
      ).map((row) => {
        const signal = signalSchema.parse(row);
        return [signal.cve, signal];
      })
    );

    const syncedComplete = (branch: string): boolean => {
      const state = z.object({ complete: z.boolean() }).safeParse(repo.sync_state[branch]);
      return state.success && state.data.complete;
    };
    const everyBranchComplete = repo.branches.every(syncedComplete);
    const stagingComplete = repo.branches.includes('staging') && syncedComplete('staging');
    const verifiedCommits: Record<string, string> = {};
    for (const branch of repo.branches) {
      const commit =
        rows.find((row) => row.branch === branch)?.commit_sha ??
        z.object({ commit: z.string() }).safeParse(repo.sync_state[branch]).data?.commit;
      if (commit !== undefined) verifiedCommits[branch] = commit;
    }

    // 5-6. Write matches and findings in one transaction.
    const at = now();
    const counts = {
      matches_open: 0,
      matches_awaiting_promotion: 0,
      matches_suppressed: 0,
      matches_gone: 0,
      findings_created: 0,
      findings_closed: 0,
      findings_lowered: 0,
    };
    const assetKey = `repo:${repo.name}`;
    const written = await ctx.db.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:intel.match:${repo.id}`}::text, 0))`;
      const live = await tx`select id from repos where id = ${repo.id} for share`;
      if (live[0] === undefined) return false;
      await repositoryAsset(tx, repo.name, at);
      const existing = (
        await tx`
          select m.id, m.intel_item_id, m.ecosystem, m.package, m.state, m.finding_id,
                 coalesce(ii.sources, '[]'::jsonb) as sources
          from intel_matches m
          left join intel_items ii on ii.id = m.intel_item_id
          where m.repo_id = ${repo.id}`
      ).map((row) => existingSchema.parse(row));
      const kept = new Set<string>();

      for (const group of groups.values()) {
        const advisory = advisories.get(group.canonical);
        if (advisory === undefined) continue;
        const activeBranches = [...group.branches]
          .filter(([, hitsOnBranch]) => hitsOnBranch.active.size > 0)
          .map(([branch]) => branch)
          .sort();
        const reasons = new Set<string>();
        for (const hitsOnBranch of group.branches.values()) {
          for (const reason of hitsOnBranch.reasons) reasons.add(reason);
        }
        const state: IntelMatchState =
          activeBranches.length === 0
            ? 'suppressed'
            : activeBranches.includes('main') &&
                !activeBranches.includes('staging') &&
                stagingComplete
              ? 'awaiting_promotion'
              : 'open';
        const versions = Object.fromEntries(
          [...group.branches].map(([branch, hitsOnBranch]) => [
            branch,
            [...hitsOnBranch.versions].sort().slice(0, 50),
          ])
        );
        const files = [...new Set([...group.branches.values()].flatMap((h) => [...h.files]))]
          .sort()
          .slice(0, 20);
        const previous = existing.find(
          (match) =>
            match.intel_item_id === advisory.id &&
            match.ecosystem === group.ecosystem &&
            match.package === group.package
        );
        if (previous !== undefined) kept.add(previous.id);

        let findingId: string | null = previous?.finding_id ?? null;
        if (state === 'suppressed') {
          counts.matches_suppressed += 1;
          if (findingId !== null && everyBranchComplete) {
            const comment = `Closed as fixed by the platform: suppressed (${[...reasons].join('; ')}).`;
            if (
              await closeFinding(tx, findingId, at, comment, {
                includeTriaged: true,
                closureEvidence: {
                  engine: 'intel',
                  branches_verified: [...repo.branches].sort(),
                  commits: verifiedCommits,
                  job_id: job.id,
                  verified_at: at.toISOString(),
                  mode: 'auto_all_watched_branches',
                },
              })
            ) {
              counts.findings_closed += 1;
            }
          }
        } else {
          if (state === 'open') counts.matches_open += 1;
          else counts.matches_awaiting_promotion += 1;
          const aliases = new Set<string>();
          for (const member of group.members) {
            for (const alias of advisories.get(member)?.aliases ?? []) aliases.add(alias);
          }
          const groupCves = [...aliases].filter((alias) => CVE_PATTERN.test(alias));
          const kev = groupCves.some((cve) => signals.get(cve)?.kev === true);
          const exploitSources = exploitSourcesOf(groupCves, signals);
          const scores = groupCves
            .map((cve) => signals.get(cve)?.epss)
            .filter((score) => typeof score === 'number');
          const epss = scores.length === 0 ? null : Math.max(...scores);
          const memberSeverities = [...group.members]
            .map((member) => advisories.get(member)?.severity ?? null)
            .filter((severity) => severity !== null);
          const base =
            memberSeverities.length === 0
              ? [...group.members].some((member) => member.startsWith('MAL-'))
                ? 'critical'
                : null
              : (SEVERITIES[Math.max(...memberSeverities.map((s) => SEVERITIES.indexOf(s)))] ??
                null);
          const prioritisedSeverity = prioritised(base, kev, epss, exploitSources.length > 0);
          const activeRows = [...group.branches.values()].flatMap((h) => h.activeRows);
          const ships = shipping(
            activeRows.map((row) => ({
              scope: row.scope,
              importers: stringList(row.attrs.importers),
              sourcePath: row.source_path,
            })),
            repo.not_shipped_roots
          );
          const malicious = [...group.members, ...aliases].some((id) => id.startsWith('MAL-'));
          const severity = refinedSeverity(prioritisedSeverity, {
            reason: ships.reason,
            kev,
            malicious,
          });
          const lowered = severity !== prioritisedSeverity;
          if (lowered) counts.findings_lowered += 1;
          const shown =
            activeRows.find(
              (row) => row.scope === 'prod' && typeof row.attrs.dep_path === 'string'
            ) ?? activeRows.find((row) => typeof row.attrs.dep_path === 'string');
          const activeVersions = [...new Set(activeRows.map((row) => row.version))].sort();
          const fixVersion = lowestFix(
            advisory.affected,
            group.ecosystem,
            group.package,
            activeVersions
          );
          const pin = overridePin(group.package, activeRows, rows);
          const fixed = fixedVersions(advisory.affected, group.ecosystem, group.package);
          const evidence = {
            advisory: group.canonical,
            aliases: [...aliases].sort().slice(0, 50),
            ecosystem: group.ecosystem,
            package: group.package,
            versions,
            files,
            base_severity: base,
            kev,
            epss,
            public_exploit: exploitSources.length > 0,
            exploit_sources: exploitSources,
            range_checked: !group.unverified,
            scope: ships.scope,
            shipped_in: ships.shippedIn,
            severity_before_refinement: prioritisedSeverity,
            lowered: lowered ? { reason: ships.reason, from: prioritisedSeverity } : null,
            direct: activeRows.some((row) => row.attrs.direct === true),
            dep_path: shown === undefined ? null : cutText(String(shown.attrs.dep_path), 1_000),
            fixed_version: fixVersion,
            override: pin,
          };
          const refinement = !lowered
            ? ''
            : ships.reason === 'dev_only'
              ? ` Lowered from ${prioritisedSeverity} to ${severity}: every lockfile that holds it reaches it only through development dependencies, so it does not ship.`
              : ` Lowered from ${prioritisedSeverity} to ${severity}: it ships only from folders this repository marks as not shipped (${ships.shippedIn.join(', ')}).`;
          const summary = advisory.summary ?? '';
          let first = true;
          for (const branch of activeBranches) {
            const filed = await fileFinding(
              tx,
              at,
              {
                source: 'intel',
                rule_id: group.canonical,
                asset_key: assetKey,
                title: cutText(
                  `${group.package} is affected by ${group.canonical}: ${advisory.title}`,
                  500
                ),
                severity,
                anchor: cutText(`${group.ecosystem}/${group.package}`, 2_000),
                location: { ecosystem: group.ecosystem, package: group.package, files },
                evidence,
                ...(summary === '' && refinement === ''
                  ? {}
                  : { description: cutText(`${summary}${refinement}`.trim(), 10_000) }),
                remediation:
                  fixed.length === 0
                    ? 'No fixed version is published. Remove the package or replace it.'
                    : cutText(
                        `Upgrade ${group.package} to a fixed version: ${fixed.join(', ')}.`,
                        10_000
                      ),
                ref: branch,
              },
              true
            );
            if (first && filed.filed.created) counts.findings_created += 1;
            first = false;
            findingId = filed.filed.id;
          }
          if (findingId !== null) {
            const [current] = await tx<{ status: string }[]>`
              select status from findings where id = ${findingId} for no key update`;
            if (
              current !== undefined &&
              (current.status === 'open' || current.status === 'awaiting_promotion') &&
              current.status !== state
            ) {
              const note =
                state === 'awaiting_promotion'
                  ? 'Cleared on staging; still present on main.'
                  : 'Present again on watched branches.';
              await setStatus(tx, [findingId], state, note, { kind: 'system' }, at);
            }
            await tx`
              update findings set seen_on = coalesce(
                (select jsonb_object_agg(key, value) from jsonb_each(seen_on)
                 where key = any(${activeBranches}::text[])), '{}'::jsonb)
              where id = ${findingId}`;
          }
          await tx`
            update intel_items
            set exploited = ${kev}, exploit_available = ${exploitSources.length > 0}
            where id = ${advisory.id}`;
        }
        await tx`
          insert into intel_matches as m (repo_id, intel_item_id, ecosystem, package, state, versions,
                                          suppressed_reason, finding_id, first_matched_at,
                                          last_matched_at)
          values (${repo.id}, ${advisory.id}, ${group.ecosystem}, ${group.package}, ${state},
                  ${tx.json(versions)}::jsonb,
                  ${state === 'suppressed' ? cutText([...reasons].join('; '), 2_000) : null},
                  ${findingId}, ${at}, ${at})
          on conflict (repo_id, intel_item_id, ecosystem, package) do update set
            state = excluded.state,
            versions = excluded.versions,
            suppressed_reason = excluded.suppressed_reason,
            finding_id = coalesce(excluded.finding_id, m.finding_id),
            last_matched_at = excluded.last_matched_at`;
      }

      if (everyBranchComplete) {
        const githubFailed = github.github_failed === 1;
        for (const match of existing) {
          if (kept.has(match.id) || match.state === 'gone') continue;
          const githubOnly = match.sources.includes('github') && !match.sources.includes('osv');
          if (githubFailed && githubOnly) continue;
          counts.matches_gone += 1;
          await tx`
            update intel_matches set state = 'gone', versions = '{}'::jsonb, last_matched_at = ${at}
            where id = ${match.id}`;
          if (
            match.finding_id !== null &&
            (await closeFinding(tx, match.finding_id, at, CLOSE_COMMENT_GONE, {
              includeTriaged: true,
              closureEvidence: {
                engine: 'intel',
                branches_verified: [...repo.branches].sort(),
                commits: verifiedCommits,
                job_id: job.id,
                verified_at: at.toISOString(),
                mode: 'auto_all_watched_branches',
              },
            }))
          ) {
            counts.findings_closed += 1;
          }
        }
      }
      const matchState: Record<string, { commit: string; matched_at: string }> = {};
      for (const branch of repo.branches) {
        const commit =
          rows.find((row) => row.branch === branch)?.commit_sha ??
          z.object({ commit: z.string() }).safeParse(repo.sync_state[branch]).data?.commit;
        if (commit !== undefined) matchState[branch] = { commit, matched_at: at.toISOString() };
      }
      await tx`update repos set match_state = ${tx.json(matchState)}::jsonb where id = ${repo.id}`;
      return true;
    });
    if (!written) return { skipped: 1 };
    const eol = await fileEolFindings(ctx.db, repo, rows, now(), everyBranchComplete);

    let chains: Record<string, number | string> = {};
    if (config.recomputeChains !== undefined) {
      try {
        chains = { chains_opened: await config.recomputeChains(ctx.db, repo.name, now()) };
      } catch (error) {
        chains = {
          chains_failed: 1,
          chains_error: error instanceof Error ? error.name : typeof error,
        };
      }
    }
    return {
      queries: queries.length,
      not_matchable: notMatchable,
      advisories: advisories.size,
      advisories_fetched: fetched,
      ...counts,
      ...github,
      ...eol,
      ...chains,
    };
  };
}

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry) => typeof entry === 'string') : [];
}

function overridePin(
  name: string,
  activeRows: readonly InventoryRow[],
  rows: readonly InventoryRow[]
): string | null {
  for (const hit of activeRows) {
    const dir = path.posix.dirname(hit.source_path);
    const override = rows.find(
      (row) =>
        row.kind === 'override' &&
        row.branch === hit.branch &&
        row.package === name &&
        path.posix.dirname(row.source_path) === dir
    );
    if (override === undefined) continue;
    const selector = typeof override.attrs.selector === 'string' ? override.attrs.selector : '';
    const parent = typeof override.attrs.parent === 'string' ? `${override.attrs.parent}>` : '';
    return cutText(
      `${parent}${name}${selector === '' ? '' : `@${selector}`} -> ${override.version}`,
      500
    );
  }
  return null;
}
