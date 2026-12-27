// The `supply.check` job: what the package registries themselves say of one repository's locked
// versions (every watched branch): deprecations, yanks, removals / npm security placeholders, new
// release / install-script / publisher changes, licences, and unannounced security fixes in GitHub
// release notes. Strictly opt-in (`on: true` required).

import {
  LICENSE_POLICY_MARK,
  acceptByLicensePolicy,
  effectiveLicensePolicy,
  fileFinding,
  recordLicenseRuleUse,
  repoNameSchema,
  repositoryAsset,
} from '@panoptes/capabilities';
import { DEPENDENCY_SCOPES } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import semver from 'semver';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import type { GithubReader } from '../github-read.js';
import type { Fetch } from '../intel/feeds.js';
import { type Affected, affectedSchema, comparable, compareVersions } from '../intel/range.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { type Cached, type Locked, type Signal, judgeVersion, shippedPackage } from './judge.js';
import { type LicenceJudge, licenceJudge } from './licence.js';
import {
  type RegistryClient,
  type RegistryEcosystem,
  type VersionFacts,
  readLatest,
  readRisk,
  readVersion,
} from './registry.js';
import { type StoredRelease, flaggedReleases, githubSlug, readReleases } from './releases.js';

export interface SupplyGithubConfig {
  apiUrl: string;
  token?: string | (() => Promise<string | undefined>);
  fetch: Fetch;
  timeoutMs?: number;
}

export interface SupplyConfig {
  registry: RegistryClient;
  github: GithubReader | SupplyGithubConfig;
  /** A version published fewer days ago than this, new to the repository, is flagged. */
  newDays?: number;
  /** How many days a registry's answer is kept before it is read again. */
  recheckDays?: number;
  /** The most versions read in one run. */
  maxReads?: number;
  /** The most repositories whose releases are read in one run. */
  maxReleaseRepos?: number;
  /** Off by default: must be explicitly true to contact registries or file findings. */
  on?: boolean;
  now?: () => Date;
}

export const SUPPLY_NEW_DAYS = 7;
export const SUPPLY_RECHECK_DAYS = 7;
export const SUPPLY_MAX_READS = 1_000;
export const PULL_SUPPLY_MAX_READS = 100;
export const SUPPLY_MAX_RELEASE_REPOS = 40;
const DAY_MS = 86_400_000;
const BATCH = 8;

export interface DependencyCandidate {
  ecosystem: string;
  package: string;
  version: string;
  previous: string | null;
  file: string;
  direct: boolean;
  prod: boolean;
}

function isRegistryEcosystem(value: string): value is RegistryEcosystem {
  return value === 'npm' || value === 'cargo' || value === 'pypi';
}

function askableVersion(ecosystem: RegistryEcosystem, version: string, isGit = false): boolean {
  if (ecosystem === 'npm') return semver.valid(version) !== null;
  if (ecosystem === 'cargo') return comparable('cargo', version) !== undefined && !isGit;
  return comparable('pypi', version) !== undefined;
}

const payloadSchema = z.object({ repo: repoNameSchema });

const repoRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
  sync_state: z.record(z.string(), z.unknown()),
});

const rowSchema = z.object({
  branch: z.string(),
  scope: z.enum(DEPENDENCY_SCOPES),
  ecosystem: z.enum(['npm', 'cargo', 'pypi']),
  package: z.string(),
  version: z.string(),
  source_path: z.string(),
  attrs: z.record(z.string(), z.unknown()),
});

const cachedSchema = z.object({
  ecosystem: z.enum(['npm', 'cargo', 'pypi']),
  package: z.string(),
  version: z.string(),
  checked_at: z.date(),
  outcome: z.enum(['ok', 'not_run']),
  deprecated: z.string().nullable(),
  yanked: z.boolean(),
  yank_reason: z.string().nullable(),
  removed: z.enum(['version_removed', 'security_placeholder']).nullable(),
  licence: z.string().nullable(),
  publisher: z.string().nullable(),
  install_script: z.boolean().nullable(),
  published_at: z.date().nullable(),
  repository: z.string().nullable(),
  latest: z.string().nullable(),
  risk_read: z.boolean(),
  previous_version: z.string().nullable(),
  previous_install_script: z.boolean().nullable(),
  previous_publisher: z.string().nullable(),
});
type CachedRow = z.infer<typeof cachedSchema>;

interface Package extends Locked {
  key: string;
  branches: Set<string>;
  files: Set<string>;
}

const keyOf = (ecosystem: string, name: string, version: string): string =>
  JSON.stringify([ecosystem, name, version]);

function askable(row: z.infer<typeof rowSchema>): boolean {
  return askableVersion(row.ecosystem, row.version, row.attrs.git === true);
}

/**
 * Checks a pull request's added or bumped dependencies directly against the package registries
 * (npm, crates.io, PyPI) and returns supply-chain risk signals without mutating repo baselines.
 */
export async function checkDependenciesSupply<T extends DependencyCandidate>(
  client: RegistryClient,
  deps: readonly T[],
  at: Date,
  signal: AbortSignal,
  options: { newDays?: number; maxReads?: number; licences: LicenceJudge }
): Promise<{
  signals: { dep: T; signal: Signal }[];
  reads: number;
  notRun: number;
  capped: boolean;
}> {
  const newDays = options.newDays ?? SUPPLY_NEW_DAYS;
  const maxReads = options.maxReads ?? PULL_SUPPLY_MAX_READS;
  const byKey = new Map<
    string,
    { ecosystem: RegistryEcosystem; package: string; version: string; deps: T[] }
  >();
  for (const dep of deps) {
    if (!isRegistryEcosystem(dep.ecosystem)) continue;
    if (!askableVersion(dep.ecosystem, dep.version)) continue;
    const key = keyOf(dep.ecosystem, dep.package, dep.version);
    let group = byKey.get(key);
    if (group === undefined) {
      group = { ecosystem: dep.ecosystem, package: dep.package, version: dep.version, deps: [] };
      byKey.set(key, group);
    }
    group.deps.push(dep);
  }
  const unique = [...byKey.values()];
  const asked = unique.slice(0, maxReads);
  const capped = unique.length > maxReads;
  const stopped = new Set<RegistryEcosystem>();
  const judged = new Map<string, Cached>();
  let reads = 0;
  let notRun = 0;

  const readOne = async (item: (typeof asked)[number]): Promise<void> => {
    if (stopped.has(item.ecosystem)) {
      notRun += 1;
      return;
    }
    const facts = await readVersion(client, item.ecosystem, item.package, item.version, signal);
    if (facts.outcome === 'not_run') {
      notRun += 1;
      if (facts.class === 'rate_limited') stopped.add(item.ecosystem);
      return;
    }
    reads += 1;
    let risk:
      | {
          publishedAt: Date | null;
          previous: {
            version: string;
            installScript: boolean | null;
            publisher: string | null;
          } | null;
        }
      | undefined;
    if (item.ecosystem !== 'pypi' && facts.removed === null) {
      const riskRead = await readRisk(client, item.ecosystem, item.package, item.version, signal);
      if (riskRead.outcome === 'ok') risk = riskRead;
    }
    judged.set(keyOf(item.ecosystem, item.package, item.version), {
      outcome: 'ok',
      deprecated: facts.deprecated,
      yanked: facts.yanked,
      yank_reason: facts.yankReason,
      removed: facts.removed,
      licence: facts.licence,
      publisher: facts.publisher,
      install_script: facts.installScript,
      published_at: facts.publishedAt ?? risk?.publishedAt ?? null,
      risk_read: risk !== undefined,
      previous_version: risk?.previous?.version ?? null,
      previous_install_script: risk?.previous?.installScript ?? null,
      previous_publisher: risk?.previous?.publisher ?? null,
    });
  };

  const cargo = asked.filter((item) => item.ecosystem === 'cargo');
  const others = asked.filter((item) => item.ecosystem !== 'cargo');
  for (let start = 0; start < others.length; start += BATCH) {
    await Promise.all(others.slice(start, start + BATCH).map(readOne));
  }
  for (const item of cargo) {
    await readOne(item);
  }

  const signals: { dep: T; signal: Signal }[] = [];
  for (const item of asked) {
    const cached = judged.get(keyOf(item.ecosystem, item.package, item.version));
    if (cached === undefined) continue;
    for (const dep of item.deps) {
      const found = judgeVersion(
        {
          ecosystem: item.ecosystem,
          package: dep.package,
          version: dep.version,
          direct: dep.direct,
          prod: dep.prod,
          judgeLicence: !(item.ecosystem === 'npm' && dep.file.endsWith('package-lock.json')),
          lockfiles: [dep.file],
        },
        cached,
        {
          now: at,
          newDays,
          isNew: true,
          licences: options.licences,
        }
      );
      for (const sig of found) signals.push({ dep, signal: sig });
    }
  }
  return { signals, reads, notRun, capped };
}

/** The registry check of a pull request scan, judging licences by the repository's own policy. */
export function pullSupplyCheck(client: RegistryClient, options: { newDays: number }) {
  return <T extends DependencyCandidate>(
    deps: readonly T[],
    at: Date,
    signal: AbortSignal,
    licences: LicenceJudge
  ) => checkDependenciesSupply(client, deps, at, signal, { ...options, licences });
}

const CLOSE_GONE =
  'Closed as fixed by the platform: no watched branch locks this version any more.';
const CLOSE_CLEARED = 'Closed as fixed by the platform: the registry no longer says so.';

async function resolveGithubReader(
  config: GithubReader | SupplyGithubConfig
): Promise<GithubReader> {
  const token = typeof config.token === 'function' ? await config.token() : config.token;
  return {
    apiUrl: config.apiUrl,
    fetch: config.fetch,
    ...(token === undefined ? {} : { token }),
    ...(config.timeoutMs === undefined ? {} : { timeoutMs: config.timeoutMs }),
  };
}

export function supplyCheck(config: SupplyConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  const newDays = config.newDays ?? SUPPLY_NEW_DAYS;
  const recheckMs = (config.recheckDays ?? SUPPLY_RECHECK_DAYS) * DAY_MS;
  const maxReads = config.maxReads ?? SUPPLY_MAX_READS;
  const maxReleaseRepos = config.maxReleaseRepos ?? SUPPLY_MAX_RELEASE_REPOS;
  return async (job, ctx) => {
    if (config.on !== true) return { off: 1 };
    const { repo: name } = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`
      select id, name, branches, enabled, sync_state from repos where name = ${name}`;
    if (found[0] === undefined) return { skipped: 1 };
    const repo = repoRowSchema.parse(found[0]);
    if (!repo.enabled) return { skipped: 1 };
    const at = now();
    const counts: Record<string, number> = {
      packages: 0,
      not_askable: 0,
      read_ok: 0,
      not_asked: 0,
      new_versions: 0,
      risk_read: 0,
      release_repos_read: 0,
      release_repos_not_run: 0,
      release_rate_limited: 0,
      findings_created: 0,
      findings_closed: 0,
      findings_waived: 0,
    };

    const rows = (
      await ctx.db`
        select branch, scope, ecosystem, package, version, source_path, attrs
        from inventory_items
        where repo_id = ${repo.id} and branch = any(${repo.branches}::text[])
          and kind = 'dependency' and ecosystem in ('npm', 'cargo', 'pypi')`
    ).map((row) => rowSchema.parse(row));
    const licences = licenceJudge(await effectiveLicensePolicy(ctx.db, { repo: repo.name }, at), {
      repo: repo.name,
      now: at,
    });
    const packages = new Map<string, Package>();
    const notAskable = new Set<string>();
    for (const row of rows) {
      const key = keyOf(row.ecosystem, row.package, row.version);
      if (!askable(row)) {
        notAskable.add(key);
        licences.passOver(shippedPackage({ ...row, lockfiles: [row.source_path] }));
        continue;
      }
      let entry = packages.get(key);
      if (entry === undefined) {
        entry = {
          key,
          ecosystem: row.ecosystem,
          package: row.package,
          version: row.version,
          direct: false,
          prod: false,
          judgeLicence: false,
          branches: new Set(),
          files: new Set(),
        };
        packages.set(key, entry);
      }
      entry.direct ||= row.attrs.direct === true;
      entry.prod ||= row.scope !== 'dev';
      entry.judgeLicence ||= !(
        row.ecosystem === 'npm' && row.source_path.endsWith('package-lock.json')
      );
      entry.branches.add(row.branch);
      entry.files.add(row.source_path);
    }
    counts.packages = packages.size;
    counts.not_askable = notAskable.size;

    const list = [...packages.values()];
    const wanted = list.map((p) => ({
      ecosystem: p.ecosystem,
      package: p.package,
      version: p.version,
    }));
    const cache = new Map<string, CachedRow>();
    if (wanted.length > 0) {
      for (const row of await ctx.db`
        select r.* from registry_versions r
        join jsonb_to_recordset(${ctx.db.json(wanted)}::jsonb) as w(ecosystem text, package text, version text)
          on r.ecosystem = w.ecosystem and r.package = w.package and r.version = w.version`) {
        const parsed = cachedSchema.parse(row);
        cache.set(keyOf(parsed.ecosystem, parsed.package, parsed.version), parsed);
      }
    }
    const seen = new Set(
      (
        await ctx.db<{ ecosystem: string; package: string; version: string }[]>`
          select ecosystem, package, version from supply_seen where repo_id = ${repo.id}`
      ).map((row) => keyOf(row.ecosystem, row.package, row.version))
    );
    const baseline = seen.size === 0;
    const isNew = (p: Package): boolean => !baseline && !seen.has(p.key);
    counts.baseline = baseline ? 1 : 0;
    counts.new_versions = list.filter(isNew).length;

    const needsRisk = (p: Package, cached: CachedRow | undefined): boolean =>
      isNew(p) && p.ecosystem !== 'pypi' && cached?.outcome === 'ok' && !cached.risk_read;
    const due = list
      .map((p) => ({ p, cached: cache.get(p.key) }))
      .filter(({ p, cached }) => {
        if (cached === undefined) return true;
        const age = at.getTime() - cached.checked_at.getTime();
        if (cached.outcome === 'not_run') return age >= DAY_MS;
        return age >= recheckMs || needsRisk(p, cached);
      })
      .sort(
        (a, b) =>
          Number(a.cached !== undefined) - Number(b.cached !== undefined) ||
          Number(!isNew(a.p)) - Number(!isNew(b.p)) ||
          (a.cached?.checked_at.getTime() ?? 0) - (b.cached?.checked_at.getTime() ?? 0)
      );
    const stopped = new Set<RegistryEcosystem>();
    const asked = due.slice(0, maxReads);
    counts.not_asked = due.length - asked.length;
    const readOne = async ({
      p,
      cached,
    }: {
      p: Package;
      cached: CachedRow | undefined;
    }): Promise<void> => {
      if (stopped.has(p.ecosystem)) {
        counts.not_asked = (counts.not_asked ?? 0) + 1;
        return;
      }
      const stale =
        cached === undefined ||
        cached.outcome === 'not_run' ||
        at.getTime() - cached.checked_at.getTime() >= recheckMs;
      let read: VersionFacts | undefined;
      if (stale) {
        const got = await readVersion(
          config.registry,
          p.ecosystem,
          p.package,
          p.version,
          ctx.signal
        );
        if (got.outcome === 'not_run') {
          bump(counts, `not_run_${got.class}`);
          if (got.class === 'rate_limited') stopped.add(p.ecosystem);
          await storeNotRun(ctx.db, p, got.class, at);
          return;
        }
        read = got;
        counts.read_ok = (counts.read_ok ?? 0) + 1;
      }
      const facts = read ?? factsOf(cached);
      if (facts === undefined) return;
      let risk:
        | {
            publishedAt: Date | null;
            previous: {
              version: string;
              installScript: boolean | null;
              publisher: string | null;
            } | null;
          }
        | undefined;
      if (isNew(p) && p.ecosystem !== 'pypi' && facts.removed === null) {
        const riskRead = await readRisk(
          config.registry,
          p.ecosystem,
          p.package,
          p.version,
          ctx.signal
        );
        if (riskRead.outcome === 'ok') {
          risk = riskRead;
          counts.risk_read = (counts.risk_read ?? 0) + 1;
        } else {
          bump(counts, `risk_not_run_${riskRead.class}`);
        }
      }
      let latest = cached?.latest ?? null;
      if (p.direct && facts.removed === null && (stale || latest === null)) {
        const latestRead = await readLatest(config.registry, p.ecosystem, p.package, ctx.signal);
        if (latestRead.outcome === 'ok') latest = latestRead.latest;
      }
      await storeOk(ctx.db, p, facts, risk, latest, at, stale);
    };
    const cargo = asked.filter(({ p }) => p.ecosystem === 'cargo');
    const others = asked.filter(({ p }) => p.ecosystem !== 'cargo');
    for (let start = 0; start < others.length; start += BATCH) {
      await Promise.all(others.slice(start, start + BATCH).map(readOne));
      await ctx.heartbeat();
    }
    for (const item of cargo) {
      await readOne(item);
      await ctx.heartbeat();
    }

    cache.clear();
    if (wanted.length > 0) {
      for (const row of await ctx.db`
        select r.* from registry_versions r
        join jsonb_to_recordset(${ctx.db.json(wanted)}::jsonb) as w(ecosystem text, package text, version text)
          on r.ecosystem = w.ecosystem and r.package = w.package and r.version = w.version`) {
        const parsed = cachedSchema.parse(row);
        cache.set(keyOf(parsed.ecosystem, parsed.package, parsed.version), parsed);
      }
    }

    const candidates = list.flatMap((p) => {
      const cached = cache.get(p.key);
      if (!p.direct || cached?.outcome !== 'ok' || cached.latest === null) return [];
      const locked = comparable(p.ecosystem, p.version);
      const latest = comparable(p.ecosystem, cached.latest);
      if (locked === undefined || latest === undefined) return [];
      if (compareVersions(p.ecosystem, latest, locked) <= 0) return [];
      const slug = githubSlug(cached.repository);
      return slug === undefined ? [] : [{ p, slug, latest: cached.latest }];
    });
    const slugs = [...new Set(candidates.map((c) => c.slug))];
    const notes = new Map<string, { outcome: string; checked_at: Date; releases: unknown }>();
    if (slugs.length > 0) {
      for (const row of await ctx.db<
        { repository: string; outcome: string; checked_at: Date; releases: unknown }[]
      >`
        select repository, outcome, checked_at, releases from release_notes
        where repository = any(${slugs}::text[])`) {
        notes.set(row.repository, row);
      }
    }
    const dueSlugs = slugs.filter((slug) => {
      const stored = notes.get(slug);
      return stored === undefined || at.getTime() - stored.checked_at.getTime() >= DAY_MS;
    });
    let githubReader: GithubReader | undefined;
    let releaseReads = 0;
    for (const slug of dueSlugs) {
      if (counts.release_rate_limited === 1 || releaseReads >= maxReleaseRepos) {
        bump(counts, 'release_repos_not_asked');
        continue;
      }
      githubReader ??= await resolveGithubReader(config.github);
      releaseReads += 1;
      const read = await readReleases(githubReader, slug, ctx.signal);
      if (read.outcome === 'ok') {
        counts.release_repos_read = (counts.release_repos_read ?? 0) + 1;
      } else {
        counts.release_repos_not_run = (counts.release_repos_not_run ?? 0) + 1;
        if (read.class === 'rate_limited') counts.release_rate_limited = 1;
      }
      await ctx.db`
        insert into release_notes (repository, checked_at, outcome, not_run_class, releases)
        values (${slug}, ${at}, ${read.outcome}, ${read.outcome === 'ok' ? null : read.class},
                ${ctx.db.json(read.outcome === 'ok' ? read.releases : [])}::jsonb)
        on conflict (repository) do update set
          checked_at = excluded.checked_at, outcome = excluded.outcome,
          not_run_class = excluded.not_run_class,
          releases = case when excluded.outcome = 'ok' then excluded.releases else release_notes.releases end`;
      const stored = await ctx.db<{ outcome: string; checked_at: Date; releases: unknown }[]>`
        select outcome, checked_at, releases from release_notes where repository = ${slug}`;
      if (stored[0] !== undefined) notes.set(slug, stored[0]);
      await ctx.heartbeat();
    }
    const advisories = await advisoriesFor(
      ctx.db,
      candidates.map((c) => c.p.package)
    );
    const securityFixes = new Map<string, Signal>();
    const releasesJudged = new Set<string>();
    for (const { p, slug, latest } of candidates) {
      const stored = notes.get(slug);
      if (stored?.outcome !== 'ok') continue;
      releasesJudged.add(p.key);
      const releases = z.array(releaseRowSchema).safeParse(stored.releases);
      if (!releases.success) continue;
      const flagged = flaggedReleases(
        releases.data,
        { ecosystem: p.ecosystem, name: p.package, locked: p.version, latest },
        advisories
      );
      if (flagged.length === 0) continue;
      const quoted = flagged
        .map((release) => `${release.tag}: ${release.lines.join(' / ')}`)
        .join('; ');
      securityFixes.set(p.key, {
        rule: 'supply:security_fix',
        severity: 'low',
        title: `A release of ${p.package} after ${p.version} speaks of a security fix no advisory names`,
        description: cutText(
          `The release notes of ${slug} between ${p.version} and ${latest} speak of a security fix, and no advisory the platform holds names a fix in that range. The lines: ${quoted}`,
          10_000
        ),
        remediation: `Read the releases named, and upgrade ${p.package} if the fix applies to how it is used.`,
        evidence: {
          ecosystem: p.ecosystem,
          package: p.package,
          version: p.version,
          latest,
          repository: slug,
          releases: cutText(flagged.map((release) => release.tag).join(', '), 1_000),
        },
      });
    }

    const syncedComplete = repo.branches.every(
      (branch) => z.object({ complete: z.literal(true) }).safeParse(repo.sync_state[branch]).success
    );
    const assetKey = `repo:${repo.name}`;
    await ctx.db.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:supply.check:${repo.id}`}::text, 0))`;
      await repositoryAsset(tx, repo.name, at);
      const filed = new Set<string>();
      for (const p of list) {
        const cached = cache.get(p.key);
        const locked = { ...p, lockfiles: [...p.files].sort() };
        const signals =
          cached === undefined
            ? []
            : judgeVersion(locked, toJudged(cached), {
                now: at,
                newDays,
                isNew: isNew(p),
                licences,
              });
        if (cached?.outcome !== 'ok' || cached.removed !== null) {
          licences.passOver(shippedPackage(locked));
        } else if (!p.prod || !p.judgeLicence) {
          licences.passOver(shippedPackage(locked), cached.licence);
        }
        const fix = securityFixes.get(p.key);
        for (const signal of fix === undefined ? signals : [...signals, fix]) {
          const anchor =
            signal.rule === 'supply:security_fix'
              ? `${p.ecosystem}/${p.package}`
              : `${p.ecosystem}/${p.package}@${p.version}`;
          let first = true;
          for (const branch of [...p.branches].sort()) {
            const result = await fileFinding(
              tx,
              at,
              {
                source: 'scanner',
                rule_id: signal.rule,
                asset_key: assetKey,
                title: cutText(signal.title, 500),
                severity: signal.severity,
                anchor: cutText(anchor, 2_000),
                location: {
                  ecosystem: p.ecosystem,
                  package: p.package,
                  files: [...p.files].sort().slice(0, 20),
                },
                evidence: { ...signal.evidence, key: p.key },
                description: cutText(signal.description, 10_000),
                remediation: cutText(signal.remediation, 10_000),
                ref: branch,
              },
              true
            );
            if (first && result.filed.created)
              counts.findings_created = (counts.findings_created ?? 0) + 1;
            first = false;
            filed.add(result.filed.id);
          }
        }
      }
      if (syncedComplete) {
        // One-shot alerts emitted only on first sighting (isNew = true) must NOT auto-close on
        // subsequent runs merely because the package is now in supply_seen; only close them when
        // the package version leaves the inventory (CLOSE_GONE).
        const ONE_SHOT_RULES = new Set([
          'supply:new_release',
          'supply:install_script_added',
          'supply:publisher_changed',
        ]);
        const openRows = await tx<{ id: string; rule_id: string; key: string | null }[]>`
          select f.id, f.rule_id, f.evidence ->> 'key' as key
          from findings f join assets a on a.id = f.asset_id
          where a.key = ${assetKey} and f.source = 'scanner' and f.rule_id like 'supply:%'
            and (f.status in ('open', 'awaiting_promotion') or (f.status = 'accepted_risk'
              and f.evidence ->> 'suppressed_by' = ${LICENSE_POLICY_MARK}))
            and not exists (select 1 from intake_entries e where e.finding_id = f.id)`;
        for (const row of openRows) {
          if (filed.has(row.id)) continue;
          const key = row.key ?? '';
          let comment: string | undefined;
          if (!packages.has(key)) comment = CLOSE_GONE;
          else if (ONE_SHOT_RULES.has(row.rule_id)) continue;
          else if (row.rule_id === 'supply:security_fix') {
            if (releasesJudged.has(key) || !candidates.some((c) => c.p.key === key))
              comment = CLOSE_CLEARED;
          } else if (cache.get(key)?.outcome === 'ok') {
            const held = packages.get(key);
            const waiver =
              row.rule_id.startsWith('supply:licence_') && held !== undefined
                ? licences.waived(shippedPackage(held))
                : null;
            if (waiver !== null) {
              if (await acceptByLicensePolicy(tx, row.id, waiver, at)) {
                counts.findings_waived = (counts.findings_waived ?? 0) + 1;
              }
              continue;
            }
            comment = CLOSE_CLEARED;
          }
          if (comment !== undefined && (await closeFinding(tx, row.id, at, comment))) {
            counts.findings_closed = (counts.findings_closed ?? 0) + 1;
          }
        }
      }
      await recordLicenseRuleUse(
        tx,
        licences.use({ repo_id: repo.id, complete: syncedComplete }),
        at
      );
      await rememberSeen(tx, repo.id, list, at);
    });
    return counts;
  };
}

function bump(counts: Record<string, number>, name: string): void {
  counts[name] = (counts[name] ?? 0) + 1;
}

const releaseRowSchema = z.object({
  tag: z.string(),
  name: z.string(),
  published_at: z.string().nullable(),
  lines: z.array(z.string()),
}) satisfies z.ZodType<StoredRelease>;

function factsOf(cached: CachedRow | undefined) {
  if (cached === undefined || cached.outcome !== 'ok') return undefined;
  return {
    outcome: 'ok' as const,
    deprecated: cached.deprecated,
    yanked: cached.yanked,
    yankReason: cached.yank_reason,
    removed: cached.removed,
    licence: cached.licence,
    publisher: cached.publisher,
    installScript: cached.install_script,
    repository: cached.repository,
    publishedAt: cached.published_at,
  };
}

function toJudged(cached: CachedRow): Cached {
  return {
    outcome: cached.outcome,
    deprecated: cached.deprecated,
    yanked: cached.yanked,
    yank_reason: cached.yank_reason,
    removed: cached.removed,
    licence: cached.licence,
    publisher: cached.publisher,
    install_script: cached.install_script,
    published_at: cached.published_at,
    risk_read: cached.risk_read,
    previous_version: cached.previous_version,
    previous_install_script: cached.previous_install_script,
    previous_publisher: cached.previous_publisher,
  };
}

async function storeNotRun(db: Sql, p: Package, cls: string, at: Date): Promise<void> {
  await db`
    insert into registry_versions (ecosystem, package, version, checked_at, outcome, not_run_class)
    values (${p.ecosystem}, ${p.package}, ${p.version}, ${at}, 'not_run', ${cls})
    on conflict (ecosystem, package, version) do update set
      checked_at = excluded.checked_at, outcome = 'not_run', not_run_class = excluded.not_run_class`;
}

async function storeOk(
  db: Sql,
  p: Package,
  facts: NonNullable<ReturnType<typeof factsOf>>,
  risk:
    | {
        publishedAt: Date | null;
        previous: {
          version: string;
          installScript: boolean | null;
          publisher: string | null;
        } | null;
      }
    | undefined,
  latest: string | null,
  at: Date,
  stale: boolean
): Promise<void> {
  const publishedAt = facts.publishedAt ?? risk?.publishedAt ?? null;
  await db`
    insert into registry_versions (ecosystem, package, version, checked_at, outcome, not_run_class,
      published_at, deprecated, yanked, yank_reason, removed, licence, publisher, install_script,
      repository, latest, risk_read, previous_version, previous_install_script, previous_publisher)
    values (${p.ecosystem}, ${p.package}, ${p.version}, ${at}, 'ok', null, ${publishedAt},
      ${facts.deprecated}, ${facts.yanked}, ${facts.yankReason}, ${facts.removed}, ${facts.licence},
      ${facts.publisher}, ${facts.installScript}, ${facts.repository}, ${latest},
      ${risk !== undefined}, ${risk?.previous?.version ?? null},
      ${risk?.previous?.installScript ?? null}, ${risk?.previous?.publisher ?? null})
    on conflict (ecosystem, package, version) do update set
      checked_at = case when ${stale} then excluded.checked_at else registry_versions.checked_at end,
      outcome = 'ok', not_run_class = null,
      published_at = coalesce(excluded.published_at, registry_versions.published_at),
      deprecated = excluded.deprecated, yanked = excluded.yanked, yank_reason = excluded.yank_reason,
      removed = excluded.removed, licence = excluded.licence, publisher = excluded.publisher,
      install_script = excluded.install_script, repository = excluded.repository,
      latest = coalesce(excluded.latest, registry_versions.latest),
      risk_read = registry_versions.risk_read or excluded.risk_read,
      previous_version = coalesce(excluded.previous_version, registry_versions.previous_version),
      previous_install_script = coalesce(excluded.previous_install_script, registry_versions.previous_install_script),
      previous_publisher = coalesce(excluded.previous_publisher, registry_versions.previous_publisher)`;
}

async function rememberSeen(
  tx: TransactionSql,
  repoId: string,
  list: readonly Package[],
  at: Date
): Promise<void> {
  if (list.length === 0) return;
  const rows = list.map((p) => ({
    ecosystem: p.ecosystem,
    package: p.package,
    version: p.version,
  }));
  await tx`
    insert into supply_seen (repo_id, ecosystem, package, version, first_seen_at)
    select ${repoId}, x.ecosystem, x.package, x.version, ${at}
    from jsonb_to_recordset(${tx.json(rows)}::jsonb) as x(ecosystem text, package text, version text)
    on conflict do nothing`;
}

async function advisoriesFor(db: Sql, names: readonly string[]): Promise<Affected[]> {
  if (names.length === 0) return [];
  const rows = await db<{ entry: unknown }[]>`
    select e.value as entry
    from intel_items i, jsonb_array_elements(i.affected) e
    where e.value ->> 'package' = any(${[...new Set(names)]}::text[])
      and i.review_state <> 'ignored'`;
  return rows.flatMap((row) => {
    const parsed = affectedSchema.safeParse(row.entry);
    return parsed.success ? [parsed.data] : [];
  });
}
