// The `pulls.scan` job: for one watched github.com repository, the open pull requests and, for
// each head not yet scanned, what that pull request changes.
//
// 1. The open pull requests, read with the scanner's token (or anonymously), are recorded; one no
//    longer open is marked closed and its findings are closed with it. When the list was cut short,
//    one older than the oldest listed is left as it was. A reopened one is scanned again.
// 2. For each new head (at most maxPulls a run, newest first): the changed files GitHub lists are
//    read as blobs (GET only) into a fresh scratch directory, the same skip list and size cap as a
//    branch scan, at most maxFiles and maxBytes, and the branch scan's own engines and file-local
//    checks run over them (scanTree), so both file the same anchors. The checks that judge a whole
//    tree (the Supabase migration history, the netlify headers across files) are left out. A
//    secret counts only on a line the diff adds. A report is the pull request's only when no
//    finding with its rule and anchor, other than a fixed one, is on the repository already.
// 3. The changed lockfiles are compared with the base branch's inventory; optional advisory and
//    supply hooks inspect added or bumped versions when those engines are wired and enabled.
// 4. Findings go on the pull request's own asset `pull:<repo>#<number>` (parented to
//    `repo:<repo>`). One a new head no longer has is closed, unless it is about a file or a
//    dependency this scan did not read.
// 5. When the reviewer's login is set (PANOPTES_SCANNER_PR_REVIEWER_LOGIN), that reviewer's comments
//    are read for each pull request that changed since they were last read, as outside text.
//
// Nothing from a pull request is executed, built or installed, a fork's included: nothing is
// fetched with git or checked out; the files are written as plain data (mode 600) and read by the
// scanners and parsers; nothing is ever written to GitHub (pulls/client.ts is GET only).

import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  LICENSE_POLICY_MARK,
  acceptByLicensePolicy,
  effectiveLicensePolicy,
  fileFinding,
  githubRepoOf,
  pullAssetKey,
  pullRequestAsset,
  recordLicenseRuleUse,
  repoNameSchema,
} from '@panoptes/capabilities';
import { fingerprint } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import { AI_CHECK_IDS } from '../code/checks/ai.js';
import type { CheckId } from '../code/checks/platform.js';
import { OPENGREP_IGNORE_LINES } from '../code/opengrep.js';
import { type ScanConfig, scanTree } from '../code/scan.js';
import { isStaticAnalysisRuleBuffer } from '../code/classification.js';
import { OPENGREP_IGNORE_FILE, SCAN_FILE_MAX_BYTES, skipReason } from '../code/tree.js';
import { loadRepoWorkspaces, matchWorkspace } from '../code/workspaces.js';
import type { Fetch } from '../intel/feeds.js';
import { type VersionQuery, matchVersions } from '../intel/match.js';
import { isExtendedEcosystem, osvTargetFor } from '../intel/range.js';
import { parserFor } from '../inventory/parse.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import {
  MAX_LOCKFILE_BYTES,
  type PullBaseInventoryItem,
  type PullChangedFileInput,
  detectLockfileKind,
  reconstructBeforeFromPatch,
  scanPullIntentDrift,
} from '../supply/intent-drift.js';
import { type LicenceJudge, licenceJudge, licencePackageOf } from '../supply/licence.js';
import type { GithubReader } from './client.js';
import { addedLines } from './diff.js';
import {
  type ChangedFile,
  type PullSummary,
  listOpenPulls,
  pullFiles,
  readBlob,
  readFileAtRef,
  reviewerComments,
} from './github.js';

export { pullAssetKey };

/** An advisory matched against a version brought in by a pull request. */
export interface PullMatchedAdvisory {
  key: string;
  aliases: readonly string[];
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  summary: string | null;
  kev: boolean;
  exploitSources: readonly string[];
  rangeChecked: boolean;
  fixed: readonly string[];
}

/** A supply-chain risk signal for an added or bumped dependency on a pull request. */
export interface PullSupplySignal {
  rule: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  evidence: Record<string, unknown>;
  description: string;
  remediation: string;
}

export interface ChangedDependency {
  ecosystem: string;
  package: string;
  version: string;
  previous: string | null;
  file: string;
  direct: boolean;
  prod: boolean;
}

export interface PullsConfig {
  scratchDir: string;
  github: GithubReader;
  /** The engines and checks of the branch scan. */
  scan: Omit<ScanConfig, 'scratchDir' | 'token' | 'checkoutMaxBytes'>;
  /**
   * Optional advisory matcher for added or bumped dependencies. Omitted when advisory matching is
   * off or not wired: no outbound advisory request is made.
   */
  matchVersions?: (
    db: Sql,
    deps: readonly ChangedDependency[],
    signal: AbortSignal
  ) => Promise<{ ok: true; matched: PullMatchedAdvisory[][] } | { ok: false }>;
  /**
   * Optional registry supply check for added or bumped dependencies. Omitted when supply checks
   * are off or not wired: no outbound registry request is made.
   */
  checkSupply?: (
    deps: readonly ChangedDependency[],
    at: Date,
    signal: AbortSignal,
    licences: LicenceJudge
  ) => Promise<{
    signals: { dep: ChangedDependency; signal: PullSupplySignal }[];
    reads: number;
    notRun: number;
    capped: boolean;
  }>;
  /** The reviewer whose comments pulls.get shows beside the findings. */
  reviewerLogin?: string;
  /**
   * Offline deterministic supply-chain intent-drift pass over modified lockfiles and GitHub
   * Actions workflows. Enabled by default; pass false to disable or an options object to supply
   * enterprise allowlists.
   */
  intentDrift?:
    | boolean
    | {
        allowedRegistryHosts?: readonly string[];
        trustedActionOwners?: readonly string[];
        typosquatAllowlist?: readonly string[];
      };
  maxPulls?: number;
  maxFiles?: number;
  maxBytes?: number;
  now?: () => Date;
}

export const PULLS_MAX_PER_RUN = 10;
export const PULL_FILES_READ_MAX = 300;
export const PULL_BYTES_MAX = 50 * 1024 * 1024;
/** The most findings one pull request's scan files; past it the scan closes nothing. */
export const PULL_FINDINGS_MAX = 500;
/** The most added or bumped dependencies checked for one pull request. */
const DEPENDENCIES_MAX = 2_000;
const FIELD_TEXT_MAX = 10_000;
const JSON_FIELD_TEXT_MAX = 4_000;
const JSON_KEY_TEXT_MAX = 300;
const JSON_SANITIZE_MAX_DEPTH = 16;
const JSON_OBJECT_SAFE_CHARS = 90_000;

function sanitizeJsonValue(
  value: unknown,
  depth: number,
  stringMax = JSON_FIELD_TEXT_MAX
): unknown {
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string') return cutText(value, stringMax);
  if (depth >= JSON_SANITIZE_MAX_DEPTH) return null;
  if (Array.isArray(value)) {
    return value.slice(0, 200).map((item) => sanitizeJsonValue(item, depth + 1, stringMax));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    let count = 0;
    for (const [rawKey, rawItem] of Object.entries(value as Record<string, unknown>)) {
      if (count >= 200) break;
      if (rawKey === '__proto__' || rawKey === 'constructor' || rawKey === 'prototype') continue;
      if (rawItem === undefined) continue;
      out[cutText(rawKey, JSON_KEY_TEXT_MAX)] = sanitizeJsonValue(rawItem, depth + 1, stringMax);
      count += 1;
    }
    return out;
  }
  return null;
}

function sanitizeJsonRecord(record: Record<string, unknown>): Record<string, unknown> {
  const cleaned = sanitizeJsonValue(record, 0, JSON_FIELD_TEXT_MAX) as Record<string, unknown>;
  if (JSON.stringify(cleaned).length <= JSON_OBJECT_SAFE_CHARS) return cleaned;
  // Compact fallback when an untrusted payload is unusually large so jsonObjectSchema never rejects it.
  const compact = sanitizeJsonValue(record, 0, 200) as Record<string, unknown>;
  if (JSON.stringify(compact).length <= JSON_OBJECT_SAFE_CHARS) return compact;
  return { truncated: true };
}

/** The checks a pull request's changed files alone would misjudge: they read the whole tree. */
export const WHOLE_TREE_CHECKS: ReadonlySet<CheckId> = new Set<CheckId>([
  'supabase-rls-missing',
  'supabase-permissive-policy',
  'supabase-grant-anon',
  'supabase-grant-authenticated',
  'supabase-function-grant-anon',
  'supabase-definer-search-path',
  'supabase-verify-jwt-off',
  'supabase-secret-compare',
  'netlify-security-headers',
  ...AI_CHECK_IDS,
]);

const payloadSchema = z.object({ repo: repoNameSchema });

const repoRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  url: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
  scan_state: z.record(z.string(), z.unknown()),
});

const storedPullSchema = z.object({
  id: z.guid(),
  number: z.int(),
  state: z.string(),
  head_sha: z.string(),
  scanned_sha: z.string().nullable(),
  updated_at: z.date().nullable(),
  review_read_at: z.date().nullable(),
});

const CLOSE_PULL_CLOSED = 'Closed by the scanner: the pull request is no longer open.';
const CLOSE_NEW_HEAD = "Closed by the scanner: the pull request's latest head no longer has it.";

/** A finding a pull request scan files. */
interface PullReport {
  source: 'scanner' | 'intel';
  rule_id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  anchor: string;
  path?: string;
  location: Record<string, unknown>;
  evidence: Record<string, unknown>;
  description: string;
  remediation: string;
}

/**
 * Builds a `PullsConfig['matchVersions']` hook backed by lane-a's OSV advisory matcher.
 * Deduplicates identical `(ecosystem, package, version)` queries across changed lockfiles and
 * turns transient OSV/network errors into `{ ok: false }` so the PR scan marks `osv_not_run`.
 */
export function pullAdvisoryMatcher(
  osvBase: string,
  fetcher: Fetch = fetch
): NonNullable<PullsConfig['matchVersions']> {
  return async (db, deps, signal) => {
    const queryIndexByKey = new Map<string, number>();
    const queries: VersionQuery[] = [];
    const depToQuery: (number | null)[] = deps.map((dep) => {
      if (!isExtendedEcosystem(dep.ecosystem)) return null;
      if (osvTargetFor(dep.ecosystem, dep.package, dep.version) === undefined) return null;
      const key = JSON.stringify([dep.ecosystem, dep.package, dep.version]);
      let index = queryIndexByKey.get(key);
      if (index === undefined) {
        index = queries.length;
        queries.push({ ecosystem: dep.ecosystem, name: dep.package, version: dep.version });
        queryIndexByKey.set(key, index);
      }
      return index;
    });
    if (queries.length === 0) return { ok: true, matched: deps.map(() => []) };
    try {
      const results = await matchVersions(db, fetcher, osvBase, queries, signal);
      const matched: PullMatchedAdvisory[][] = depToQuery.map((index) =>
        index === null ? [] : (results[index] ?? [])
      );
      return { ok: true, matched };
    } catch (error) {
      if (signal.aborted) throw error;
      return { ok: false };
    }
  };
}

export function pullsScan(config: PullsConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  const maxPulls = config.maxPulls ?? PULLS_MAX_PER_RUN;
  return async (job, ctx) => {
    const { repo: name } = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`
      select id, name, url, branches, enabled, scan_state from repos where name = ${name}`;
    if (found[0] === undefined) return { skipped: 1 };
    const repo = repoRowSchema.parse(found[0]);
    const github = githubRepoOf(repo.url);
    if (!repo.enabled || github === undefined) return { skipped: 1 };
    const slug = `${github.owner}/${github.name}`;
    const at = now();
    const counts: Record<string, number> = {
      pulls_open: 0,
      pulls_closed: 0,
      pulls_scanned: 0,
      pulls_not_scanned: 0,
      findings_created: 0,
      findings_closed: 0,
      reviews_read: 0,
    };

    // 1. The open pull requests.
    const listed = await listOpenPulls(config.github, slug, ctx.signal);
    if (!listed.ok) return { [`not_run_${listed.class}`]: 1 };
    counts.pulls_open = listed.pulls.length;
    counts.pulls_list_truncated = listed.truncated ? 1 : 0;
    const stored = await recordPulls(ctx.db, repo, listed, at, counts);
    await ctx.heartbeat();

    // 2-4. New heads.
    const due = listed.pulls
      .filter((pull) => stored.get(pull.number)?.scanned_sha !== pull.headSha)
      .sort((a, b) => (b.updatedAt?.getTime() ?? 0) - (a.updatedAt?.getTime() ?? 0));
    counts.pulls_not_scanned = Math.max(0, due.length - maxPulls);
    for (const pull of due.slice(0, maxPulls)) {
      const result = await scanPull(config, ctx, repo, slug, pull, at);
      counts.findings_created = (counts.findings_created ?? 0) + result.created;
      counts.findings_closed = (counts.findings_closed ?? 0) + result.closed;
      if (result.scanned) counts.pulls_scanned = (counts.pulls_scanned ?? 0) + 1;
      else
        counts[`scan_not_run_${result.notRun ?? 'unknown'}`] =
          (counts[`scan_not_run_${result.notRun ?? 'unknown'}`] ?? 0) + 1;
      await ctx.heartbeat();
    }

    // 5. The reviewer's comments.
    const login = config.reviewerLogin;
    for (const pull of listed.pulls.slice(0, maxPulls * 3)) {
      const row = stored.get(pull.number);
      if (row === undefined) continue;
      if (login === undefined) {
        await ctx.db`
          update pull_requests set review_state = 'no_login'
          where id = ${row.id} and review_state <> 'no_login'`;
        continue;
      }
      const changed =
        row.review_read_at === null ||
        (pull.updatedAt !== null && pull.updatedAt.getTime() > row.review_read_at.getTime());
      if (!changed) continue;
      const read = await reviewerComments(config.github, slug, pull.number, login, ctx.signal);
      if (read.ok) {
        counts.reviews_read = (counts.reviews_read ?? 0) + 1;
        await ctx.db`
          update pull_requests set review_state = 'read', review_read_at = ${at},
            review_comments = ${ctx.db.json(read.comments.map((c) => ({ ...c })))}::jsonb
          where id = ${row.id}`;
      } else {
        const state =
          read.class === 'not_found' || read.class === 'not_permitted'
            ? 'not_permitted'
            : 'not_run';
        await ctx.db`update pull_requests set review_state = ${state} where id = ${row.id}`;
        if (read.class === 'rate_limited') break;
      }
    }
    return counts;
  };
}

/**
 * Records the open pull requests; marks the others closed and closes their findings. One that was
 * closed and is open again loses its scanned head, so its findings are looked for again.
 */
async function recordPulls(
  db: Sql,
  repo: { id: string; name: string },
  { pulls, truncated }: { pulls: readonly PullSummary[]; truncated: boolean },
  at: Date,
  counts: Record<string, number>
): Promise<Map<number, z.infer<typeof storedPullSchema>>> {
  return db.begin(async (tx) => {
    for (const pull of pulls) {
      await tx`
        insert into pull_requests (repo_id, number, title, author, url, base_ref, head_ref,
          head_sha, from_fork, draft, state, opened_at, updated_at, seen_at)
        values (${repo.id}, ${pull.number}, ${pull.title}, ${pull.author}, ${pull.url},
          ${pull.baseRef}, ${pull.headRef}, ${pull.headSha}, ${pull.fromFork}, ${pull.draft},
          'open', ${pull.openedAt}, ${pull.updatedAt}, ${at})
        on conflict (repo_id, number) do update set
          title = excluded.title, author = excluded.author, url = excluded.url,
          base_ref = excluded.base_ref, head_ref = excluded.head_ref, head_sha = excluded.head_sha,
          from_fork = excluded.from_fork, draft = excluded.draft, state = 'open',
          opened_at = excluded.opened_at, updated_at = excluded.updated_at,
          seen_at = excluded.seen_at, closed_at = null,
          scanned_sha = case when pull_requests.state = 'closed' then null
            else pull_requests.scanned_sha end`;
    }
    const open = new Set(pulls.map((pull) => pull.number));
    const gone = await tx<{ id: string; number: number }[]>`
      select id, number from pull_requests where repo_id = ${repo.id} and state = 'open'`;
    // The list is newest first: a cut one shows which of the newer ones are gone, and no more.
    const oldest = truncated ? Math.min(...open) : 0;
    for (const row of gone.filter((row) => !open.has(row.number) && row.number > oldest)) {
      await tx`update pull_requests set state = 'closed', closed_at = ${at} where id = ${row.id}`;
      counts.pulls_closed = (counts.pulls_closed ?? 0) + 1;
      const findings = await tx<{ id: string }[]>`
        select f.id from findings f join assets a on a.id = f.asset_id
        where a.key = ${pullAssetKey(repo.name, row.number)}
          and (f.status in ('open', 'awaiting_promotion') or (f.status = 'accepted_risk'
            and f.evidence ->> 'suppressed_by' = ${LICENSE_POLICY_MARK}))
          and (
            (f.source = 'scanner' and (
              f.rule_id like 'opengrep:%'
              or f.rule_id like 'gitleaks:%'
              or f.rule_id like 'panoptes:%'
              or f.rule_id like 'supply:%'
            ))
            or f.source = 'intel'
          )
          and not exists (select 1 from intake_entries e where e.finding_id = f.id)`;
      for (const finding of findings) {
        if (await closeFinding(tx, finding.id, at, CLOSE_PULL_CLOSED)) {
          counts.findings_closed = (counts.findings_closed ?? 0) + 1;
        }
      }
    }
    const rows = await tx`
      select id, number, state, head_sha, scanned_sha, updated_at, review_read_at
      from pull_requests where repo_id = ${repo.id}`;
    return new Map(
      rows.map((row) => {
        const parsed = storedPullSchema.parse(row);
        return [parsed.number, parsed];
      })
    );
  });
}

interface ScanOutcome {
  scanned: boolean;
  notRun?: string;
  created: number;
  closed: number;
}

async function scanPull(
  config: PullsConfig,
  ctx: Parameters<JobHandler>[1],
  repo: z.infer<typeof repoRowSchema>,
  slug: string,
  pull: PullSummary,
  at: Date
): Promise<ScanOutcome> {
  const listed = await pullFiles(config.github, slug, pull.number, ctx.signal);
  if (!listed.ok) return { scanned: false, notRun: listed.class, created: 0, closed: 0 };
  const maxFiles = config.maxFiles ?? PULL_FILES_READ_MAX;
  const maxBytes = config.maxBytes ?? PULL_BYTES_MAX;
  const work = await mkdtemp(path.join(config.scratchDir, 'pull-'));
  try {
    const tree = path.join(work, 'tree');
    const home = path.join(work, 'home');
    const out = path.join(work, 'out');
    const ignore = path.join(work, 'ignore');
    for (const dir of [tree, home, out, ignore]) await mkdir(dir, { mode: 0o700 });

    // The changed files' new contents, as plain files.
    const written: string[] = [];
    const texts = new Map<string, string>();
    const previousPaths = new Map<string, string>();
    const counts = {
      files_changed: listed.files.length,
      files_read: 0,
      files_skipped: 0,
      blobs_not_read: 0,
    };
    let bytes = 0;
    let truncated = listed.truncated;
    let intentDriftIncomplete = listed.truncated;
    let retry = false;
    for (const file of listed.files) {
      if (file.status === 'renamed' && file.previousPath !== null) {
        previousPaths.set(file.path, file.previousPath);
      }
      if (file.status === 'removed') continue;
      const isLockfile = detectLockfileKind(file.path) !== null;
      if (file.blobSha === null) {
        if (isLockfile) intentDriftIncomplete = true;
        continue;
      }
      if (skipReason({ path: file.path, size: 0, oid: file.blobSha }) !== undefined) {
        counts.files_skipped += 1;
        continue;
      }
      if (counts.files_read >= maxFiles || bytes >= maxBytes) {
        truncated = true;
        if (isLockfile) intentDriftIncomplete = true;
        continue;
      }
      if (retry) {
        counts.blobs_not_read += 1;
        if (isLockfile) intentDriftIncomplete = true;
        continue;
      }
      const blobMaxBytes = isLockfile ? MAX_LOCKFILE_BYTES : SCAN_FILE_MAX_BYTES;
      const blob = await readBlob(config.github, slug, file.blobSha, blobMaxBytes, ctx.signal);
      if (!blob.ok) {
        if (blob.class === 'too_large') {
          counts.files_skipped += 1;
          if (isLockfile) intentDriftIncomplete = true;
        } else {
          counts.blobs_not_read += 1;
          if (isLockfile) intentDriftIncomplete = true;
          if (blob.class === 'rate_limited') retry = true;
        }
        continue;
      }
      bytes += blob.bytes.byteLength;
      if (isStaticAnalysisRuleBuffer(file.path, blob.bytes)) {
        counts.files_skipped += 1;
        if (isLockfile) intentDriftIncomplete = true;
        continue;
      }
      texts.set(file.path, blob.bytes.toString('utf8'));
      counts.files_read += 1;
      // Keep oversized (>2 MB) lockfiles out of the code-scan tree so code engines are not bloated.
      if (blob.bytes.byteLength <= SCAN_FILE_MAX_BYTES) {
        const target = path.join(tree, file.path);
        await mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
        await writeFile(target, blob.bytes, { mode: 0o600 });
        written.push(file.path);
      }
    }
    // The changed files the engines do not see: too large, rule content, or no blob named. Reading
    // the same head again would not change that, so the scan can still be complete, but it closes
    // no finding in one of them.
    const inTree = new Set(written);
    const leftOut = listed.files.filter(
      (file) =>
        file.status !== 'removed' &&
        !inTree.has(file.path) &&
        skipReason({ path: file.path, size: 0, oid: '' }) === undefined
    );
    // A finding filed before a rename names the old path, so a renamed file counts under both.
    const underBothNames = (files: Iterable<string>): ReadonlySet<string> =>
      new Set([...files].flatMap((file) => [file, previousPaths.get(file) ?? file]));
    const unscanned = underBothNames(leftOut.map((file) => file.path));
    await writeFile(
      path.join(tree, OPENGREP_IGNORE_FILE),
      `${OPENGREP_IGNORE_LINES.join('\n')}\n`,
      { mode: 0o600 }
    );
    await ctx.heartbeat();

    const licences = licenceJudge(await effectiveLicensePolicy(ctx.db, { repo: repo.name }, at), {
      repo: repo.name,
      now: at,
    });
    const scanned = await scanTree(
      { ...config.scan, scratchDir: config.scratchDir },
      { tree, home, out, ignore },
      { paths: written },
      new Set(written),
      { signal: ctx.signal, heartbeat: ctx.heartbeat, licences },
      (check) => !WHOLE_TREE_CHECKS.has(check)
    );
    if (ctx.signal.aborted) throw new Error('the scan was stopped');

    // A secret counts only on a line the diff adds (the whole file when GitHub gave no diff).
    const added = new Map<string, Set<number> | null>(
      listed.files.map((file: ChangedFile) => [
        file.path,
        file.patch === null ? null : addedLines(file.patch),
      ])
    );
    const repoKey = `repo:${repo.name}`;
    const candidates = scanned.reports.filter((report) => {
      if (report.suppression !== null) return false;
      if (!report.rule_id.startsWith('gitleaks:')) return true;
      const lines = added.get(report.path);
      return lines === null || lines === undefined ? true : lines.has(report.line);
    });
    const prints = candidates.map((report) =>
      fingerprint({
        source: 'scanner',
        ruleId: report.rule_id,
        assetKey: repoKey,
        anchor: report.anchor,
      })
    );
    const onRepo = new Set(
      prints.length === 0
        ? []
        : (
            await ctx.db<{ fingerprint: string }[]>`
              select fingerprint from findings
              where fingerprint = any(${prints}::text[]) and status <> 'fixed'`
          ).map((row) => row.fingerprint)
    );
    const reports: PullReport[] = [];
    candidates.forEach((report, index) => {
      if (onRepo.has(prints[index] ?? '')) return;
      reports.push({
        source: 'scanner',
        rule_id: report.rule_id,
        title: report.title,
        severity: report.severity,
        anchor: report.anchor,
        path: report.path,
        location: { ...report.location, pull: pull.number, commit: pull.headSha },
        evidence: report.evidence,
        description: report.description,
        remediation: report.remediation,
      });
    });

    // 3. Added and bumped dependencies.
    const baseWatched = repo.branches.includes(pull.baseRef);
    const {
      changed: dependencies,
      baseInventory,
      unparsed,
      capped: dependenciesCapped,
    } = await changedDependencies(ctx.db, repo, pull, texts, previousPaths);
    // Judged for the pull request as a whole: a finding names only the last lockfile it was in.
    const dependenciesIncomplete =
      dependenciesCapped ||
      unparsed.size > 0 ||
      leftOut.some((file) => !texts.has(file.path) && parserFor(file.path) !== undefined);
    const deps = {
      dependencies_changed: dependencies.length,
      dependencies_incomplete: dependenciesIncomplete ? 1 : 0,
      base_watched: baseWatched ? 1 : 0,
    };
    let advisoryCount = 0;
    let osvNotRun = 0;
    if (dependencies.length > 0 && config.matchVersions !== undefined) {
      const outcome = await config.matchVersions(ctx.db, dependencies, ctx.signal);
      if (!outcome.ok) {
        osvNotRun = 1;
      } else {
        dependencies.forEach((dep, index) => {
          for (const advisory of outcome.matched[index] ?? []) {
            advisoryCount += 1;
            const safePkg = cutText(dep.package, 300);
            const safeVer = cutText(dep.version, 200);
            const safeFile = cutText(dep.file, 1_000);
            const safeKey = cutText(advisory.key, 200);
            reports.push({
              source: 'intel',
              rule_id: safeKey,
              title: cutText(
                `${safePkg} ${safeVer}, which this pull request brings in, is affected by ${safeKey}: ${advisory.title}`,
                500
              ),
              severity: advisory.severity,
              anchor: cutText(`${dep.ecosystem}/${safePkg}@${safeVer}`, 2_000),
              path: dep.file,
              location: {
                ecosystem: dep.ecosystem,
                package: safePkg,
                files: [safeFile],
                pull: pull.number,
              },
              evidence: {
                advisory: safeKey,
                aliases: [...advisory.aliases].slice(0, 50).map((a) => cutText(a, 100)),
                ecosystem: dep.ecosystem,
                package: safePkg,
                version: safeVer,
                previous_version: dep.previous === null ? null : cutText(dep.previous, 200),
                kev: advisory.kev,
                public_exploit: advisory.exploitSources.length > 0,
                exploit_sources: [...advisory.exploitSources].map((s) => cutText(s, 100)),
                range_checked: advisory.rangeChecked,
                fixed: [...advisory.fixed].map((f) => cutText(f, 200)),
              },
              description: cutText(advisory.summary ?? advisory.title, FIELD_TEXT_MAX),
              remediation: cutText(
                advisory.fixed.length === 0
                  ? 'No fixed version is published. Do not bring the package in, or replace it.'
                  : `Bring in a fixed version instead: ${advisory.fixed.join(', ')}.`,
                FIELD_TEXT_MAX
              ),
            });
          }
        });
      }
    }
    let registryReads = 0;
    let registryNotRun = 0;
    let registryCapped = false;
    if (dependencies.length > 0 && config.checkSupply !== undefined) {
      const checked = await config.checkSupply(dependencies, at, ctx.signal, licences);
      registryReads = checked.reads;
      registryNotRun = checked.notRun;
      registryCapped = checked.capped;
      for (const { dep, signal } of checked.signals) {
        reports.push({
          source: 'scanner',
          rule_id: signal.rule,
          title: signal.title,
          severity: signal.severity,
          anchor: `${dep.ecosystem}/${dep.package}@${dep.version}`,
          path: dep.file,
          location: {
            ecosystem: dep.ecosystem,
            package: dep.package,
            files: [dep.file],
            pull: pull.number,
          },
          evidence: signal.evidence,
          description: signal.description,
          remediation: signal.remediation,
        });
      }
    }

    // 3b. Deterministic offline supply-chain intent-drift pass over changed lockfiles & workflows.
    let intentDriftCount = 0;
    if (config.intentDrift !== false) {
      const driftFiles: PullChangedFileInput[] = [];
      for (const file of listed.files) {
        if (file.status === 'removed' || detectLockfileKind(file.path) === null) continue;
        const afterText = texts.get(file.path);
        if (afterText === undefined) continue;

        let beforeText: string | null = null;
        if (file.status === 'added') {
          beforeText = '';
        } else if (file.patch !== null) {
          beforeText = reconstructBeforeFromPatch(afterText, file.patch);
        }

        if (beforeText === null && pull.baseSha !== null && !retry) {
          const basePath =
            file.status === 'renamed' && file.previousPath !== null ? file.previousPath : file.path;
          const baseRead = await readFileAtRef(
            config.github,
            slug,
            basePath,
            pull.baseSha,
            MAX_LOCKFILE_BYTES,
            ctx.signal
          );
          if (baseRead.ok) {
            beforeText = baseRead.bytes.toString('utf8');
          } else {
            intentDriftIncomplete = true;
            if (baseRead.class === 'rate_limited') retry = true;
          }
        }

        driftFiles.push({
          path: file.path,
          ...(file.previousPath === null ? {} : { previousPath: file.previousPath }),
          status: file.status,
          patch: file.patch,
          afterText,
          ...(beforeText === null ? {} : { beforeText }),
        });
      }
      if (driftFiles.length > 0) {
        const driftOpts = typeof config.intentDrift === 'object' ? config.intentDrift : undefined;
        const driftReport = scanPullIntentDrift({
          files: driftFiles,
          baseInventory,
          baseWatched,
          pullContext: {
            author: pull.author,
            fromFork: pull.fromFork,
            headRef: pull.headRef,
            title: pull.title,
          },
          ...(driftOpts?.allowedRegistryHosts === undefined
            ? {}
            : { allowedRegistryHosts: driftOpts.allowedRegistryHosts }),
          ...(driftOpts?.trustedActionOwners === undefined
            ? {}
            : { trustedActionOwners: driftOpts.trustedActionOwners }),
          ...(driftOpts?.typosquatAllowlist === undefined
            ? {}
            : { typosquatAllowlist: driftOpts.typosquatAllowlist }),
        });
        if (driftReport.incomplete) intentDriftIncomplete = true;
        for (const finding of driftReport.findings) {
          intentDriftCount += 1;
          const safePkg = cutText(finding.package, 300);
          const safeFile = cutText(finding.file, 1_000);
          reports.push({
            source: 'scanner',
            rule_id: `supply:${finding.ruleId}`,
            title: cutText(finding.title, 500),
            severity: finding.severity,
            anchor: cutText(finding.anchor, 2_000),
            path: safeFile,
            location: sanitizeJsonRecord({
              ecosystem: finding.ecosystem,
              package: safePkg,
              files: [safeFile],
              ...(finding.line === null ? {} : { line: finding.line }),
              pull: pull.number,
            }),
            evidence: sanitizeJsonRecord({
              ...finding.evidence,
              cwes: [...finding.cwes],
            }),
            description: cutText(finding.description, FIELD_TEXT_MAX),
            remediation: cutText(finding.remediation, FIELD_TEXT_MAX),
          });
        }
      }
    }

    // 4. File on the pull request's own asset, parented to repo:<name>, and close gone findings.
    const enginesOk =
      ['ok', 'not_configured'].includes(scanned.outcomes.opengrep) &&
      ['ok', 'not_configured'].includes(scanned.outcomes.gitleaks);
    const failed =
      retry || counts.blobs_not_read > 0 || !enginesOk || osvNotRun > 0 || registryNotRun > 0;
    const capped = reports.length > PULL_FINDINGS_MAX;
    if (capped) reports.length = PULL_FINDINGS_MAX;
    const complete = !truncated && !failed && !capped && !registryCapped;
    const ref = `pull/${String(pull.number)}`;
    const result = await ctx.db.begin(async (tx) => {
      const asset = await pullRequestAsset(tx, repo.name, pull.number, at);
      const workspaces = await loadRepoWorkspaces(tx, repo.name);
      const filed = new Set<string>();
      let created = 0;
      for (const report of reports) {
        const workspace =
          report.path === undefined ? null : matchWorkspace(report.path, workspaces);
        const location = sanitizeJsonRecord(
          workspace === null ? report.location : { ...report.location, workspace }
        );
        const evidence = sanitizeJsonRecord(report.evidence);
        const outcome = await fileFinding(
          tx,
          at,
          {
            source: report.source,
            rule_id: report.rule_id,
            asset_key: asset.key,
            title: cutText(report.title, 500),
            severity: report.severity,
            anchor: cutText(report.anchor, 2_000),
            location,
            evidence,
            description: cutText(report.description, FIELD_TEXT_MAX),
            remediation: cutText(report.remediation, FIELD_TEXT_MAX),
            ref,
          },
          true
        );
        if (outcome.filed.created) created += 1;
        filed.add(outcome.filed.id);
      }
      let closed = 0;
      if (complete) {
        const unparsedFiles = underBothNames(unparsed);
        const opengrepErrorFiles = underBothNames(scanned.opengrepErrorPaths);
        const canClose = (
          source: string,
          ruleId: string,
          location: Record<string, unknown> | null
        ): boolean => {
          const filePath = location?.path;
          const isIn = (files: ReadonlySet<string>): boolean =>
            typeof filePath === 'string' && files.has(filePath);
          if (source === 'scanner') {
            if (/^(?:opengrep|gitleaks|panoptes):/.test(ruleId) && isIn(unscanned)) return false;
            if (ruleId.startsWith('opengrep:')) {
              return scanned.outcomes.opengrep === 'ok' && !isIn(opengrepErrorFiles);
            }
            if (ruleId.startsWith('gitleaks:')) return scanned.outcomes.gitleaks === 'ok';
            if (ruleId.startsWith('panoptes:licence-')) return !isIn(unparsedFiles);
            if (ruleId.startsWith('panoptes:')) return true;
            if (ruleId.startsWith('supply:intent-drift-')) {
              return config.intentDrift !== false && !intentDriftIncomplete;
            }
            if (ruleId.startsWith('supply:')) {
              return config.checkSupply !== undefined && !dependenciesIncomplete;
            }
            return false;
          }
          if (source === 'intel') {
            return config.matchVersions !== undefined && !dependenciesIncomplete;
          }
          return false;
        };
        const open = await tx<
          {
            id: string;
            source: string;
            rule_id: string;
            location: Record<string, unknown> | null;
            ecosystem: string | null;
            package: string | null;
            version: string | null;
          }[]
        >`
          select f.id, f.source, f.rule_id, f.location, f.evidence ->> 'ecosystem' as ecosystem,
                 f.evidence ->> 'package' as package, f.evidence ->> 'version' as version
          from findings f join assets a on a.id = f.asset_id
          where a.key = ${asset.key} and (f.status in ('open', 'awaiting_promotion')
              or (f.status = 'accepted_risk'
                and f.evidence ->> 'suppressed_by' = ${LICENSE_POLICY_MARK}))
            and (f.source = 'scanner' or f.source = 'intel')
            and not exists (select 1 from intake_entries e where e.finding_id = f.id)`;
        for (const row of open) {
          if (filed.has(row.id)) continue;
          if (!canClose(row.source, row.rule_id, row.location)) continue;
          const pkg = licencePackageOf(row.rule_id, row);
          const waiver = pkg === null ? null : licences.waived(pkg);
          if (waiver !== null) await acceptByLicensePolicy(tx, row.id, waiver, at);
          else if (await closeFinding(tx, row.id, at, CLOSE_NEW_HEAD)) closed += 1;
        }
      }
      // A pull request shows only what it changes, so it can't show that a rule matches nothing.
      await recordLicenseRuleUse(tx, licences.use(), at);
      const baseScanned = z
        .object({ complete: z.literal(true) })
        .safeParse(repo.scan_state[pull.baseRef]).success;
      const summary = {
        ...counts,
        ...deps,
        truncated: truncated ? 1 : 0,
        complete: complete ? 1 : 0,
        base_scanned: baseScanned ? 1 : 0,
        opengrep_ok: scanned.outcomes.opengrep === 'ok' ? 1 : 0,
        gitleaks_ok: scanned.outcomes.gitleaks === 'ok' ? 1 : 0,
        reported: candidates.length,
        already_on_repo: onRepo.size,
        advisories: advisoryCount,
        osv_not_run: osvNotRun,
        registry_reads: registryReads,
        registry_not_run: registryNotRun,
        intent_drift_findings: intentDriftCount,
        intent_drift_incomplete: intentDriftIncomplete ? 1 : 0,
        findings_capped: capped ? 1 : 0,
        findings: reports.length,
      };
      await tx`
        update pull_requests set scanned_at = ${at}, scan = ${tx.json(summary)}::jsonb,
          scanned_sha = ${failed ? tx`scanned_sha` : pull.headSha}
        where repo_id = ${repo.id} and number = ${pull.number}`;
      return { created, closed };
    });
    return failed
      ? { scanned: false, notRun: 'partial_retry', ...result }
      : { scanned: true, ...result };
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

/**
 * The dependencies and action pins a pull request's changed lockfiles and workflows add or bump,
 * against the base branch's inventory of the same file (all of them when the base is not watched).
 * `unparsed` holds the files that do not parse, and `capped` says that more than
 * DEPENDENCIES_MAX changed: the rest is missing from `changed`.
 */
async function changedDependencies(
  db: Sql,
  repo: { id: string; branches: string[] },
  pull: PullSummary,
  texts: ReadonlyMap<string, string>,
  previousPaths?: ReadonlyMap<string, string>
): Promise<{
  changed: ChangedDependency[];
  baseInventory: PullBaseInventoryItem[];
  unparsed: ReadonlySet<string>;
  capped: boolean;
}> {
  const unparsed = new Set<string>();
  const changed: ChangedDependency[] = [];
  const baseInventory: PullBaseInventoryItem[] = [];
  for (const [file, text] of texts) {
    const parser = parserFor(file);
    if (parser === undefined) continue;
    let items;
    try {
      items = parser(text);
    } catch {
      unparsed.add(file);
      continue;
    }
    const lookupPath = previousPaths?.get(file) ?? file;
    const base = repo.branches.includes(pull.baseRef)
      ? await db<{ ecosystem: string; package: string; version: string }[]>`
          select ecosystem, package, version from inventory_items
          where repo_id = ${repo.id} and branch = ${pull.baseRef} and source_path = ${lookupPath}
            and kind in ('dependency', 'action')`
      : [];
    for (const row of base) {
      baseInventory.push({
        ecosystem: row.ecosystem,
        package: row.package,
        version: row.version,
        sourcePath: lookupPath,
      });
    }
    const had = new Set(
      base.map((row) => JSON.stringify([row.ecosystem, row.package, row.version]))
    );
    const previous = new Map(
      base.map((row) => [JSON.stringify([row.ecosystem, row.package]), row.version])
    );
    for (const item of items) {
      if (item.kind !== 'dependency' && item.kind !== 'action') continue;
      if (had.has(JSON.stringify([item.ecosystem, item.package, item.version]))) continue;
      changed.push({
        ecosystem: item.ecosystem,
        package: item.package,
        version: item.version,
        previous: previous.get(JSON.stringify([item.ecosystem, item.package])) ?? null,
        file,
        direct: item.attrs?.direct === true,
        prod: item.scope !== 'dev',
      });
    }
  }
  return {
    changed: changed.slice(0, DEPENDENCIES_MAX),
    baseInventory,
    unparsed,
    capped: changed.length > DEPENDENCIES_MAX,
  };
}
