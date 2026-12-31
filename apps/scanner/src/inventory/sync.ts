// The `inventory.sync` job: fetches one branch of one watched repository, parses every lockfile and
// manifest it holds, and replaces that branch's inventory in one transaction. In the same
// transaction it files one CycloneDX bill per workspace folder through report intake, as the
// system with the channel `scanner` (see bill.ts), so the desk's workspace list and component
// index read what the scanner read as one more inventory stream, the way they read a CI upload.
//
// A file the inventory reads that cannot be read or parsed is counted as skipped, and the branch's
// sync is recorded as incomplete, so nothing that reads the inventory later takes it as whole. A
// fetch that fails leaves the previous snapshot as it was.

import path from 'node:path';
import {
  applyReport,
  branchSchema,
  ciemJob,
  codeScanJob,
  dspmJob,
  enqueueScanJob,
  fileFinding,
  isWatchableBranch,
  isWatchableUrl,
  matchJob,
  pqcScanJob,
  repoNameSchema,
  reportDigest,
  repositoryAsset,
  sbomGenerateJob,
} from '@panoptes/capabilities';
import { fingerprint } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { BILL_CHANNEL, EMPTY_BILL, billsOf, workspaceOf } from './bill.js';
import {
  type LanguageNotRead,
  type ManifestNeed,
  type NotParsed,
  isCmakeFile,
  isLockfile,
  languagesNotRead,
  manifestGaps,
  unreadLockfile,
  unreadManifests,
} from './coverage.js';
import { BLOB_MAX_BYTES, GitFailed, type TreeFile, fetchBranch } from './git.js';
import { PARSER_REVISION, type ParsedItem, parserFor, skippedPath } from './parse.js';
import { FileNotRead, fileReader } from './parse-pool.js';

/** How many paths the sync state and the coverage finding list. */
const NOT_PARSED_LISTED = 50;

/** The posture rule of the finding that lists what a branch's sync saw and did not read. */
export const NOT_PARSED_RULE = 'inventory:not_parsed';

const NOT_PARSED_REASONS: Record<NotParsed['reason'], string> = {
  unknown_lockfile: 'a lockfile of a kind the platform does not read',
  parse_error: 'a lockfile or manifest that could not be read',
  too_large: 'a file over the size the platform reads',
  no_lockfile: 'a package.json with dependencies and no lockfile beside or above it',
  unpinned: 'a pyproject.toml with unpinned dependencies and no lockfile beside or above it',
  unread_manifest: 'a manifest of an ecosystem the platform does not read',
};

/**
 * Files or closes the branch's coverage finding (`inventory:not_parsed`, medium, one per repository
 * and branch, anchored on the branch): filed when the sync saw a lockfile or manifest it did not
 * read, listing the paths, or source files of a language whose dependencies it reads no file of
 * (phase 6E), naming each with its file count; closed as fixed by the first sync that sees neither.
 */
async function recordCoverage(
  tx: TransactionSql,
  repoName: string,
  branch: string,
  commit: string,
  notParsed: readonly NotParsed[],
  languages: readonly LanguageNotRead[],
  at: Date,
  canClose: boolean
): Promise<{ findings_created: number; findings_closed: number }> {
  const assetKey = `repo:${repoName}`;
  if (notParsed.length === 0 && languages.length === 0) {
    if (!canClose) return { findings_created: 0, findings_closed: 0 };
    const id = fingerprint({
      source: 'posture',
      ruleId: NOT_PARSED_RULE,
      assetKey,
      anchor: branch,
    });
    const open = await tx<{ id: string }[]>`
      select id from findings where fingerprint = ${id} and status in ('open', 'awaiting_promotion')`;
    let closed = 0;
    for (const finding of open) {
      if (
        await closeFinding(
          tx,
          finding.id,
          at,
          `Closed as fixed by the scanner: the sync of ${branch} read every lockfile and manifest it saw.`
        )
      ) {
        closed += 1;
      }
    }
    return { findings_created: 0, findings_closed: closed };
  }
  await repositoryAsset(tx, repoName, at);
  const listed = notParsed.slice(0, NOT_PARSED_LISTED);
  const reasons = [...new Set(notParsed.map((entry) => entry.reason))].sort();
  const fileLine =
    notParsed.length === 0
      ? ''
      : `The sync of ${branch} saw ${String(notParsed.length)} lockfile or manifest ` +
        `${notParsed.length === 1 ? 'file' : 'files'} it did not read into the inventory ` +
        `(${reasons.map((reason) => NOT_PARSED_REASONS[reason]).join('; ')}). `;
  const languageLine =
    languages.length === 0
      ? ''
      : `It saw source files of ${languages
          .map(
            (entry) =>
              `${entry.language} (${String(entry.files)} ${entry.files === 1 ? 'file' : 'files'})`
          )
          .join(', ')}, whose dependencies the platform reads no file of. `;
  const filed = await fileFinding(tx, at, {
    source: 'posture',
    rule_id: NOT_PARSED_RULE,
    asset_key: assetKey,
    title: `Dependencies the inventory does not read on ${branch}`,
    severity: 'medium',
    anchor: branch,
    location: { branch, files: listed.map((entry) => cutText(entry.path, 1_000)) },
    evidence: {
      branch,
      commit: cutText(commit, 100),
      not_parsed: notParsed.length,
      reasons,
      paths: listed.map((entry) => ({ path: cutText(entry.path, 1_000), reason: entry.reason })),
      languages_not_read: languages.map((entry) => ({ ...entry })),
    },
    description:
      `${fileLine}${languageLine}The packages these pin or use are not matched against ` +
      'advisories, and the inventory of this branch is not whole.',
    remediation:
      'Commit a lockfile the platform reads beside each manifest listed (pnpm-lock.yaml, ' +
      'package-lock.json, yarn.lock, uv.lock or poetry.lock), or fix the file that does not ' +
      'parse. Dependencies of a language or manifest kind the platform does not read are not ' +
      'checked here: review them by hand, or vendor them where the code scan reads them.',
    ref: branch,
  });
  return { findings_created: filed.filed.created ? 1 : 0, findings_closed: 0 };
}

/** Bounds for one branch sync; defaults apply unless a test sets smaller values. */
export interface SyncLimits {
  /** The largest `ls-tree` listing read for one branch, in bytes. */
  treeBytes?: number;
  /** The most regular files kept from `ls-tree` for one branch. */
  treeFiles?: number;
  /** The most inventory, manifest and CMake blobs read from git in one branch sync. */
  files?: number;
  /** The most blob bytes read across all files in one branch sync. */
  readBytes?: number;
  /** The most inventory items stored for one branch. */
  rows?: number;
  /** How long the parser thread may spend on one file, in milliseconds. */
  parseTimeoutMs?: number;
  /** Heap limit of the parser thread, in megabytes. */
  parseHeapMb?: number;
}

export interface SyncConfig {
  /** Where checkouts are made; a fresh directory per job, removed when it ends. */
  scratchDir: string;
  /** The read-only GitHub token, read when a job starts; undefined when there is none. */
  token: () => Promise<string | undefined>;
  /** The most one fetched branch may hold on the scratch volume. */
  checkoutMaxBytes?: number;
  /** Optional bounds overriding the defaults for one branch sync. */
  limits?: SyncLimits;
  /** When true (intel engine enabled), enqueue `intel.match` after a written branch sync. */
  queueIntelMatch?: boolean;
  /** When true (code engine enabled), enqueue `code.scan` when a watched branch advances commits. */
  queueCodeScan?: boolean;
  /** When true (ciem engine enabled), enqueue `ciem.scan` when the primary branch advances commits. */
  queueCiemScan?: boolean;
  /** When true (dspm engine enabled), enqueue `dspm.scan` when the primary branch advances commits. */
  queueDspmScan?: boolean;
  /** When true (pqc engine enabled), enqueue `pqc.scan` when a watched branch advances commits. */
  queuePqcScan?: boolean;
  /** When true (syft engine enabled), enqueue `sbom.generate` when a watched branch advances commits. */
  queueSbomGenerate?: boolean;
  /** Cooldown window in ms per (repo, kind) for commit-triggered scans (defaults to 10 minutes). */
  commitTriggerCooldownMs?: number;
  now?: () => Date;
}

/** Per-(repo, kind) cooldown window so rapid merge trains batch cleanly without flooding scan_jobs. */
export const COMMIT_TRIGGER_COOLDOWN_MS = 10 * 60_000;

/** How many inventory rows one insert statement carries. */
const INSERT_CHUNK = 1_000;
/** The longest file path the inventory keeps (the table's CHECK allows 1000). */
const PATH_MAX = 1_000;
/** The most blobs read from git in one branch sync. */
export const FILES_MAX = 5_000;
/** The most blob bytes read across all files in one branch sync. */
export const BRANCH_READ_MAX_BYTES = 256 * 1024 * 1024;
/** The most inventory items kept for one branch. */
export const ROWS_MAX = 100_000;
/** Fixed errors when a branch passes FILES_MAX, BRANCH_READ_MAX_BYTES or ROWS_MAX. */
export const TOO_MANY_FILES = 'the branch has more inventory files than the scanner reads';
export const TOO_MUCH_TEXT = 'the branch has more inventory file text than the scanner reads';
export const TOO_MANY_ROWS = 'the branch has more inventory items than the scanner keeps';

class SyncBoundError extends Error {}

const payloadSchema = z.object({ repo: repoNameSchema, branch: branchSchema });

const branchSyncStateSchema = z.object({
  commit: z.string(),
  complete: z.boolean(),
  files_skipped: z.int().min(0),
  items: z.int().min(0).optional(),
  // Absent from a state an earlier release left: optional, so its commit still counts as read.
  parser_revision: z.int().optional(),
});

function priorCompleteBranchSync(
  syncState: Record<string, unknown>,
  branch: string
): z.output<typeof branchSyncStateSchema> | null {
  const parsed = branchSyncStateSchema.safeParse(syncState[branch]);
  return parsed.success ? parsed.data : null;
}

const repoRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  url: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
  sync_state: z.record(z.string(), z.unknown()),
});

/** What filing the bills of one branch came to. */
interface Filed {
  receipts_filed: number;
  receipts_reused: number;
  receipts_refused: number;
  /** Workspaces given no receipt this time because a file of theirs could not be read. */
  receipts_held: number;
  sbom_components: number;
  sbom_components_skipped: number;
  sbom_workspaces_skipped: number;
  sbom_too_large: number;
}

/**
 * Files the branch's bills through report intake, as the system. Each bill is saved under its
 * own savepoint: one intake refuses (a component asset a person retired, say) is counted and
 * leaves the inventory and the other bills in place. A workspace that had a scanner bill on
 * this branch and holds no component now gets an empty one, so its series stops naming
 * packages. A workspace that is still there but has no bill this time (too large, or nothing
 * intake accepts) is left as it was: an empty receipt would say it holds nothing.
 *
 * A workspace in `unread` had a file this sync could not read (a lockfile with a merge conflict
 * marker, one over the size bound, a blob git could not give). What the sync holds of it is not
 * the whole of it, so it gets no receipt at all this time, neither an empty one nor one built from
 * the files that did parse: its last receipt stands until every file of it is read again. The
 * coverage finding names the file.
 */
async function fileBills(
  tx: TransactionSql,
  repository: string,
  branch: string,
  commit: string,
  rows: readonly Row[],
  unread: ReadonlySet<string>,
  at: Date
): Promise<Filed> {
  const built = billsOf(rows);
  const held = new Set<string>();
  const whole = (workspace: string): boolean => {
    if (!unread.has(workspace)) return true;
    held.add(workspace);
    return false;
  };
  const filed: Filed = {
    receipts_filed: 0,
    receipts_reused: 0,
    receipts_refused: 0,
    receipts_held: 0,
    sbom_components: 0,
    sbom_components_skipped: built.skippedComponents,
    sbom_workspaces_skipped: built.skippedWorkspaces,
    sbom_too_large: built.tooLarge,
  };
  const current = new Set(built.present);
  // The scanner's own receipts only. Intake keeps the channel name for the system now, but a
  // database can hold a receipt a person or a pipeline filed under it before that. Theirs are
  // never answered with an empty bill.
  const earlier = await tx<{ workspace: string }[]>`
    select workspace from (
      select distinct on (workspace) workspace, count from intake_reports
      where repository = ${repository} and branch = ${branch} and format = 'cyclonedx'
        and channel = ${BILL_CHANNEL} and actor_kind = 'system'
      order by workspace, created_at desc, id desc
    ) latest where count > 0`;
  const gone = earlier
    .map((row) => row.workspace)
    .filter((workspace) => !current.has(workspace) && whole(workspace))
    .map((workspace) => ({ workspace, components: 0, report: EMPTY_BILL }));
  const bills = built.bills.filter((bill) => whole(bill.workspace));
  filed.receipts_held = held.size;
  for (const bill of [...bills, ...gone]) {
    const input = {
      repository,
      workspace: bill.workspace,
      branch,
      commit_sha: commit,
      channel: BILL_CHANNEL,
      report: bill.report,
    };
    try {
      const saved = await tx.savepoint((inner) =>
        applyReport(inner, { kind: 'system' }, at, { ...input, digest: reportDigest(input) })
      );
      if (saved.reused) filed.receipts_reused += 1;
      else filed.receipts_filed += 1;
      filed.sbom_components += bill.components;
    } catch {
      filed.receipts_refused += 1;
    }
  }
  return filed;
}

interface Row extends ParsedItem {
  source_path: string;
}

export function inventorySync(config: SyncConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    const { repo: name, branch } = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`
      select id, name, url, branches, enabled, sync_state from repos where name = ${name}`;
    if (found[0] === undefined) return { skipped: 1 };
    const repo = repoRowSchema.parse(found[0]);
    if (!repo.enabled || !repo.branches.includes(branch)) return { skipped: 1 };
    if (!isWatchableUrl(repo.url)) {
      throw new Error('the repository location is not one the platform fetches');
    }

    // Read for this run only, and only when the repository is one git sends it to. A file
    // that cannot be used fails the job with a fixed message before anything is fetched.
    const token = repo.url.startsWith('https://github.com/') ? await config.token() : undefined;
    const limits = config.limits ?? {};
    const fetched = await fetchBranch({
      scratchDir: config.scratchDir,
      url: repo.url,
      branch,
      signal: ctx.signal,
      ...(token === undefined ? {} : { token }),
      ...(config.checkoutMaxBytes === undefined ? {} : { maxBytes: config.checkoutMaxBytes }),
      ...(limits.treeBytes === undefined ? {} : { maxTreeBytes: limits.treeBytes }),
      ...(limits.treeFiles === undefined ? {} : { maxTreeFiles: limits.treeFiles }),
    });
    const reader = fileReader({
      signal: ctx.signal,
      ...(limits.parseTimeoutMs === undefined ? {} : { timeoutMs: limits.parseTimeoutMs }),
      ...(limits.parseHeapMb === undefined ? {} : { heapMb: limits.parseHeapMb }),
    });
    try {
      await ctx.heartbeat();
      const maxFiles = limits.files ?? FILES_MAX;
      const maxReadBytes = limits.readBytes ?? BRANCH_READ_MAX_BYTES;
      const maxRows = limits.rows ?? ROWS_MAX;
      const rows: Row[] = [];
      let files = 0;
      let skipped = 0;
      let blobsRead = 0;
      let bytesRead = 0;
      const notParsed: NotParsed[] = [];
      // The workspaces with a file this sync could not read: fileBills gives them no receipt.
      const unreadWorkspaces = new Set<string>();
      const unread = (file: TreeFile): void => {
        const workspace = workspaceOf(file.path);
        if (workspace !== undefined) unreadWorkspaces.add(workspace);
      };
      const storablePath = (file: TreeFile): boolean =>
        file.path.length <= PATH_MAX && file.path.isWellFormed();
      const isFileFailure = (error: unknown): boolean =>
        !ctx.signal.aborted &&
        (error instanceof GitFailed || (error instanceof FileNotRead && error.why !== 'stopped'));
      const byPath = new Map(fetched.files.map((file) => [file.path, file]));
      const readText = async (file: TreeFile): Promise<string> => {
        if (ctx.signal.aborted) throw new Error('the sync was stopped');
        blobsRead += 1;
        if (blobsRead > maxFiles) throw new SyncBoundError(TOO_MANY_FILES);
        if (bytesRead + file.size > maxReadBytes) throw new SyncBoundError(TOO_MUCH_TEXT);
        const buffer = await fetched.read(file.oid);
        bytesRead += buffer.length;
        if (bytesRead > maxReadBytes) throw new SyncBoundError(TOO_MUCH_TEXT);
        if (blobsRead % 50 === 0) await ctx.heartbeat();
        return buffer.toString('utf8');
      };
      const lockfiles = fetched.files.filter((file) => isLockfile(file.path));
      let lockfilesParsed = 0;
      // Only what manifestGaps and unreadManifests need: never keep manifest or CMake texts.
      const manifests: { path: string; need: ManifestNeed }[] = [];
      const cmakeFetch = new Map<string, boolean>();
      for (const file of fetched.files) {
        if (ctx.signal.aborted) throw new Error('the sync was stopped');
        const parser = parserFor(file.path);
        const base = path.posix.basename(file.path);
        if (parser === undefined) {
          if (!storablePath(file)) continue;
          if (isCmakeFile(file.path) && !skippedPath(file.path) && file.size <= BLOB_MAX_BYTES) {
            try {
              const text = await readText(file);
              cmakeFetch.set(file.path, await reader.fetches(text));
            } catch (error) {
              if (!isFileFailure(error)) throw error;
            }
          }
          if (unreadLockfile(file.path)) {
            notParsed.push({ path: file.path, reason: 'unknown_lockfile' });
          } else if (base === 'pyproject.toml' && !skippedPath(file.path)) {
            if (file.size > BLOB_MAX_BYTES) {
              notParsed.push({ path: file.path, reason: 'too_large' });
            } else {
              try {
                const text = await readText(file);
                manifests.push({ path: file.path, need: await reader.need(file.path, text) });
              } catch (error) {
                if (!isFileFailure(error)) throw error;
                manifests.push({ path: file.path, need: 'unreadable' });
              }
            }
          }
          continue;
        }
        files += 1;
        if (file.size > BLOB_MAX_BYTES || !storablePath(file)) {
          skipped += 1;
          unread(file);
          if (storablePath(file)) notParsed.push({ path: file.path, reason: 'too_large' });
          continue;
        }
        let items: ParsedItem[] | undefined;
        try {
          const text = await readText(file);
          // A yarn lockfile is told apart into prod and dev by the manifest beside it.
          const sibling =
            base === 'yarn.lock'
              ? byPath.get(path.posix.join(path.posix.dirname(file.path), 'package.json'))
              : undefined;
          const manifest =
            sibling === undefined || sibling.size > BLOB_MAX_BYTES
              ? undefined
              : await readText(sibling);
          const parsed = await reader.items(file.path, text, manifest);
          if (base === 'package.json') {
            manifests.push({ path: file.path, need: await reader.need(file.path, text) });
          }
          items = parsed;
        } catch (error) {
          if (!isFileFailure(error)) throw error;
          skipped += 1;
          unread(file);
          notParsed.push({ path: file.path, reason: 'parse_error' });
        }
        if (items !== undefined) {
          if (rows.length + items.length > maxRows) throw new SyncBoundError(TOO_MANY_ROWS);
          for (const item of items) {
            rows.push({ ...item, source_path: file.path });
          }
          if (isLockfile(file.path)) lockfilesParsed += 1;
        }
      }
      notParsed.push(
        ...manifestGaps(
          lockfiles.map((file) => file.path),
          manifests
        )
      );
      const treePaths = fetched.files.filter(storablePath).map((file) => file.path);
      notParsed.push(...unreadManifests(treePaths, (filePath) => cmakeFetch.get(filePath)));
      notParsed.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
      const languages = languagesNotRead(treePaths);
      if (ctx.signal.aborted) throw new Error('the sync was stopped');

      const at = now();
      const state = {
        commit: fetched.commit,
        parser_revision: PARSER_REVISION,
        synced_at: at.toISOString(),
        files,
        items: rows.length,
        files_skipped: skipped,
        lockfiles_seen: lockfiles.length,
        lockfiles_parsed: lockfilesParsed,
        not_parsed: notParsed.length,
        not_parsed_paths: notParsed.slice(0, NOT_PARSED_LISTED).map((entry) => entry.path),
        languages_not_read: languages,
        // Every file of a kind the platform reads was read. What it does not read at all is in
        // not_parsed instead, so one manifest it cannot read never stops findings closing.
        complete: skipped === 0,
      };
      let coverage = { findings_created: 0, findings_closed: 0 };
      let filed: Filed | undefined;
      let inventoryUnchanged = false;
      let commitChanged = false;
      let isPrimaryBranch = false;
      const written = await ctx.db.begin(async (tx) => {
        // The repository may have been removed, paused, or the branch dropped since the fetch began.
        const live = await tx<
          { enabled: boolean; branches: string[]; sync_state: Record<string, unknown> }[]
        >`
          select enabled, branches, sync_state from repos where id = ${repo.id} for update`;
        if (live[0] === undefined || !live[0].enabled || !live[0].branches.includes(branch)) {
          return false;
        }
        const prior = priorCompleteBranchSync(live[0].sync_state, branch);
        commitChanged = prior === null || prior.commit !== fetched.commit;
        const watchable = live[0].branches.filter(isWatchableBranch);
        const primary = watchable.includes('staging') ? 'staging' : watchable[0];
        isPrimaryBranch = primary === branch;
        let skipRewrite = false;
        if (
          prior !== null &&
          prior.commit === fetched.commit &&
          // Rows another revision of the parsers read can hold a name or scope this one corrects.
          prior.parser_revision === PARSER_REVISION &&
          prior.complete &&
          prior.files_skipped === 0 &&
          skipped === 0
        ) {
          const [existing] = await tx<{ total: number; matching: number }[]>`
            select count(*)::int as total,
                   count(*) filter (where commit_sha = ${fetched.commit})::int as matching
            from inventory_items
            where repo_id = ${repo.id} and branch = ${branch}`;
          if (existing?.total === rows.length && existing.matching === rows.length) {
            skipRewrite = true;
          }
        }
        inventoryUnchanged = skipRewrite;
        if (!skipRewrite) {
          await tx`delete from inventory_items where repo_id = ${repo.id} and branch = ${branch}`;
          for (let start = 0; start < rows.length; start += INSERT_CHUNK) {
            const chunk = rows.slice(start, start + INSERT_CHUNK).map((row) => ({
              ecosystem: row.ecosystem,
              kind: row.kind,
              package: row.package,
              version: row.version,
              source_path: row.source_path,
              attrs: row.attrs ?? {},
              scope: row.scope ?? 'unknown',
            }));
            await tx`
              insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package,
                                           version, source_path, attrs, synced_at, scope)
              select ${repo.id}, ${branch}, ${fetched.commit}, x.ecosystem, x.kind, x.package,
                     x.version, x.source_path, x.attrs, ${at}, x.scope
              from jsonb_to_recordset(${tx.json(chunk)}::jsonb)
                as x(ecosystem text, kind text, package text, version text, source_path text,
                     attrs jsonb, scope text)`;
          }
        }
        await tx`
          update repos set sync_state = sync_state || jsonb_build_object(${branch}::text, ${tx.json(state)}::jsonb)
          where id = ${repo.id}`;
        coverage = await recordCoverage(
          tx,
          repo.name,
          branch,
          fetched.commit,
          notParsed,
          languages,
          at,
          skipped === 0
        );
        filed = await fileBills(tx, repo.name, branch, fetched.commit, rows, unreadWorkspaces, at);
        return true;
      });
      if (!written) return { skipped: 1 };
      if (config.queueIntelMatch === true) {
        await enqueueScanJob(
          { db: ctx.db, actor: { kind: 'system' }, now: at },
          matchJob(repo.name)
        );
      }
      let triggeredScans = 0;
      if (commitChanged) {
        const candidates = [
          ...(config.queueCodeScan === true ? [codeScanJob(repo.name, branch)] : []),
          ...(config.queuePqcScan === true ? [pqcScanJob(repo.name, branch)] : []),
          ...(config.queueSbomGenerate === true ? [sbomGenerateJob(repo.name, branch)] : []),
          ...(isPrimaryBranch && config.queueCiemScan === true ? [ciemJob(repo.name, branch)] : []),
          ...(isPrimaryBranch && config.queueDspmScan === true ? [dspmJob(repo.name, branch)] : []),
        ];
        if (candidates.length > 0) {
          const cooldownMs = config.commitTriggerCooldownMs ?? COMMIT_TRIGGER_COOLDOWN_MS;
          const cooldownSince = new Date(at.getTime() - cooldownMs);
          const candidateKinds = candidates.map((candidate) => candidate.kind);
          const recent = await ctx.db<{ kind: string; latest_created_at: Date }[]>`
            select kind, max(created_at) as latest_created_at from scan_jobs
            where kind = any(${candidateKinds}::text[])
              and payload ->> 'repo' = ${repo.name}
              and payload ->> 'branch' = ${branch}
              and created_at > ${cooldownSince}
            group by kind`;
          const latestByKind = new Map(recent.map((row) => [row.kind, row.latest_created_at]));
          for (const candidate of candidates) {
            const latestCreatedAt = latestByKind.get(candidate.kind);
            const jobToEnqueue =
              latestCreatedAt === undefined
                ? candidate
                : { ...candidate, run_after: new Date(latestCreatedAt.getTime() + cooldownMs) };
            const enqueued = await enqueueScanJob(
              { db: ctx.db, actor: { kind: 'system' }, now: at },
              jobToEnqueue
            );
            if (!enqueued.deduplicated) triggeredScans += 1;
          }
        }
      }
      return {
        files,
        items: rows.length,
        items_unchanged: inventoryUnchanged,
        commit_changed: commitChanged ? 1 : 0,
        triggered_scans: triggeredScans,
        files_skipped: skipped,
        lockfiles_seen: lockfiles.length,
        lockfiles_parsed: lockfilesParsed,
        not_parsed: notParsed.length,
        languages_not_read: languages.length,
        ...coverage,
        ...filed,
      };
    } finally {
      await reader.close();
      await fetched.cleanup();
    }
  };
}
