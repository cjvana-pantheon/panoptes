// The `history.scan` job: gitleaks over the commit history of a watched repository's branches, for
// secrets that a commit added, whether or not the tree still holds them. The branches are fetched
// with their whole history into one bare repository (the token handled as the inventory sync does:
// a header set through git's environment, never an argument or a URL). gitleaks runs in git mode
// over a log range: per branch, the commits after the last one read (repos.history_state), with
// every branch's last-read commit excluded, so a commit main already read is not read again for
// staging. A branch whose last-read commit is no longer in it (rewritten) is read again from the
// start. The commits are read in chunks of at most HISTORY_CHUNK_COMMITS (oldest first, in
// topological order, so a chunk's ancestors are all in it or read before), and the cursor moves after
// each chunk; a run stops when its time budget is spent and the next run goes on from there.
//
// A finding is filed on `repo:<name>` with rule `history:<gitleaks rule>` (not `gitleaks:`, which the
// code scan closes when the tree no longer holds it), anchored on the path and the secret's redacted
// form, with the commit and its date. Whether the secret is still in the branch's current tree (the
// same file at the head) or only in the history is decided while the report is in memory; only the
// redacted form (at most four leading characters and the length) is kept. History findings are
// never closed by a scan: removing a file does not remove the secret from the history, so a person
// closes one once the secret is rotated. The platform never tests a found credential against its
// provider.

import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import path from 'node:path';
import {
  HISTORY_SCAN,
  fileFinding,
  isWatchableBranch,
  isWatchableUrl,
  repoNameSchema,
  repositoryAsset,
  setStatus,
} from '@panoptes/capabilities';
import { fingerprint } from '@panoptes/core';
import { z } from 'zod';
import { cutText } from '../close.js';
import { recordScanEngineRun, safeEngineErrorReason } from '../engine-health.js';
import { fetchHistory } from '../inventory/git.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { readReport, runEngine } from './engine.js';
import { GITLEAKS_TIMEOUT_MS, GITLEAKS_VERSION, redactedPrefix } from './gitleaks.js';
import {
  DEFAULT_PUBLIC_VALUES,
  type PublicValue,
  type SecretFormat,
  judgeSecret,
  publicDigests,
  secretFormat,
  valueDigest,
} from './secrets.js';
import {
  COMMENT_SUPPRESSION_GONE,
  evaluateSuppression,
  loadActiveSuppressions,
  readPriorSuppressionState,
  recordSuppressionHits,
} from './suppressions.js';
import { loadRepoWorkspaces, matchWorkspace } from './workspaces.js';

/** The most commits one gitleaks run reads. */
export const HISTORY_CHUNK_COMMITS = 2_000;
/** How long one history scan reads before it leaves the rest to the next run. */
export const HISTORY_BUDGET_MS = 20 * 60_000;
/** How long fetching a repository's whole history may take. */
export const HISTORY_FETCH_TIMEOUT_MS = 20 * 60_000;
/** The most findings one history scan files. */
const HISTORY_FINDINGS_MAX = 5_000;
/** The longest description fileFinding accepts. */
const FIELD_TEXT_MAX = 10_000;

export interface HistoryConfig {
  scratchDir: string;
  /** The read-only GitHub token, read when a job starts; undefined when there is none. */
  token?: () => Promise<string | undefined>;
  /** The gitleaks program; omit to leave the job unrun. */
  gitleaks?: { command: string };
  publicValues?: readonly PublicValue[];
  chunkCommits?: number;
  budgetMs?: number;
  gitleaksTimeoutMs?: number;
  /** Maximum findings filed per run before pausing without advancing history_state. */
  maxFindings?: number;
  /** Maximum bytes fetched into the bare scratch repository. */
  checkoutMaxBytes?: number;
  now?: () => Date;
}

const payloadSchema = z.object({ repo: repoNameSchema });

const repoRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  url: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
  history_state: z.record(z.string(), z.unknown()),
});

const COMMIT_HASH = /^[0-9a-f]{40,64}$/;
const cursorSchema = z
  .object({
    commit: z.string().regex(COMMIT_HASH),
    frontier: z.array(z.string().regex(COMMIT_HASH)).max(256).optional(),
  })
  .loose();

const leakSchema = z.object({
  RuleID: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/),
  Description: z.string().optional(),
  StartLine: z.int().min(0),
  File: z.string().min(1).max(1_000),
  Secret: z.string().min(1),
  Commit: z.string().regex(/^[0-9a-f]{40,64}$/),
  Date: z.string().max(40),
});

/** One secret a commit added, with no secret in it. */
interface HistoryHit {
  rule: string;
  description: string | null;
  path: string;
  line: number;
  commit: string;
  date: string;
  prefix: string;
  length: number;
  inTree: boolean;
  skip: boolean;
  format: SecretFormat | null;
  severity: 'high' | 'medium' | 'low';
  reason: string;
}

/**
 * Reads a gitleaks git-mode report into hits that hold no secret: leaks are grouped by path so
 * at most one current-tree file Buffer is held in memory at a time (preventing multi-GiB heap
 * spikes on large repositories). Each secret is judged and compared with the file at `head`, then
 * dropped. A leak of another shape, with NUL bytes, or with a path leaving the repo is malformed.
 */
async function judgeLeaks(
  report: unknown,
  publicValues: ReturnType<typeof publicDigests>,
  current: (filePath: string) => Promise<Buffer | undefined>
): Promise<{ hits: HistoryHit[]; malformed: number }> {
  if (!Array.isArray(report)) throw new Error('the gitleaks report is not a list');
  const byFile = new Map<string, z.infer<typeof leakSchema>[]>();
  let malformed = 0;
  for (const raw of report) {
    const leak = leakSchema.safeParse(raw);
    if (!leak.success || leak.data.File.includes('\0') || !leak.data.File.isWellFormed()) {
      malformed += 1;
      continue;
    }
    const file = path.posix.normalize(leak.data.File);
    if (
      file === '' ||
      file === '.' ||
      file === '..' ||
      file.startsWith('/') ||
      file.startsWith('../')
    ) {
      malformed += 1;
      continue;
    }
    const list = byFile.get(file) ?? [];
    list.push(leak.data);
    byFile.set(file, list);
  }
  const hits: HistoryHit[] = [];
  for (const [file, fileLeaks] of byFile) {
    const currentBytes = await current(file);
    for (const leak of fileLeaks) {
      const secret = leak.Secret;
      const format = secretFormat(secret);
      const judged = judgeSecret({
        rule: leak.RuleID,
        path: file,
        format,
        publicKind:
          publicValues.size === 0 ? null : (publicValues.get(valueDigest(secret)) ?? null),
      });
      hits.push({
        rule: leak.RuleID,
        description: leak.Description?.trim() ?? null,
        path: file,
        line: leak.StartLine,
        commit: leak.Commit,
        date: leak.Date,
        prefix: cutText(redactedPrefix(secret), 16),
        length: [...secret].length,
        inTree: currentBytes !== undefined && currentBytes.includes(secret, 0, 'utf8'),
        skip: judged.action === 'skip',
        format,
        severity: judged.action === 'skip' ? 'low' : judged.severity,
        reason: judged.action === 'skip' ? '' : judged.reason,
      });
    }
  }
  return { hits, malformed };
}

export function historyScan(config: HistoryConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  const chunkCommits = config.chunkCommits ?? HISTORY_CHUNK_COMMITS;
  const budgetMs = config.budgetMs ?? HISTORY_BUDGET_MS;
  const maxFindings = config.maxFindings ?? HISTORY_FINDINGS_MAX;
  const digests = publicDigests(config.publicValues ?? DEFAULT_PUBLIC_VALUES);
  return async (job, ctx) => {
    const started = performance.now();
    const { repo: name } = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`
      select id, name, url, branches, enabled, history_state from repos where name = ${name}`;
    if (found[0] === undefined) return { skipped: 1 };
    const repo = repoRowSchema.parse(found[0]);
    if (!repo.enabled) return { skipped: 1 };
    if (config.gitleaks === undefined) return { not_run: 1 };
    if (!isWatchableUrl(repo.url)) {
      throw new Error('the repository location is not one the scanner fetches');
    }
    const startedAt = now();
    const token = await config.token?.();
    const branches = repo.branches.filter(isWatchableBranch);
    const work = await mkdtemp(path.join(config.scratchDir, 'history-scan-'));
    const counts = {
      branches: branches.length,
      commits_scanned: 0,
      chunks: 0,
      secrets_found: 0,
      secrets_public: 0,
      suppressed_by_workspace: 0,
      in_tree: 0,
      history_only: 0,
      findings_created: 0,
      full_rescans: 0,
      malformed: 0,
      complete: 1,
    };
    try {
      const home = path.join(work, 'home');
      const out = path.join(work, 'out');
      const ignore = path.join(work, 'ignore');
      for (const dir of [home, out, ignore]) await mkdir(dir, { mode: 0o700 });
      // The fetch has its own bound; the reading budget starts once it is done, so a slow fetch
      // never leaves a run with no time to read.
      const fetched = await fetchHistory({
        scratchDir: work,
        url: repo.url,
        branches,
        signal: AbortSignal.any([ctx.signal, AbortSignal.timeout(HISTORY_FETCH_TIMEOUT_MS)]),
        ...(token === undefined ? {} : { token }),
        ...(config.checkoutMaxBytes === undefined ? {} : { maxBytes: config.checkoutMaxBytes }),
      });
      const readingStarted = performance.now();
      try {
        await ctx.heartbeat();
        // Maximal frontier commits already scanned per branch (monotonic across multi-parent merges).
        const frontiers = new Map<string, Set<string>>();
        for (const branch of branches) {
          const stored = cursorSchema.safeParse(repo.history_state[branch]);
          const head = fetched.heads.get(branch);
          if (!stored.success || head === undefined) continue;
          const savedTips =
            stored.data.frontier !== undefined && stored.data.frontier.length > 0
              ? stored.data.frontier
              : [stored.data.commit];
          let allAncestors = true;
          for (const tip of savedTips) {
            if (!(await fetched.isAncestor(tip, head))) {
              allAncestors = false;
              break;
            }
          }
          if (allAncestors) {
            frontiers.set(branch, new Set(savedTips));
          } else {
            // Rewritten: at least one prior frontier commit is no longer in the branch.
            counts.full_rescans += 1;
          }
        }
        const allExcludes = (): string[] => {
          const set = new Set<string>();
          for (const tips of frontiers.values()) {
            for (const tip of tips) set.add(tip);
          }
          return [...set].map((commit) => `^${commit}`);
        };
        let filed = 0;
        for (const branch of branches) {
          const head = fetched.heads.get(branch);
          if (head === undefined) continue;
          for (;;) {
            if (ctx.signal.aborted) throw new Error('the scan was stopped');
            const remaining = budgetMs - (performance.now() - readingStarted);
            if (remaining <= 0) {
              counts.complete = 0;
              break;
            }
            const excludes = allExcludes();
            const pending = await fetched.revListWithParents([head, ...excludes]);
            if (pending.length === 0) {
              frontiers.set(branch, new Set([head]));
              await ctx.db`
                update repos set history_state = history_state || jsonb_build_object(
                  ${branch}::text, jsonb_build_object('commit', ${head}::text,
                    'frontier', ${ctx.db.json([head])}::jsonb,
                    'scanned_at', ${now().toISOString()}::text, 'commits', 0))
                where id = ${repo.id}
                  and coalesce(history_state -> ${branch} ->> 'commit', '') <> ${head}`;
              break;
            }
            const chunk = pending.slice(0, chunkCommits);
            const end: string = chunk[chunk.length - 1]?.commit ?? head;
            // Exact maximal tips of `chunk`: commits with no child inside `chunk`.
            // Because `pending` is --topo-order --reverse, every commit in `chunk` is reachable
            // from `chunkTips` and NOT reachable from `excludes` - eliminating cursor oscillation
            // and skipped fork commits across multi-parent merges.
            const parentSet = new Set<string>();
            for (const item of chunk) {
              for (const p of item.parents) parentSet.add(p);
            }
            const chunkTips = chunk
              .map((item) => item.commit)
              .filter((commit) => !parentSet.has(commit));
            const effectiveTips = chunkTips.length > 0 ? chunkTips : [end];
            const report = path.join(out, 'history.json');
            const exit = await runEngine({
              command: config.gitleaks.command,
              args: [
                'git',
                fetched.dir,
                `--log-opts=${[...effectiveTips, ...excludes].join(' ')}`,
                '--gitleaks-ignore-path',
                ignore,
                '--ignore-gitleaks-allow',
                '--no-banner',
                '--no-color',
                '--log-level',
                'error',
                '--max-target-megabytes',
                '2',
                '--report-format',
                'json',
                '--report-path',
                report,
                '--exit-code',
                '0',
              ],
              cwd: ignore,
              home,
              timeoutMs: Math.max(
                1_000,
                Math.min(config.gitleaksTimeoutMs ?? GITLEAKS_TIMEOUT_MS, remaining)
              ),
              signal: ctx.signal,
            });
            if (exit.kind === 'timed_out') {
              await rm(report, { force: true });
              counts.complete = 0;
              break;
            }
            if (exit.kind !== 'exited' || exit.code !== 0) {
              await rm(report, { force: true });
              throw new Error(`gitleaks history scan failed (${exit.kind})`);
            }
            let judged: Awaited<ReturnType<typeof judgeLeaks>>;
            try {
              judged = await judgeLeaks(await readReport(report), digests, (file) =>
                fetched.readFile(head, file)
              );
            } finally {
              // The report holds every secret in full; it goes before anything else is done.
              await rm(report, { force: true });
            }
            counts.chunks += 1;
            counts.commits_scanned += chunk.length;
            counts.malformed += judged.malformed;
            const at = now();
            const assetKey = `repo:${repo.name}`;
            let hitFindingCap = false;
            await ctx.db.begin(async (tx) => {
              await repositoryAsset(tx, repo.name, at);
              const workspaces = await loadRepoWorkspaces(tx, repo.name);
              const activeSuppressions = await loadActiveSuppressions(tx, at);
              const suppressionHits = new Map<string, number>();
              for (const hit of judged.hits) {
                counts.secrets_found += 1;
                if (hit.skip) {
                  counts.secrets_public += 1;
                  continue;
                }
                const decision = evaluateSuppression(
                  {
                    repoName: repo.name,
                    source: 'scanner',
                    ruleId: `history:${hit.rule}`,
                    path: hit.path,
                    severity: hit.severity,
                    secretFormat: hit.format,
                  },
                  activeSuppressions,
                  at
                );
                if (decision.kind === 'suppress_at_scan') {
                  suppressionHits.set(
                    decision.rule.id,
                    (suppressionHits.get(decision.rule.id) ?? 0) + 1
                  );
                  counts.suppressed_by_workspace += 1;
                  continue;
                }
                const effectiveSeverity =
                  decision.kind === 'lower_severity' ? decision.severity : hit.severity;
                if (filed >= maxFindings) {
                  hitFindingCap = true;
                  break;
                }
                if (decision.kind !== 'none') {
                  suppressionHits.set(
                    decision.rule.id,
                    (suppressionHits.get(decision.rule.id) ?? 0) + 1
                  );
                }
                if (hit.inTree) counts.in_tree += 1;
                else counts.history_only += 1;
                filed += 1;
                const short = hit.commit.slice(0, 12);
                const where = hit.inTree
                  ? `It is still in ${hit.path} on ${branch}: remove it there too, and rotate it, ` +
                    'since the history keeps it whatever the tree holds.'
                  : `It is no longer in ${hit.path} on ${branch}, only in the history: rotate it; ` +
                    'removing the file does not help.';
                const workspace = matchWorkspace(hit.path, workspaces);
                const anchor = cutText(`${hit.path}#${hit.prefix}#${hit.length}`, 2_000);
                const key = fingerprint({
                  source: 'scanner',
                  ruleId: `history:${hit.rule}`,
                  assetKey,
                  anchor,
                });
                const prior = await readPriorSuppressionState(tx, key);
                const isHumanFalsePositive = prior?.isHumanFalsePositive === true;
                const wasWorkspaceRuleSuppressed = prior?.wasWorkspaceRuleSuppressed === true;
                const suppressionEvidence: Record<string, string | number | boolean> =
                  decision.kind === 'lower_severity' || decision.kind === 'auto_false_positive'
                    ? {
                        suppression_rule_id: decision.rule.id,
                        suppression_action: decision.rule.action,
                        suppression_reason: cutText(decision.rule.reason, 500),
                        ...(decision.kind === 'auto_false_positive' && !isHumanFalsePositive
                          ? { suppressed_by: 'workspace_rule' }
                          : {}),
                      }
                    : {};
                const result = await fileFinding(
                  tx,
                  at,
                  {
                    source: 'scanner',
                    rule_id: `history:${hit.rule}`,
                    asset_key: assetKey,
                    title: cutText(
                      hit.inTree
                        ? `A ${hit.rule} secret is in ${hit.path} and its history`
                        : `A ${hit.rule} secret is in the history of ${hit.path}`,
                      500
                    ),
                    severity: effectiveSeverity,
                    anchor,
                    location: {
                      path: cutText(hit.path, 1_000),
                      start_line: hit.line,
                      end_line: hit.line,
                      branch,
                      commit: hit.commit,
                      ...(workspace === null ? {} : { workspace }),
                    },
                    evidence: {
                      engine: 'gitleaks',
                      engine_version: GITLEAKS_VERSION,
                      mode: 'history',
                      rule: hit.rule,
                      path: cutText(hit.path, 1_000),
                      start_line: hit.line,
                      commit: hit.commit,
                      commit_date: cutText(hit.date, 40),
                      branch,
                      in_tree: hit.inTree,
                      secret_prefix: cutText(hit.prefix, 16),
                      secret_length: hit.length,
                      ...(hit.format === null ? {} : { secret_format: hit.format }),
                      ...suppressionEvidence,
                    },
                    description: cutText(
                      `${hit.description ?? `gitleaks rule ${hit.rule} matched.`} Commit ${short} ` +
                        `(${cutText(hit.date, 40)}) added it. ${where} ${hit.reason}`,
                      FIELD_TEXT_MAX
                    ),
                    remediation:
                      'Revoke the secret where it was issued and issue a new one. Rewriting the ' +
                      'history only helps once every copy of the repository is replaced; rotation ' +
                      'is what makes the old value useless.',
                    ref: branch,
                  },
                  true
                );
                if (result.filed.created) counts.findings_created += 1;
                if (decision.kind === 'auto_false_positive') {
                  if (
                    !isHumanFalsePositive &&
                    (result.filed.status === 'open' ||
                      result.filed.status === 'awaiting_promotion' ||
                      wasWorkspaceRuleSuppressed)
                  ) {
                    const needsUpdate =
                      result.filed.status !== 'false_positive' ||
                      prior?.falsePositiveSeverity !== effectiveSeverity ||
                      prior?.suppressedReason !== decision.reason;
                    if (needsUpdate) {
                      await setStatus(
                        tx,
                        [result.filed.id],
                        'false_positive',
                        decision.reason,
                        { kind: 'system' },
                        at
                      );
                    }
                  }
                } else if (wasWorkspaceRuleSuppressed) {
                  await setStatus(
                    tx,
                    [result.filed.id],
                    'open',
                    COMMENT_SUPPRESSION_GONE,
                    { kind: 'system' },
                    at
                  );
                }
              }
              // Only record suppression hits and advance history_state/frontier when the entire
              // chunk was filed. If maxFindings was reached mid-chunk, leave both unchanged so
              // retry does not double-count suppression hits or drop secrets beyond the cap.
              if (!hitFindingCap) {
                await recordSuppressionHits(tx, suppressionHits, at);
                const nextFrontier = new Set<string>();
                for (const prior of frontiers.get(branch) ?? []) {
                  if (!parentSet.has(prior)) nextFrontier.add(prior);
                }
                for (const tip of effectiveTips) nextFrontier.add(tip);
                const persistedFrontier =
                  end === head && pending.length === chunk.length ? [head] : [...nextFrontier];
                frontiers.set(branch, new Set(persistedFrontier));
                await tx`
                  update repos set history_state = history_state || jsonb_build_object(
                    ${branch}::text, jsonb_build_object('commit', ${end}::text,
                      'frontier', ${tx.json(persistedFrontier)}::jsonb,
                      'scanned_at', ${at.toISOString()}::text, 'commits', ${chunk.length}::int))
                  where id = ${repo.id}`;
              }
            });
            await ctx.heartbeat();
            if (hitFindingCap) {
              counts.complete = 0;
              break;
            }
            if (end === head && pending.length === chunk.length) break;
          }
          if (counts.complete === 0) break;
        }
      } finally {
        await fetched.cleanup();
      }
      const isPartial = counts.complete === 0 || counts.malformed > 0;
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: HISTORY_SCAN,
        repoId: repo.id,
        repoName: repo.name,
        branch: branches.length === 1 ? (branches[0] ?? null) : null,
        engine: 'gitleaks',
        outcome: isPartial ? 'partial' : 'ok',
        findingsCount: counts.findings_created,
        failureReason: isPartial
          ? counts.complete === 0
            ? 'gitleaks_history_partial'
            : 'gitleaks_malformed_entries'
          : null,
        partialCoverage: isPartial,
        startedAt,
        finishedAt: now(),
      });
      return {
        ...counts,
        partial_coverage: isPartial,
        failed_engines: [],
        engine_outcomes: { gitleaks: isPartial ? 'partial' : 'ok' },
        duration_ms: Math.round(performance.now() - started),
      };
    } catch (error) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: HISTORY_SCAN,
        repoId: repo.id,
        repoName: repo.name,
        branch: branches.length === 1 ? (branches[0] ?? null) : null,
        engine: 'gitleaks',
        outcome: 'failed',
        findingsCount: 0,
        failureReason: safeEngineErrorReason(error, 'gitleaks_history_failed'),
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      }).catch(() => undefined);
      throw error;
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  };
}
