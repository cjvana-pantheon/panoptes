// The `code.scan` job: fetches one branch of one watched repository as the inventory does, writes
// its regular files into a fresh directory (tree.ts), runs opengrep and gitleaks over it as child
// processes (engine.ts) and the platform's own checks in process (checks/platform.ts), and files,
// updates and closes findings from what they report. Nothing from the repository is executed. The
// scan's directory (the fetched objects, the tree, the reports, the engines' home) is removed
// whatever happens.
//
// Findings are source `scanner`, on the asset `repo:<name>`, with rule ids `opengrep:<rule>`,
// `gitleaks:<rule>` and `panoptes:<check>`. Their anchors carry no line number, so a moved line is the
// same finding:
// - opengrep: codeAnchor(path, the matched text, its occurrence among identical matches of the
//   rule in the file);
// - gitleaks: the path, the secret's redacted form (its first characters and length) and its
//   occurrence; the secret itself is never stored, logged or sent;
// - checks: the object (a table, a policy, a function, a grant) or the file and variable name.
// No finding stores source text: titles name the rule or object and the path, evidence holds the
// rule, the path and lines, and the redacted form of a secret. A secret's severity comes from its
// rule, its path and its prefix (secrets.ts), with the reason in its description, and a later scan
// that judges it differently updates it in place; a value public by design (by SHA-256) files
// nothing and is counted. Shipped-only rules (the eval rule) count a hit in a test or docs file.
//
// Each filing records the branch in seen_on. A finding the branch's last complete run of its engine
// or checks no longer reports loses the branch from seen_on, and one seen on no branch is closed as
// fixed. A finding open on main and not on staging, with staging's last code scan complete, is
// awaiting promotion. A run that did not read a finding's file (left out of the tree, passed over
// for its size, or not wholly scanned by opengrep) counts for none of this, on any watched branch;
// each branch's unread files are kept in scan_state for the other branches' scans. Only findings
// open or awaiting promotion that the scanner filed (never a CI receipt finding or one a person
// triaged, marked false positive or accepted) are moved, always through setStatus / closeFinding.

import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  CODE_SCAN,
  LICENSE_POLICY_MARK,
  acceptByLicensePolicy,
  branchSchema,
  effectiveLicensePolicy,
  fileFinding,
  isWatchableUrl,
  recordLicenseRuleUse,
  repoNameSchema,
  repositoryAsset,
  setStatus,
} from '@panoptes/capabilities';
import {
  type ScanCoverageStatus,
  type ScanEngineRunOutcome,
  type ScannerEngine,
  codeAnchor,
  fingerprint,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { type AgentGuardFinding, scanAgentSupplyChainTree } from '../agent-guard/index.js';
import { type AuthParityReport, scanAuthParity } from '../auth-parity/scan.js';
import { extractArchitectureSnapshot } from '../arch-diff/extract.js';
import { closeFinding, cutText } from '../close.js';
import {
  type ScanEngineRunRecord,
  formatEngineReason,
  recordScanEngineRuns,
} from '../engine-health.js';
import { type GraphBuildResult, buildGraph, errorTag } from '../graph/build.js';
import { hostnamesIn, recordDiscoveredHosts } from '../hosts/discover.js';
import { fetchBranch } from '../inventory/git.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { isRfc4122UuidV5Context } from '../pqc/cbom.js';
import { type LicenceJudge, licenceJudge, licencePackageOf } from '../supply/licence.js';
import { isStaticAnalysisRuleContent, isStaticAnalysisRulePath } from './classification.js';
import { type AiInventory, aiStateOf } from './checks/ai.js';
import {
  CHECKS,
  CHECK_IDS,
  type CheckId,
  type CheckSettings,
  runChecks,
} from './checks/platform.js';
import type { MigrationModel } from './checks/migrations.js';
import type { McpToolInventory } from './checks/mcp.js';
import {
  type EngineExit,
  type OptionalCodeEngineName,
  type OptionalCodeEnginesConfig,
  type OptionalEngineRunDetail,
  readReport,
  runEngine,
  runOptionalCodeEngines,
} from './engine.js';
import type { ThirdPartyOutcome } from '../thirdparty/types.js';
import {
  GITLEAKS_TIMEOUT_MS,
  GITLEAKS_VERSION,
  type SecretHit,
  gitleaksArgs,
  parseGitleaksReport,
} from './gitleaks.js';
import { judgeMarks, markFor } from './marks.js';
import {
  OPENGREP_IGNORE_LINES,
  OPENGREP_OK_CODES,
  OPENGREP_TIMEOUT_MS,
  OPENGREP_VERSION,
  type OpengrepHit,
  opengrepArgs,
  parseOpengrepReport,
} from './opengrep.js';
import {
  type RepoImportIndex,
  analyzePackageReachability,
  buildRepoImportIndex,
  extractScaTargetFromEvidence,
} from './reachability.js';
import {
  DEFAULT_PUBLIC_VALUES,
  GENERIC_SECRET_RULES,
  type PublicValue,
  judgeSecret,
  pathTier,
  publicDigests,
} from './secrets.js';
import {
  evaluateSuppression,
  loadActiveSuppressions,
  recordSuppressionHits,
} from './suppressions.js';
import {
  OPENGREP_IGNORE_FILE,
  SCAN_FILE_MAX_BYTES,
  SCAN_TREE_MAX_FILES,
  type UnreadFiles,
  writeTree,
} from './tree.js';
import { loadRepoWorkspaces, matchWorkspace } from './workspaces.js';

/**
 * opengrep rules that judge shipped source only: a hit in a clear test, fixture, example or docs
 * tree (secrets.ts, pathTier) is counted, not filed; one under a merely generic folder name (mock,
 * sample) is filed at low, with the reason.
 */
export const SHIPPED_ONLY_RULES: ReadonlySet<string> = new Set(['panoptes-ts-eval']);

/**
 * opengrep rules whose hits are counted per file in the job's result and never filed: a Rust unsafe
 * block is not a fault in itself, and a change in the count says where to look.
 */
export const COUNT_ONLY_RULES: ReadonlySet<string> = new Set(['panoptes-rust-unsafe-block']);

/**
 * Rules that follow outside input or name a dangerous call: a hit in a clear test, fixture,
 * example or docs tree, or under a merely generic folder name, is filed at low with the reason.
 */
export const PATH_LOWERED_RULES: ReadonlySet<string> = new Set([
  'panoptes-ts-path-from-request',
  'panoptes-ts-storage-path-from-request',
  'panoptes-ts-secret-compare',
  'panoptes-ts-location-from-untrusted',
  'panoptes-ts-ssrf',
  'panoptes-ts-insecure-websocket',
  'panoptes-ts-sql-built',
  'panoptes-py-subprocess-shell-true',
  'panoptes-py-sql-formatted',
]);

/**
 * The opengrep hits a scan files, each with the note its description gains when it was lowered by
 * where it sits and whether it is in shipped source; how many a shipped-only rule found in a
 * not-shipped tree (by rule); and the count-only rules' hits per file.
 */
export function fileableOpengrepHits<
  H extends { rule: string; path: string; severity: 'high' | 'medium' | 'low' },
>(
  hits: readonly H[]
): {
  kept: (H & { note: string | null; shipped: boolean })[];
  notShipped: number;
  notShippedByRule: Record<string, number>;
  countOnly: Map<string, number>;
} {
  const kept: (H & { note: string | null; shipped: boolean })[] = [];
  const notShippedByRule: Record<string, number> = {};
  const countOnly = new Map<string, number>();
  let notShipped = 0;
  for (const hit of hits) {
    if (isStaticAnalysisRulePath(hit.path)) continue;
    if (COUNT_ONLY_RULES.has(hit.rule)) {
      countOnly.set(hit.path, (countOnly.get(hit.path) ?? 0) + 1);
      continue;
    }
    const tier = pathTier(hit.path);
    const shipped = tier === undefined;
    const isShippedOnly = SHIPPED_ONLY_RULES.has(hit.rule) || hit.rule.startsWith('panoptes-pqc-');
    if (isShippedOnly && tier?.tier === 'not_shipped') {
      notShipped += 1;
      notShippedByRule[hit.rule] = (notShippedByRule[hit.rule] ?? 0) + 1;
      continue;
    }
    const lowered = tier !== undefined && (isShippedOnly || PATH_LOWERED_RULES.has(hit.rule));
    if (lowered) {
      kept.push({ ...hit, severity: 'low', note: `Severity low: ${tier.reason}.`, shipped });
    } else {
      kept.push({ ...hit, note: null, shipped });
    }
  }
  return { kept, notShipped, notShippedByRule, countOnly };
}

export interface ScanConfig {
  /** Where scans are made; a fresh `scan-` directory per job, removed when it ends. */
  scratchDir: string;
  /** The read-only GitHub token, read when a job starts; undefined when there is none. */
  token?: () => Promise<string | undefined>;
  /** The most one fetched branch may hold on the scratch volume. */
  checkoutMaxBytes?: number;
  /** The opengrep program and the platform's rules directory; omit to skip the engine. */
  opengrep?: { command: string; rulesDir: string };
  /** The gitleaks program; omit to skip the engine. */
  gitleaks?: { command: string };
  /** Optional third-party code/repo engines (Trivy, Kingfisher, OSV-Scanner, Zizmor, Actionlint). */
  optionalEngines?: OptionalCodeEnginesConfig;
  checkSettings?: CheckSettings;
  /** Values public by design, by SHA-256; a secret on the list files nothing. */
  publicValues?: readonly PublicValue[];
  opengrepTimeoutMs?: number;
  gitleaksTimeoutMs?: number;
  now?: () => Date;
}

/** The most findings one engine files in one scan; past it the engine's run counts as partial. */
export const ENGINE_FINDINGS_MAX = 5_000;

/** How many files' unsafe block counts a scan's result lists by name, most first. */
const UNSAFE_FILES_LISTED = 100;

/** The longest description or remediation fileFinding accepts. */
const FIELD_TEXT_MAX = 10_000;

const payloadSchema = z.object({ repo: repoNameSchema, branch: branchSchema });

const repoRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  url: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
  scan_state: z.record(z.string(), z.unknown()),
});

type Namespace =
  | 'opengrep'
  | 'gitleaks'
  | 'panoptes'
  | 'trivy_config'
  | 'trivy_vuln'
  | 'kingfisher'
  | 'osv'
  | 'zizmor'
  | 'actionlint';
type EngineOutcome = 'ok' | 'partial' | 'failed' | 'timed_out' | 'missing' | 'not_configured';

/** What one finding is filed with, besides the asset and branch. */
export interface Report {
  namespace: Namespace;
  rule_id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  anchor: string;
  location: Record<string, string | number>;
  evidence: Record<string, unknown>;
  description: string;
  remediation: string;
  /** The file and line a mark in the code is read at. */
  path: string;
  line: number;
  /** Every line of a finding that covers several; a mark must be on each to suppress it. */
  lines?: readonly number[];
  /**
   * The ids a mark may name to suppress this hit (marks.ts): the rule's own, with and without its
   * namespace, and the ids its rule maps. Empty for a hit no mark may suppress.
   */
  markIds: string[];
  /** Whether a new high finding of this hit is in shipped code. */
  confirm: boolean;
  /** The reason of the mark that suppresses it, or null. */
  suppression: string | null;
}

function firstSentence(text: string): string {
  const end = text.search(/[.!?](\s|$)/);
  return (end < 0 ? text : text.slice(0, end)).replace(/\s+/g, ' ').trim();
}

function outcomeOf(exit: EngineExit, okCodes: ReadonlySet<number>): EngineOutcome | 'read' {
  if (exit.kind === 'exited') return okCodes.has(exit.code) ? 'read' : 'failed';
  if (exit.kind === 'missing') return 'missing';
  if (exit.kind === 'timed_out') return 'timed_out';
  return 'failed';
}

const priorFindingSchema = z.object({
  id: z.guid(),
  status: z.string(),
  suppressed_reason: z.string().nullable(),
  false_positive_severity: z.string().nullable(),
  evidence: z.record(z.string(), z.unknown()).nullable(),
  seen_on: z.record(z.string(), z.unknown()),
});

const findingRowSchema = z.object({
  id: z.guid(),
  rule_id: z.string(),
  status: z.string(),
  seen_on: z.record(z.string(), z.unknown()),
  location: z.record(z.string(), z.unknown()).nullable(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
  reopened_at: z.date().nullable(),
  package: z.string().nullable(),
  version: z.string().nullable(),
  licence: z.string().nullable(),
});

function closureCommentFor(
  engine: CodeEngineKey,
  branchesVerified: readonly string[],
  commits: Readonly<Record<string, string>>
): string {
  const verified = branchesVerified
    .map((branch) => (commits[branch] !== undefined ? `${branch}@${commits[branch]}` : branch))
    .join(', ');
  return (
    `Closed as fixed by the scanner (${engine}): clean full-coverage scans confirmed absence ` +
    `across all watched branches (${verified}).`
  );
}
const COMMENT_MARK_GONE =
  'Reopened by the scanner: the code review mark was removed or lost its reason.';
const COMMENT_SUPPRESSION_GONE =
  'Reopened by the scanner: the workspace suppression rule expired or was revoked.';
const COMMENT_AWAITING =
  'Moved to awaiting promotion by the scanner: no longer reported on staging, still on main.';
const COMMENT_BACK_ON_STAGING = 'Reopened by the scanner: reported again on staging.';

export function codeScan(config: ScanConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    const { repo: name, branch } = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`
      select id, name, url, branches, enabled, scan_state from repos where name = ${name}`;
    if (found[0] === undefined) return { skipped: 1 };
    const repo = repoRowSchema.parse(found[0]);
    if (!repo.enabled || !repo.branches.includes(branch)) return { skipped: 1 };
    if (!isWatchableUrl(repo.url)) {
      throw new Error('the repository location is not one the scanner fetches');
    }

    const token = repo.url.startsWith('https://github.com/') ? await config.token?.() : undefined;
    const work = await mkdtemp(path.join(config.scratchDir, 'scan-'));
    try {
      const tree = path.join(work, 'tree');
      const home = path.join(work, 'home');
      const out = path.join(work, 'out');
      const ignore = path.join(work, 'ignore');
      for (const dir of [tree, home, out, ignore]) await mkdir(dir, { mode: 0o700 });

      const fetched = await fetchBranch({
        scratchDir: work,
        prefix: 'git-',
        url: repo.url,
        branch,
        signal: ctx.signal,
        ...(token === undefined ? {} : { token }),
        ...(config.checkoutMaxBytes === undefined ? {} : { maxBytes: config.checkoutMaxBytes }),
      });
      const written = await writeTree(fetched, tree, ctx.signal).finally(() => fetched.cleanup());
      await writeFile(
        path.join(tree, OPENGREP_IGNORE_FILE),
        `${OPENGREP_IGNORE_LINES.join('\n')}\n`,
        { mode: 0o600 }
      );
      await ctx.heartbeat();
      const known = new Set(written.paths);
      const filesSkipped = Object.values(written.skipped).reduce((a, b) => a + b, 0);

      const licences = licenceJudge(
        await effectiveLicensePolicy(ctx.db, { repo: repo.name }, now()),
        { repo: repo.name, now: now() }
      );
      const scanned = await scanTree(config, { tree, home, out, ignore }, written, known, {
        signal: ctx.signal,
        heartbeat: ctx.heartbeat,
        now,
        licences,
      });
      const {
        outcomes,
        optionalOutcomes,
        optionalDetails,
        opengrepTiming,
        opengrepReason,
        gitleaksTiming,
        gitleaksReason,
        opengrepHits,
        opengrepErrorPaths,
        secretHits,
        readTree,
        models,
        ai,
        mcpTools,
        checkHits,
        agentGuardHits,
        agentGuardTruncated,
        authParity,
        reports,
        opengrepNotShipped,
        unsafeByFile,
        secretsPublic,
        suppressedByRule,
        suppressedByMark,
        marksWithoutReason,
      } = scanned;

      // Which namespaces this run may close findings for: those that read the whole tree.
      const wholeTree = !written.truncated;
      const panoptesComplete =
        wholeTree &&
        !agentGuardTruncated &&
        !(authParity?.truncated ?? false) &&
        agentGuardHits.length <= ENGINE_FINDINGS_MAX &&
        (authParity?.findings.length ?? 0) <= ENGINE_FINDINGS_MAX;
      const completed: Record<Namespace, boolean> = {
        opengrep: wholeTree && outcomes.opengrep === 'ok',
        gitleaks: wholeTree && outcomes.gitleaks === 'ok',
        panoptes: panoptesComplete,
        trivy_config: wholeTree && optionalOutcomes.trivy === 'ok',
        trivy_vuln: wholeTree && optionalOutcomes.trivy === 'ok',
        kingfisher: wholeTree && optionalOutcomes.kingfisher === 'ok',
        osv: wholeTree && optionalOutcomes.osv === 'ok',
        zizmor: wholeTree && optionalOutcomes.zizmor === 'ok',
        actionlint: wholeTree && optionalOutcomes.actionlint === 'ok',
      };
      const opengrepFiledCount = reports.filter((r) => r.namespace === 'opengrep').length;
      const gitleaksFiledCount = reports.filter((r) => r.namespace === 'gitleaks').length;
      const engineRuns = buildCodeEngineRunRecords({
        jobId: job.id,
        repoId: repo.id,
        repoName: repo.name,
        branch,
        wholeTree,
        outcomes,
        opengrepTiming,
        opengrepReason,
        opengrepFiledCount,
        opengrepErrorPathsCount: opengrepErrorPaths.size,
        gitleaksTiming,
        gitleaksReason,
        gitleaksFiledCount,
        optionalDetails,
      });
      const engineOutcomes: Record<string, ScanEngineRunOutcome> = Object.fromEntries(
        engineRuns.map((entry) => [entry.engine, entry.outcome])
      );
      const failedEngines = engineRuns
        .filter((entry) => entry.outcome === 'failed')
        .map((entry) => entry.engine);
      const partialEngines = engineRuns
        .filter((entry) => entry.outcome === 'partial')
        .map((entry) => entry.engine);
      const engineFailureReasons: Record<string, string> = Object.fromEntries(
        engineRuns
          .filter(
            (entry) =>
              (entry.outcome === 'failed' || entry.outcome === 'partial') &&
              entry.failureReason !== null
          )
          .map((entry) => [entry.engine, entry.failureReason as string])
      );
      const partialCoverage =
        !wholeTree || !panoptesComplete || failedEngines.length > 0 || partialEngines.length > 0;
      const coreComplete = completed.opengrep && completed.gitleaks && completed.panoptes;
      const complete = coreComplete && failedEngines.length === 0 && partialEngines.length === 0;
      const coverageStatus: ScanCoverageStatus =
        complete && !partialCoverage ? 'complete' : 'degraded';
      const at = now();
      const assetKey = `repo:${repo.name}`;
      const counts = {
        findings_created: 0,
        findings_closed: 0,
        findings_waived: 0,
        suppressed_by_workspace: 0,
      };

      const txResult = await ctx.db.begin(async (tx) => {
        await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:code.scan:${repo.id}`}::text, 0))`;
        const live = await tx<
          {
            branches: string[];
            sync_state: Record<string, unknown>;
            scan_state: Record<string, unknown>;
          }[]
        >`
          select branches, sync_state, scan_state from repos where id = ${repo.id} for update`;
        const current = live[0];
        if (current === undefined || !current.branches.includes(branch)) {
          return {
            stored: false as const,
            recordedEngineRuns: engineRuns,
            supersededBySync: false,
          };
        }
        await repositoryAsset(tx, repo.name, at);
        const workspaces = await loadRepoWorkspaces(tx, repo.name);
        const activeSuppressions = await loadActiveSuppressions(tx, at);
        const suppressionHits = new Map<string, number>();

        const reported = new Set<string>();
        for (const report of reports) {
          const decision = evaluateSuppression(
            {
              repoName: repo.name,
              source: 'scanner',
              ruleId: report.rule_id,
              path: report.path,
              severity: report.severity,
              secretFormat:
                typeof report.evidence.secret_format === 'string'
                  ? report.evidence.secret_format
                  : null,
            },
            activeSuppressions,
            at
          );
          if (decision.kind !== 'none') {
            suppressionHits.set(decision.rule.id, (suppressionHits.get(decision.rule.id) ?? 0) + 1);
          }
          if (decision.kind === 'suppress_at_scan') {
            counts.suppressed_by_workspace += 1;
            const suppressedKey = fingerprint({
              source: 'scanner',
              ruleId: report.rule_id,
              assetKey,
              anchor: report.anchor,
            });
            // Never let settle() misclassify an already-open finding as `fixed` when a
            // suppress_at_scan rule takes effect: mark it reported and transition open/awaiting
            // rows to `false_positive` with workspace-rule provenance so revoking the rule reopens them.
            const [existingRow] = await tx<{ id: string; status: string }[]>`
              select id, status from findings where fingerprint = ${suppressedKey} for no key update`;
            if (existingRow !== undefined) {
              reported.add(existingRow.id);
              if (existingRow.status === 'open' || existingRow.status === 'awaiting_promotion') {
                const suppressionPatch = {
                  suppressed_by: 'workspace_rule',
                  suppression_rule_id: decision.rule.id,
                  suppression_action: decision.rule.action,
                  suppression_reason: cutText(decision.rule.reason, 500),
                };
                await tx`
                  update findings
                  set evidence = coalesce(evidence, '{}'::jsonb) || ${tx.json(suppressionPatch)}::jsonb
                  where id = ${existingRow.id}`;
                const reason = cutText(
                  `Workspace suppression (${decision.rule.name}): ${decision.rule.reason}`,
                  1_900
                );
                await setStatus(
                  tx,
                  [existingRow.id],
                  'false_positive',
                  reason,
                  { kind: 'system' },
                  at
                );
              }
            }
            continue;
          }
          const effectiveSeverity =
            decision.kind === 'lower_severity' ? decision.severity : report.severity;
          const workspace = matchWorkspace(report.path, workspaces);
          const location = {
            ...report.location,
            branch,
            commit: fetched.commit,
            ...(workspace === null ? {} : { workspace }),
          };
          const key = fingerprint({
            source: 'scanner',
            ruleId: report.rule_id,
            assetKey,
            anchor: report.anchor,
          });
          // Read prior mark/workspace-suppression state before fileFinding overwrites evidence.
          const [priorRow] = await tx`
            select id, status, suppressed_reason, false_positive_severity, evidence, seen_on
            from findings where fingerprint = ${key} for no key update`;
          const prior = priorRow === undefined ? undefined : priorFindingSchema.parse(priorRow);
          let humanOverride = false;
          if (
            prior?.status === 'false_positive' &&
            (prior.evidence?.suppressed_by === 'mark' ||
              prior.evidence?.suppressed_by === 'workspace_rule')
          ) {
            const [latestFp] = await tx<{ author_kind: string }[]>`
              select author_kind from finding_comments
              where finding_id = ${prior.id} and body like 'false_positive - %'
              order by created_at desc, id desc limit 1`;
            humanOverride = latestFp !== undefined && latestFp.author_kind !== 'system';
          }
          const wasMarkSuppressed =
            prior?.status === 'false_positive' &&
            prior.evidence?.suppressed_by === 'mark' &&
            !humanOverride;
          const wasWorkspaceRuleSuppressed =
            prior?.status === 'false_positive' &&
            prior.evidence?.suppressed_by === 'workspace_rule' &&
            !humanOverride;
          const isHumanFalsePositive =
            prior?.status === 'false_positive' && !wasMarkSuppressed && !wasWorkspaceRuleSuppressed;

          // Track which watched branches currently carry a valid code mark so multi-branch scans
          // do not flap when one branch is marked and another is not.
          const priorSeenBranches = Object.keys(prior?.seen_on ?? {}).filter((b) =>
            current.branches.includes(b)
          );
          const activeBranches = new Set<string>([...priorSeenBranches, branch]);
          const priorMarked = new Set<string>(
            typeof prior?.evidence?.marked_branches === 'string'
              ? prior.evidence.marked_branches
                  .split(',')
                  .filter((b) => current.branches.includes(b))
              : wasMarkSuppressed
                ? priorSeenBranches.length > 0
                  ? priorSeenBranches
                  : [branch]
                : []
          );
          if (report.suppression !== null) priorMarked.add(branch);
          else priorMarked.delete(branch);
          const allBranchesMarked =
            priorMarked.size > 0 && [...activeBranches].every((b) => priorMarked.has(b));

          // Never overwrite a human's false-positive decision with mark or workspace rule provenance.
          const evidenceBase: Record<string, unknown> = Object.fromEntries(
            Object.entries(report.evidence).filter(
              ([field]) =>
                field !== 'suppressed_by' &&
                field !== 'suppression_rule_id' &&
                field !== 'suppression_action' &&
                field !== 'suppression_reason'
            )
          );
          if (decision.kind === 'lower_severity' || decision.kind === 'auto_false_positive') {
            evidenceBase.suppression_rule_id = decision.rule.id;
            evidenceBase.suppression_action = decision.rule.action;
            evidenceBase.suppression_reason = cutText(decision.rule.reason, 500);
          }
          if (!isHumanFalsePositive) {
            if (priorMarked.size > 0) {
              evidenceBase.marked_branches = [...priorMarked].sort().join(',');
            }
            if (allBranchesMarked) {
              evidenceBase.suppressed_by = 'mark';
            } else if (decision.kind === 'auto_false_positive') {
              evidenceBase.suppressed_by = 'workspace_rule';
            }
          }
          const evidence = evidenceBase;

          const filed = await fileFinding(
            tx,
            at,
            {
              source: 'scanner',
              rule_id: report.rule_id,
              asset_key: assetKey,
              title: report.title,
              severity: effectiveSeverity,
              anchor: report.anchor,
              location,
              evidence,
              description: report.description,
              remediation: report.remediation,
              ref: branch,
            },
            true
          );
          if (filed.filed.created) counts.findings_created += 1;
          reported.add(filed.filed.id);

          if (allBranchesMarked && report.suppression !== null) {
            // Suppressed by a code mark across all active branches: applies to open,
            // awaiting_promotion or mark-suppressed findings.
            if (
              !isHumanFalsePositive &&
              (filed.filed.status === 'open' ||
                filed.filed.status === 'awaiting_promotion' ||
                wasMarkSuppressed)
            ) {
              const reason = cutText(report.suppression, 1_900);
              const reasonUpdateAllowed =
                !wasMarkSuppressed ||
                branch === 'main' ||
                !activeBranches.has('main') ||
                prior?.suppressed_reason === null;
              const needsUpdate =
                filed.filed.status !== 'false_positive' ||
                prior?.false_positive_severity !== effectiveSeverity ||
                (reasonUpdateAllowed && prior?.suppressed_reason !== reason);
              if (needsUpdate) {
                await setStatus(
                  tx,
                  [filed.filed.id],
                  'false_positive',
                  reason,
                  { kind: 'system' },
                  at
                );
              }
            }
          } else if (decision.kind === 'auto_false_positive') {
            if (
              !isHumanFalsePositive &&
              (filed.filed.status === 'open' ||
                filed.filed.status === 'awaiting_promotion' ||
                wasWorkspaceRuleSuppressed)
            ) {
              const needsUpdate =
                filed.filed.status !== 'false_positive' ||
                prior?.false_positive_severity !== effectiveSeverity ||
                prior?.suppressed_reason !== decision.reason;
              if (needsUpdate) {
                await setStatus(
                  tx,
                  [filed.filed.id],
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
              [filed.filed.id],
              'open',
              COMMENT_SUPPRESSION_GONE,
              { kind: 'system' },
              at
            );
          } else if (report.markIds.length > 0 && wasMarkSuppressed && !allBranchesMarked) {
            // Its mark is gone, lost its reason, or is missing on an active branch: reopen.
            await setStatus(
              tx,
              [filed.filed.id],
              'open',
              COMMENT_MARK_GONE,
              { kind: 'system' },
              at
            );
          }
        }
        await recordSuppressionHits(tx, suppressionHits, at);
        // One lockfile format can't show that a rule matches nothing, so only its hits count.
        await recordLicenseRuleUse(tx, licences.use(), at);

        const priorScanEntry = current.scan_state[branch];
        const priorScannedAt =
          typeof priorScanEntry === 'object' &&
          priorScanEntry !== null &&
          !Array.isArray(priorScanEntry) &&
          typeof (priorScanEntry as Record<string, unknown>).scanned_at === 'string'
            ? Date.parse(String((priorScanEntry as Record<string, unknown>).scanned_at))
            : Number.NaN;
        const supersededBySync = isCommitSupersededBySync(
          current.sync_state,
          branch,
          fetched.commit,
          at
        );
        const isStaleBranchRun =
          (Number.isFinite(priorScannedAt) && at.getTime() < priorScannedAt) || supersededBySync;
        const recordedEngineRuns = supersededBySync
          ? engineRuns.map((entry) =>
              entry.outcome === 'ok'
                ? {
                    ...entry,
                    outcome: 'partial' as const,
                    partialCoverage: true,
                    failureReason: 'stale_commit',
                  }
                : entry
            )
          : engineRuns;

        await recordScanEngineRuns(tx, recordedEngineRuns);

        await settle(tx, {
          repoId: repo.id,
          jobId: job.id,
          assetKey,
          branch,
          commit: fetched.commit,
          branches: current.branches,
          syncState: current.sync_state,
          scanState: current.scan_state,
          reported,
          completed,
          opengrepErrorPaths,
          unread: written.unread,
          licences,
          at,
          counts,
        });

        if (!isStaleBranchRun) {
          const state = {
            commit: fetched.commit,
            scanned_at: at.toISOString(),
            complete,
            coverage_status: coverageStatus,
            partial_coverage: partialCoverage,
            failed_engines: failedEngines,
            partial_engines: partialEngines,
            engine_outcomes: engineOutcomes,
            engine_failure_reasons: engineFailureReasons,
            files: written.paths.length,
            files_skipped: filesSkipped,
            unread_files: unreadFilesState(written.unread),
            truncated: written.truncated,
            findings: reports.length,
            engines: {
              ...outcomes,
              panoptes: wholeTree ? 'ok' : 'partial',
              ...(config.optionalEngines === undefined ? {} : optionalOutcomes),
            },
          };
          await tx`
            update repos set scan_state = scan_state || jsonb_build_object(${branch}::text, ${tx.json(state)}::jsonb)
            where id = ${repo.id}`;
          // The branch's AI and MCP inventory, its names as outside text, for posture.ai.
          const aiState = aiStateOf(ai, fetched.commit, at, wholeTree, mcpTools);
          await tx`
            update repos set ai_state = ai_state || jsonb_build_object(${branch}::text, ${tx.json(aiState)}::jsonb)
            where id = ${repo.id}`;
        }
        return { stored: true as const, recordedEngineRuns, supersededBySync };
      });
      if (!txResult.stored) return { skipped: 1 };
      const finalEngineOutcomes: Record<string, ScanEngineRunOutcome> = Object.fromEntries(
        txResult.recordedEngineRuns.map((entry) => [entry.engine, entry.outcome])
      );
      const finalPartialEngines = txResult.recordedEngineRuns
        .filter((entry) => entry.outcome === 'partial')
        .map((entry) => entry.engine);
      const finalEngineFailureReasons: Record<string, string> = Object.fromEntries(
        txResult.recordedEngineRuns
          .filter(
            (entry) =>
              (entry.outcome === 'failed' || entry.outcome === 'partial') &&
              entry.failureReason !== null
          )
          .map((entry) => [entry.engine, entry.failureReason as string])
      );
      const finalPartialCoverage =
        partialCoverage || txResult.supersededBySync || finalPartialEngines.length > 0;
      const finalComplete =
        complete && !txResult.supersededBySync && finalPartialEngines.length === 0;
      const finalCoverageStatus: ScanCoverageStatus =
        finalComplete && !finalPartialCoverage ? 'complete' : 'degraded';

      // The graph of this branch, from the same tree, and its chains. A build that fails leaves the
      // scan's findings as they were committed and says so in the result.
      let graph: GraphBuildResult | { graph_failed: 1; graph_error: string };
      try {
        graph = await buildGraph(ctx.db, {
          repo: repo.name,
          repoId: repo.id,
          branch,
          commit: fetched.commit,
          treeComplete: wholeTree,
          paths: written.paths,
          read: readTree,
          models,
          at: new Date(Math.max(Date.now(), at.getTime())),
        });
      } catch (error) {
        graph = { graph_failed: 1, graph_error: errorTag(error) };
      }
      await ctx.heartbeat();

      // Hostnames named in first-party config/docs under watched domains, recorded for hosts.resolve.
      // Only updated on a complete tree so a truncated fetch never drops existing host sources.
      let hosts:
        | { hosts_discovered: number; hosts_added: number; hosts_left_out: number }
        | { hosts_failed: 1; hosts_error: string };
      if (!wholeTree) {
        hosts = { hosts_discovered: 0, hosts_added: 0, hosts_left_out: 0 };
      } else {
        try {
          const domains = (
            await ctx.db<{ name: string }[]>`select name from domains order by name`
          ).map((row) => row.name);
          if (domains.length === 0) {
            hosts = { hosts_discovered: 0, hosts_added: 0, hosts_left_out: 0 };
          } else {
            const foundHosts = await hostnamesIn({ paths: written.paths, read: readTree }, domains);
            const recorded = await recordDiscoveredHosts(
              ctx.db,
              repo.name,
              branch,
              foundHosts,
              new Date(Math.max(Date.now(), at.getTime()))
            );
            hosts = {
              hosts_discovered: foundHosts.length,
              hosts_added: recorded.added,
              hosts_left_out: recorded.left_out,
            };
          }
        } catch (error) {
          hosts = { hosts_failed: 1, hosts_error: errorTag(error) };
        }
      }
      await ctx.heartbeat();

      // Living architecture security snapshot (non-fatal, bounded, deduplicated per commit).
      // Only persisted on a complete tree so truncated checkouts never emit false surface removals.
      let archSnapshot:
        | {
            arch_snapshot_saved: 0 | 1;
            arch_routes: number;
            arch_tables: number;
            arch_domains: number;
            arch_mcp_tools: number;
            arch_env_secrets: number;
          }
        | { arch_snapshot_failed: 1; arch_snapshot_error: string };
      if (!wholeTree) {
        archSnapshot = {
          arch_snapshot_saved: 0,
          arch_routes: 0,
          arch_tables: 0,
          arch_domains: 0,
          arch_mcp_tools: 0,
          arch_env_secrets: 0,
        };
      } else {
        try {
          const snapshot = await extractArchitectureSnapshot(tree, {
            allowedPaths: known,
            read: readTree,
            signal: ctx.signal,
            ...(authParity === null ? {} : { preExtractedRoutes: authParity.routes }),
          });
          const inserted = await ctx.db<{ id: string }[]>`
            insert into architecture_snapshots (
              repo,
              branch,
              commit,
              snapshot_hash,
              routes,
              tables_rls,
              outbound_domains,
              mcp_tools,
              env_secrets,
              summary,
              captured_at
            )
            values (
              ${repo.name},
              ${branch},
              ${fetched.commit.toLowerCase()},
              ${snapshot.snapshot_hash},
              ${ctx.db.json(snapshot.routes)}::jsonb,
              ${ctx.db.json(snapshot.tables_rls)}::jsonb,
              ${ctx.db.json(snapshot.outbound_domains)}::jsonb,
              ${ctx.db.json(snapshot.mcp_tools)}::jsonb,
              ${ctx.db.json(snapshot.env_secrets)}::jsonb,
              ${ctx.db.json(snapshot.summary)}::jsonb,
              ${new Date(Math.max(Date.now(), at.getTime()))}
            )
            on conflict (repo, branch, commit) do nothing
            returning id`;
          archSnapshot = {
            arch_snapshot_saved: inserted.length > 0 ? 1 : 0,
            arch_routes: snapshot.routes.length,
            arch_tables: snapshot.tables_rls.length,
            arch_domains: snapshot.outbound_domains.length,
            arch_mcp_tools: snapshot.mcp_tools.length,
            arch_env_secrets: snapshot.env_secrets.length,
          };
        } catch (error) {
          archSnapshot = { arch_snapshot_failed: 1, arch_snapshot_error: errorTag(error) };
        }
      }
      await ctx.heartbeat();

      const byCheck: Record<string, number> = Object.fromEntries(
        CHECK_IDS.map((id) => [`check_${id.replaceAll('-', '_')}`, 0])
      );
      for (const hit of checkHits) {
        const key = `check_${hit.check.replaceAll('-', '_')}`;
        byCheck[key] = (byCheck[key] ?? 0) + 1;
      }
      const enginesFailed = failedEngines.length;
      return {
        commit: fetched.commit,
        files: written.paths.length,
        files_skipped: filesSkipped,
        complete: finalComplete ? 1 : 0,
        coverage_status: finalCoverageStatus,
        partial_coverage: finalPartialCoverage,
        failed_engines: failedEngines,
        partial_engines: finalPartialEngines,
        engine_outcomes: finalEngineOutcomes,
        engine_failure_reasons: finalEngineFailureReasons,
        opengrep_hits: opengrepHits.length,
        gitleaks_hits: secretHits.length,
        check_hits: checkHits.length,
        agent_guard_hits: agentGuardHits.length,
        auth_parity_routes: authParity?.summary.totalRoutes ?? 0,
        auth_parity_proxy_rules: authParity?.summary.proxyRulesCount ?? 0,
        auth_parity_findings: authParity?.findings.length ?? 0,
        opengrep_ok: outcomes.opengrep === 'ok' ? 1 : 0,
        gitleaks_ok: outcomes.gitleaks === 'ok' ? 1 : 0,
        opengrep_not_shipped: opengrepNotShipped,
        secrets_public: secretsPublic,
        engines_failed: enginesFailed,
        engines_partial: finalPartialEngines.length,
        suppressed_by_mark: suppressedByMark,
        marks_without_reason: marksWithoutReason,
        // By rule id; scans.list keeps only the counts above, scans.get keeps these.
        suppressed: suppressedByRule,
        rust_unsafe_blocks: [...unsafeByFile.values()].reduce((a, b) => a + b, 0),
        rust_unsafe_files: unsafeByFile.size,
        rust_unsafe_by_file: Object.fromEntries(
          [...unsafeByFile]
            .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
            .slice(0, UNSAFE_FILES_LISTED)
        ),
        ...graph,
        ...hosts,
        ...archSnapshot,
        ...byCheck,
        ...counts,
      };
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  };
}

/** The engines, the checks and the reports of one written tree, before anything is filed. */
export interface ScannedTree {
  outcomes: Record<'opengrep' | 'gitleaks', EngineOutcome>;
  optionalOutcomes: Record<OptionalCodeEngineName, ThirdPartyOutcome>;
  optionalDetails: Record<OptionalCodeEngineName, OptionalEngineRunDetail>;
  opengrepTiming: { startedAt: Date; finishedAt: Date };
  opengrepReason: string | null;
  gitleaksTiming: { startedAt: Date; finishedAt: Date };
  gitleaksReason: string | null;
  opengrepHits: OpengrepHit[];
  opengrepErrorPaths: Set<string>;
  opengrepMs: number;
  secretHits: SecretHit[];
  gitleaksMs: number;
  readTree: (file: string) => Promise<string | undefined>;
  models: MigrationModel[];
  /** Each Supabase project's AI inventory. */
  ai: AiInventory[];
  /** Discovered MCP tools for repos.ai_state.<branch>.mcp_tools. */
  mcpTools: McpToolInventory[];
  checkHits: Awaited<ReturnType<typeof runChecks>>;
  /** Deterministic AI agent, MCP, instruction-file, and IDE hook findings. */
  agentGuardHits: AgentGuardFinding[];
  /** Whether agent-guard truncated file traversal or hit its findings budget. */
  agentGuardTruncated: boolean;
  /** Whole-tree auth-parity & route-outlier report (null on partial PR diff scans). */
  authParity: AuthParityReport | null;
  reports: Report[];
  opengrepNotShipped: number;
  unsafeByFile: Map<string, number>;
  secretsPublic: number;
  suppressedByRule: Record<string, number>;
  suppressedByMark: number;
  marksWithoutReason: number;
}

const OPTIONAL_CODE_ENGINES: readonly OptionalCodeEngineName[] = [
  'kingfisher',
  'trivy',
  'osv',
  'zizmor',
  'actionlint',
];

function buildCodeEngineRunRecords(input: {
  jobId: string;
  repoId: string;
  repoName: string;
  branch: string;
  wholeTree: boolean;
  outcomes: Record<'opengrep' | 'gitleaks', EngineOutcome>;
  opengrepTiming: { startedAt: Date; finishedAt: Date };
  opengrepReason: string | null;
  opengrepFiledCount: number;
  opengrepErrorPathsCount: number;
  gitleaksTiming: { startedAt: Date; finishedAt: Date };
  gitleaksReason: string | null;
  gitleaksFiledCount: number;
  optionalDetails: Record<OptionalCodeEngineName, OptionalEngineRunDetail>;
}): ScanEngineRunRecord[] {
  const records: ScanEngineRunRecord[] = [];

  const pushCore = (
    engine: 'opengrep' | 'gitleaks',
    rawOutcome: EngineOutcome,
    timing: { startedAt: Date; finishedAt: Date },
    rawReason: string | null,
    findingsCount: number,
    hasFileErrors: boolean
  ): void => {
    if (rawOutcome === 'not_configured') {
      records.push({
        jobId: input.jobId,
        jobKind: CODE_SCAN,
        repoId: input.repoId,
        repoName: input.repoName,
        branch: input.branch,
        engine,
        outcome: 'not_run',
        findingsCount: 0,
        failureReason: null,
        partialCoverage: false,
        startedAt: timing.startedAt,
        finishedAt: timing.finishedAt,
      });
      return;
    }
    if (rawOutcome === 'missing' || rawOutcome === 'timed_out' || rawOutcome === 'failed') {
      records.push({
        jobId: input.jobId,
        jobKind: CODE_SCAN,
        repoId: input.repoId,
        repoName: input.repoName,
        branch: input.branch,
        engine,
        outcome: 'failed',
        findingsCount: 0,
        failureReason: formatEngineReason(
          engine,
          rawReason ?? (rawOutcome === 'missing' ? 'binary_missing' : rawOutcome),
          `${engine}_failed`
        ),
        partialCoverage: false,
        startedAt: timing.startedAt,
        finishedAt: timing.finishedAt,
      });
      return;
    }
    const isPartial = rawOutcome === 'partial' || !input.wholeTree || hasFileErrors;
    records.push({
      jobId: input.jobId,
      jobKind: CODE_SCAN,
      repoId: input.repoId,
      repoName: input.repoName,
      branch: input.branch,
      engine,
      outcome: isPartial ? 'partial' : 'ok',
      findingsCount,
      failureReason: isPartial
        ? formatEngineReason(
            engine,
            rawReason ?? (!input.wholeTree ? 'truncated_tree' : 'partial_coverage'),
            `${engine}_partial`
          )
        : null,
      partialCoverage: isPartial,
      startedAt: timing.startedAt,
      finishedAt: timing.finishedAt,
    });
  };

  pushCore(
    'opengrep',
    input.outcomes.opengrep,
    input.opengrepTiming,
    input.opengrepReason,
    input.opengrepFiledCount,
    input.opengrepErrorPathsCount > 0
  );
  pushCore(
    'gitleaks',
    input.outcomes.gitleaks,
    input.gitleaksTiming,
    input.gitleaksReason,
    input.gitleaksFiledCount,
    false
  );

  for (const engine of OPTIONAL_CODE_ENGINES) {
    const detail = input.optionalDetails[engine];
    const scannerEngine: ScannerEngine = engine;
    if (!detail.configured) {
      records.push({
        jobId: input.jobId,
        jobKind: CODE_SCAN,
        repoId: input.repoId,
        repoName: input.repoName,
        branch: input.branch,
        engine: scannerEngine,
        outcome: 'not_run',
        findingsCount: 0,
        failureReason: null,
        partialCoverage: false,
        startedAt: detail.startedAt,
        finishedAt: detail.finishedAt,
      });
      continue;
    }
    if (detail.outcome === 'not_run') {
      const binaryMissing = detail.reason === 'binary_missing';
      records.push({
        jobId: input.jobId,
        jobKind: CODE_SCAN,
        repoId: input.repoId,
        repoName: input.repoName,
        branch: input.branch,
        engine: scannerEngine,
        outcome: binaryMissing ? 'failed' : 'not_run',
        findingsCount: 0,
        failureReason: binaryMissing
          ? 'binary_missing'
          : formatEngineReason(scannerEngine, detail.reason, 'not_run'),
        partialCoverage: false,
        startedAt: detail.startedAt,
        finishedAt: detail.finishedAt,
      });
      continue;
    }
    if (
      detail.outcome === 'failed' ||
      detail.outcome === 'timed_out' ||
      detail.outcome === 'oversize'
    ) {
      records.push({
        jobId: input.jobId,
        jobKind: CODE_SCAN,
        repoId: input.repoId,
        repoName: input.repoName,
        branch: input.branch,
        engine: scannerEngine,
        outcome: 'failed',
        findingsCount: 0,
        failureReason: formatEngineReason(
          scannerEngine,
          detail.reason ?? detail.outcome,
          `${engine}_failed`
        ),
        partialCoverage: false,
        startedAt: detail.startedAt,
        finishedAt: detail.finishedAt,
      });
      continue;
    }
    const isPartial = detail.outcome === 'partial' || !input.wholeTree;
    records.push({
      jobId: input.jobId,
      jobKind: CODE_SCAN,
      repoId: input.repoId,
      repoName: input.repoName,
      branch: input.branch,
      engine: scannerEngine,
      outcome: isPartial ? 'partial' : 'ok',
      findingsCount: detail.findingsCount,
      failureReason: isPartial
        ? formatEngineReason(
            scannerEngine,
            detail.reason ??
              (!input.wholeTree
                ? 'truncated_tree'
                : detail.malformed > 0
                  ? 'malformed_entries'
                  : 'partial_coverage'),
            `${engine}_partial`
          )
        : null,
      partialCoverage: isPartial,
      startedAt: detail.startedAt,
      finishedAt: detail.finishedAt,
    });
  }

  return records;
}

/**
 * Runs opengrep and gitleaks over a written tree and the platform's checks over its files (all of
 * them, or those `keepCheck` keeps), and builds the reports a scan files, marks in the code
 * applied. For the branch scan and the pull request scan alike, so both file the same anchors.
 */
export async function scanTree(
  config: ScanConfig,
  dirs: { tree: string; home: string; out: string; ignore: string },
  written: { paths: readonly string[] },
  known: ReadonlySet<string>,
  ctx: {
    signal: AbortSignal;
    heartbeat: () => Promise<void>;
    now?: () => Date;
    licences?: LicenceJudge;
  },
  keepCheck?: (check: CheckId) => boolean
): Promise<ScannedTree> {
  const { tree, home, out, ignore } = dirs;
  const clock = ctx.now ?? config.now ?? ((): Date => new Date());
  const baseAt = clock();
  // opengrep.
  const outcomes: Record<'opengrep' | 'gitleaks', EngineOutcome> = {
    opengrep: 'not_configured',
    gitleaks: 'not_configured',
  };
  let opengrepHits: OpengrepHit[] = [];
  let opengrepErrorPaths = new Set<string>();
  let opengrepMs = 0;
  let opengrepTiming = { startedAt: baseAt, finishedAt: baseAt };
  let opengrepReason: string | null = null;
  if (config.opengrep !== undefined) {
    const startedAt = clock();
    const at = performance.now();
    const report = path.join(out, 'opengrep.json');
    const exit = await runEngine({
      command: config.opengrep.command,
      args: opengrepArgs({ rulesDir: config.opengrep.rulesDir, reportPath: report }),
      cwd: tree,
      home,
      timeoutMs: config.opengrepTimeoutMs ?? OPENGREP_TIMEOUT_MS,
      signal: ctx.signal,
    });
    opengrepMs = Math.round(performance.now() - at);
    const outcome = outcomeOf(exit, OPENGREP_OK_CODES);
    if (outcome === 'read') {
      try {
        const parsed = parseOpengrepReport(await readReport(report));
        opengrepHits = parsed.hits;
        opengrepErrorPaths = parsed.errorPaths;
        outcomes.opengrep = parsed.malformed > 0 || parsed.unscopedErrors > 0 ? 'partial' : 'ok';
        if (outcomes.opengrep === 'partial') {
          opengrepReason =
            parsed.unscopedErrors > 0 ? 'opengrep_unscoped_errors' : 'opengrep_malformed_entries';
        } else if (parsed.errorPaths.size > 0) {
          opengrepReason = 'opengrep_file_errors';
        }
      } catch (error) {
        outcomes.opengrep = 'failed';
        const msg = error instanceof Error ? error.message : '';
        opengrepReason = msg.includes('size limit')
          ? 'opengrep_report_too_large'
          : 'opengrep_invalid_output';
      }
    } else {
      outcomes.opengrep = outcome;
      opengrepReason =
        exit.kind === 'missing'
          ? 'binary_missing'
          : exit.kind === 'timed_out'
            ? 'opengrep_timeout'
            : exit.kind === 'exited'
              ? `opengrep_exit_${exit.code}`
              : `opengrep_${exit.kind}`;
    }
    opengrepTiming = { startedAt, finishedAt: clock() };
  }
  await ctx.heartbeat();

  // gitleaks: run from an empty directory of the scan's own (it reads .gitleaksignore from
  // the working directory by default; the ignore path names that same empty directory).
  let secretHits: SecretHit[] = [];
  let gitleaksMs = 0;
  let gitleaksTiming = { startedAt: baseAt, finishedAt: baseAt };
  let gitleaksReason: string | null = null;
  if (config.gitleaks !== undefined) {
    const startedAt = clock();
    const at = performance.now();
    const report = path.join(out, 'gitleaks.json');
    try {
      const exit = await runEngine({
        command: config.gitleaks.command,
        args: gitleaksArgs({ treeDir: tree, reportPath: report, ignoreDir: ignore }),
        cwd: ignore,
        home,
        timeoutMs: config.gitleaksTimeoutMs ?? GITLEAKS_TIMEOUT_MS,
        signal: ctx.signal,
      });
      gitleaksMs = Math.round(performance.now() - at);
      const outcome = outcomeOf(exit, new Set([0]));
      if (outcome === 'read') {
        try {
          const parsed = parseGitleaksReport(
            await readReport(report),
            tree,
            publicDigests(config.publicValues ?? DEFAULT_PUBLIC_VALUES)
          );
          secretHits = parsed.hits;
          outcomes.gitleaks = parsed.malformed > 0 ? 'partial' : 'ok';
          if (outcomes.gitleaks === 'partial') gitleaksReason = 'gitleaks_malformed_entries';
        } catch (error) {
          outcomes.gitleaks = 'failed';
          const msg = error instanceof Error ? error.message : '';
          gitleaksReason = msg.includes('size limit')
            ? 'gitleaks_report_too_large'
            : 'gitleaks_invalid_output';
        }
      } else {
        outcomes.gitleaks = outcome;
        gitleaksReason =
          exit.kind === 'missing'
            ? 'binary_missing'
            : exit.kind === 'timed_out'
              ? 'gitleaks_timeout'
              : exit.kind === 'exited'
                ? `gitleaks_exit_${exit.code}`
                : `gitleaks_${exit.kind}`;
      }
    } finally {
      // The report holds every secret in full; remove it regardless of exit or read errors.
      await rm(report, { force: true });
    }
    gitleaksTiming = { startedAt, finishedAt: clock() };
  }
  await ctx.heartbeat();

  // The platform's checks, reading the tree.
  const readTree = async (file: string): Promise<string | undefined> => {
    if (!known.has(file)) return undefined;
    try {
      return await readFile(path.join(tree, file), 'utf8');
    } catch {
      return undefined;
    }
  };
  const models: MigrationModel[] = [];
  const ai: AiInventory[] = [];
  const mcpTools: McpToolInventory[] = [];
  const ranChecks = await runChecks({
    paths: written.paths,
    read: readTree,
    models,
    ai,
    mcpTools,
    ...(config.checkSettings === undefined ? {} : { settings: config.checkSettings }),
    ...(ctx.licences === undefined ? {} : { licences: ctx.licences }),
  });
  const checkHits =
    keepCheck === undefined ? ranChecks : ranChecks.filter((hit) => keepCheck(hit.check));
  if (ctx.signal.aborted) throw new Error('the scan was stopped');

  // Deterministic AI agent, MCP, instruction-file, and IDE hook security pass (agent-guard).
  const agentGuardReport = await scanAgentSupplyChainTree({
    paths: written.paths,
    read: readTree,
    rootDir: tree,
    respectIgnoreFile: false,
    maxFindings: ENGINE_FINDINGS_MAX + 1,
    signal: ctx.signal,
  });
  const agentGuardHits = agentGuardReport.findings;
  const agentGuardTruncated = agentGuardReport.stats.truncated;
  if (ctx.signal.aborted) throw new Error('the scan was stopped');

  // Whole-tree auth-parity & route-outlier matrix pass (skipped on partial PR diff scans).
  // `includeEdgeVerifyJwt: false` avoids duplicating `panoptes:supabase-verify-jwt-off` from
  // `runChecks` when whole-tree platform checks have already run.
  const authParity =
    keepCheck === undefined
      ? await scanAuthParity(tree, {
          allowedPaths: known,
          read: readTree,
          signal: ctx.signal,
          maxFiles: SCAN_TREE_MAX_FILES,
          maxFileBytes: SCAN_FILE_MAX_BYTES,
          includeEdgeVerifyJwt: false,
          ...(config.checkSettings?.publicFunctions === undefined
            ? {}
            : { publicEdgeFunctions: config.checkSettings.publicFunctions }),
        })
      : null;
  if (ctx.signal.aborted) throw new Error('the scan was stopped');

  // Optional third-party code/repo engines (Trivy, Kingfisher, OSV-Scanner, Zizmor, Actionlint).
  const emptyOptionalDetail = (): OptionalEngineRunDetail => ({
    configured: false,
    outcome: 'not_run',
    reason: 'not_configured',
    findingsCount: 0,
    malformed: 0,
    startedAt: baseAt,
    finishedAt: baseAt,
  });
  const optionalResult =
    config.optionalEngines === undefined
      ? {
          outcomes: {
            trivy: 'not_run' as const,
            kingfisher: 'not_run' as const,
            osv: 'not_run' as const,
            zizmor: 'not_run' as const,
            actionlint: 'not_run' as const,
          },
          details: {
            trivy: emptyOptionalDetail(),
            kingfisher: emptyOptionalDetail(),
            osv: emptyOptionalDetail(),
            zizmor: emptyOptionalDetail(),
            actionlint: emptyOptionalDetail(),
          },
          findings: [],
          malformed: 0,
        }
      : await runOptionalCodeEngines(
          config.optionalEngines,
          { tree, home, out },
          { signal: ctx.signal, heartbeat: ctx.heartbeat, now: clock }
        );
  const optionalOutcomes = optionalResult.outcomes;
  const optionalDetails = optionalResult.details;

  // The reports to file, each engine capped at ENGINE_FINDINGS_MAX.
  const reports: Report[] = [];
  const occurrences = new Map<string, number>();
  const occurrence = (key: string): number => {
    const seen = occurrences.get(key) ?? 0;
    occurrences.set(key, seen + 1);
    return seen;
  };
  // shippedOpengrep is sorted by path, so a single-file buffer avoids holding every file in RAM.
  let cachedFile: {
    path: string;
    bytes: Buffer | null;
    text: string | null;
    lines: string[] | null;
    isRuleContent: boolean;
  } | null = null;
  const loadCachedFile = async (
    filePath: string
  ): Promise<{
    bytes: Buffer | null;
    text: string | null;
    lines: string[] | null;
    isRuleContent: boolean;
  }> => {
    if (cachedFile?.path !== filePath) {
      const bytes = known.has(filePath)
        ? await readFile(path.join(tree, filePath)).catch(() => null)
        : null;
      const text = bytes === null ? null : bytes.toString('utf8');
      const isRuleContent = text !== null && isStaticAnalysisRuleContent(filePath, text);
      cachedFile = { path: filePath, bytes, text, lines: null, isRuleContent };
    }
    return cachedFile;
  };
  const matchedText = async (hit: OpengrepHit): Promise<string> => {
    const file = await loadCachedFile(hit.path);
    if (file.bytes === null) return `${hit.startLine}`;
    return file.bytes.subarray(hit.startOffset, hit.endOffset).toString('utf8');
  };
  const sortedOpengrep = [...opengrepHits].sort(
    (a, b) => a.path.localeCompare(b.path) || a.startOffset - b.startOffset
  );
  const {
    kept: shippedOpengrep,
    notShipped: opengrepNotShipped,
    countOnly: unsafeByFile,
  } = fileableOpengrepHits(sortedOpengrep);
  const WEAK_HASH_OPENGREP_RULES = new Set([
    'panoptes-go-weak-hash',
    'panoptes-java-weak-message-digest',
  ]);
  for (const hit of shippedOpengrep.slice(0, ENGINE_FINDINGS_MAX)) {
    const loaded = await loadCachedFile(hit.path);
    if (loaded.isRuleContent) continue;
    const snippet = (await matchedText(hit)).replace(/\s+/g, ' ').trim();
    if (
      WEAK_HASH_OPENGREP_RULES.has(hit.rule) &&
      loaded.text !== null &&
      /sha[-_]?1/i.test(snippet) &&
      !/md[245]/i.test(snippet)
    ) {
      if (loaded.lines === null) loaded.lines = loaded.text.split('\n');
      if (isRfc4122UuidV5Context(loaded.lines, hit.startLine - 1, hit.path)) continue;
    }
    const index = occurrence(
      ['opengrep', hit.rule, hit.path, snippet].join(String.fromCharCode(0))
    );
    reports.push({
      namespace: 'opengrep',
      rule_id: `opengrep:${hit.rule}`,
      title: cutText(`${firstSentence(hit.message)} (${hit.path})`, 500),
      severity: hit.severity,
      anchor: cutText(codeAnchor(hit.path, snippet, index), 2_000),
      location: {
        path: cutText(hit.path, 1_000),
        start_line: hit.startLine,
        end_line: hit.endLine,
      },
      evidence: {
        engine: 'opengrep',
        engine_version: OPENGREP_VERSION,
        rule: hit.rule,
        path: cutText(hit.path, 1_000),
        start_line: hit.startLine,
        end_line: hit.endLine,
        cwe: hit.cwe,
      },
      description: cutText(
        hit.note === null ? hit.message : `${hit.message} ${hit.note}`,
        FIELD_TEXT_MAX
      ),
      remediation: cutText(
        hit.remediation ?? 'Change the code so the rule no longer matches.',
        FIELD_TEXT_MAX
      ),
      path: hit.path,
      line: hit.startLine,
      markIds: [hit.rule, `opengrep:${hit.rule}`, ...hit.markIds],
      confirm: hit.shipped && hit.note === null,
      suppression: null,
    });
  }
  if (shippedOpengrep.length > ENGINE_FINDINGS_MAX && outcomes.opengrep === 'ok') {
    outcomes.opengrep = 'partial';
    opengrepReason ??= 'opengrep_findings_capped';
  }
  const sortedSecrets = [...secretHits].sort(
    (a, b) => a.path.localeCompare(b.path) || a.startLine - b.startLine
  );
  let secretsPublic = 0;
  let secretsFiled = 0;
  for (const hit of sortedSecrets) {
    if (isStaticAnalysisRulePath(hit.path)) continue;
    const redacted = `${hit.prefix}#${hit.length}`;
    // Counted before a public value is dropped, so a secret beside one keeps its anchor.
    const index = occurrence(
      ['gitleaks', hit.rule, hit.path, redacted].join(String.fromCharCode(0))
    );
    const judged = judgeSecret(hit);
    if (judged.action === 'skip') {
      secretsPublic += 1;
      continue;
    }
    if (secretsFiled >= ENGINE_FINDINGS_MAX) continue;
    secretsFiled += 1;
    const described = hit.description ?? `gitleaks rule ${hit.rule} matched.`;
    const variable = hit.variable;
    reports.push({
      namespace: 'gitleaks',
      rule_id: `gitleaks:${hit.rule}`,
      title: cutText(`A ${hit.rule} secret is in ${hit.path}`, 500),
      severity: judged.severity,
      anchor: cutText(`${hit.path}#${redacted}#${index}`, 2_000),
      location: {
        path: cutText(hit.path, 1_000),
        start_line: hit.startLine,
        end_line: hit.endLine,
      },
      evidence: {
        engine: 'gitleaks',
        engine_version: GITLEAKS_VERSION,
        rule: hit.rule,
        path: cutText(hit.path, 1_000),
        start_line: hit.startLine,
        end_line: hit.endLine,
        secret_prefix: cutText(hit.prefix, 16),
        secret_length: hit.length,
        entropy: hit.entropy,
        secret_format: hit.format,
        ...(variable === null ? {} : { variable: cutText(variable, 200) }),
      },
      description: cutText(`${described} ${judged.reason}`, FIELD_TEXT_MAX),
      remediation:
        'Revoke the secret where it was issued, then remove it from the file and load it from ' +
        'the environment or a secret store. Removing it from the tree does not remove it from ' +
        'the history.',
      path: hit.path,
      line: hit.startLine,
      // A mark may suppress only a generic rule's hit: a provider-specific key is a key
      // whatever a comment beside it says.
      markIds: GENERIC_SECRET_RULES.has(hit.rule) ? [hit.rule, `gitleaks:${hit.rule}`] : [],
      confirm: false,
      suppression: null,
    });
  }
  if (secretHits.length - secretsPublic > ENGINE_FINDINGS_MAX && outcomes.gitleaks === 'ok') {
    outcomes.gitleaks = 'partial';
    gitleaksReason ??= 'gitleaks_findings_capped';
  }
  for (const hit of checkHits) {
    const check = CHECKS[hit.check];
    reports.push({
      namespace: 'panoptes',
      rule_id: `panoptes:${hit.check}`,
      title: cutText(hit.title, 500),
      severity: hit.severity ?? check.severity,
      anchor: cutText(hit.anchor, 2_000),
      location: { path: cutText(hit.path, 1_000), start_line: hit.line, end_line: hit.line },
      evidence: {
        check: hit.check,
        path: cutText(hit.path, 1_000),
        line: hit.line,
        ...Object.fromEntries(
          Object.entries(hit.evidence).map(([key, value]) => [
            key,
            typeof value === 'string' ? cutText(value, 1_000) : value,
          ])
        ),
      },
      description: cutText(check.description, FIELD_TEXT_MAX),
      remediation: cutText(check.remediation, FIELD_TEXT_MAX),
      path: hit.path,
      line: hit.line,
      ...(hit.lines === undefined ? {} : { lines: hit.lines }),
      markIds: [hit.check, `panoptes:${hit.check}`, ...(check.markIds ?? [])],
      confirm: pathTier(hit.path) === undefined,
      suppression: null,
    });
  }
  for (const hit of agentGuardHits.slice(0, ENGINE_FINDINGS_MAX)) {
    reports.push({
      namespace: 'panoptes',
      rule_id: `panoptes:${hit.ruleId}`,
      title: cutText(hit.title, 500),
      severity: hit.severity,
      anchor: cutText(hit.anchor, 2_000),
      location: {
        path: cutText(hit.path, 1_000),
        start_line: hit.line,
        end_line: hit.endLine ?? hit.line,
        start_column: hit.column,
      },
      evidence: {
        engine: 'agent-guard',
        rule: hit.ruleId,
        category: hit.category,
        cwe: hit.cwe,
        owasp_llm: hit.owaspLlm,
        mitre_atlas: hit.mitreAtlas,
        path: cutText(hit.path, 1_000),
        line: hit.line,
        column: hit.column,
        ...Object.fromEntries(
          Object.entries(hit.evidence).map(([key, value]) => [
            key,
            typeof value === 'string' ? cutText(value, 1_000) : value,
          ])
        ),
      },
      description: cutText(hit.description, FIELD_TEXT_MAX),
      remediation: cutText(hit.remediation, FIELD_TEXT_MAX),
      path: hit.path,
      line: hit.line,
      // Untrusted repositories must not self-suppress critical/high agent-guard detections via
      // inline `nosemgrep` comments (matching provider-specific secrets above).
      markIds:
        hit.severity === 'critical' || hit.severity === 'high'
          ? []
          : [hit.ruleId, `panoptes:${hit.ruleId}`],
      confirm: pathTier(hit.path) === undefined,
      suppression: null,
    });
  }
  if (authParity !== null) {
    const authParityHits =
      keepCheck === undefined
        ? authParity.findings.filter(
            (hit) => hit.ruleId !== 'auth-parity-edge-verify-jwt-unverified'
          )
        : authParity.findings;
    for (const hit of authParityHits.slice(0, ENGINE_FINDINGS_MAX)) {
      reports.push({
        namespace: 'panoptes',
        rule_id: `panoptes:${hit.ruleId}`,
        title: cutText(hit.title, 500),
        severity: hit.severity,
        anchor: cutText(hit.anchor, 2_000),
        location: {
          path: cutText(hit.file, 1_000),
          start_line: hit.line,
          end_line: hit.line,
        },
        evidence: {
          engine: 'auth-parity',
          rule: hit.ruleId,
          cwe: hit.cwe,
          path: cutText(hit.file, 1_000),
          line: hit.line,
          peer_count: hit.peerEvidence.length,
          ...Object.fromEntries(
            Object.entries(hit.evidence).map(([key, value]) => [
              key,
              typeof value === 'string' ? cutText(value, 1_000) : value,
            ])
          ),
        },
        description: cutText(hit.message, FIELD_TEXT_MAX),
        remediation: cutText(hit.remediation, FIELD_TEXT_MAX),
        path: hit.file,
        line: hit.line,
        markIds: [hit.ruleId, `panoptes:${hit.ruleId}`],
        confirm: pathTier(hit.file) === undefined,
        suppression: null,
      });
    }
  }
  // Build deterministic static package reachability index once per whole-tree branch scan
  // whenever OSV / Trivy SCA findings are present. Never suppresses, lowers, or drops findings.
  let reachabilityIndex: RepoImportIndex | null = null;
  if (keepCheck === undefined) {
    const hasScaFindings = optionalResult.findings
      .slice(0, ENGINE_FINDINGS_MAX)
      .some(
        (hit) =>
          hit.namespace !== 'nuclei_passive' &&
          !isStaticAnalysisRulePath(hit.path) &&
          extractScaTargetFromEvidence(hit.namespace, hit.evidence, hit.path) !== null
      );
    if (hasScaFindings) {
      reachabilityIndex = await buildRepoImportIndex(tree, { signal: ctx.signal });
    }
  }
  for (const hit of optionalResult.findings.slice(0, ENGINE_FINDINGS_MAX)) {
    if (hit.namespace === 'nuclei_passive') continue;
    if (isStaticAnalysisRulePath(hit.path)) continue;
    const scaTarget =
      reachabilityIndex === null
        ? null
        : extractScaTargetFromEvidence(hit.namespace, hit.evidence, hit.path, {
            title: hit.title,
            description: hit.description,
          });
    const evidence: Record<string, unknown> =
      reachabilityIndex !== null && scaTarget !== null
        ? {
            ...hit.evidence,
            reachability: analyzePackageReachability(reachabilityIndex, scaTarget),
          }
        : { ...hit.evidence };
    reports.push({
      namespace: hit.namespace,
      rule_id: hit.ruleId,
      title: cutText(hit.title, 500),
      severity: hit.severity,
      anchor: cutText(hit.anchor, 2_000),
      location: hit.location,
      evidence,
      description: cutText(hit.description, FIELD_TEXT_MAX),
      remediation: cutText(hit.remediation, FIELD_TEXT_MAX),
      path: hit.path,
      line: hit.startLine,
      markIds: [hit.ruleId],
      confirm: pathTier(hit.path) === undefined,
      suppression: null,
    });
  }

  // Marks in the code: group reports by file path so only one file's lines are held in memory at
  // a time.
  const reportsByPath = new Map<string, Report[]>();
  for (const report of reports) {
    if (report.markIds.length === 0) continue;
    const list = reportsByPath.get(report.path) ?? [];
    list.push(report);
    reportsByPath.set(report.path, list);
  }
  const suppressedByRule: Record<string, number> = {};
  let suppressedByMark = 0;
  let marksWithoutReason = 0;
  for (const [file, group] of reportsByPath) {
    const text = await readTree(file);
    if (text === undefined) continue;
    const lines = text.split('\n');
    for (const report of group) {
      const judged = judgeMarks(
        (report.lines ?? [report.line]).map((line) => markFor(lines, line)),
        report.markIds
      );
      if (judged.outcome === 'suppressed') {
        report.suppression = judged.reason;
        report.evidence.suppressed_by = 'mark';
        const rule = report.rule_id.slice(report.rule_id.indexOf(':') + 1);
        suppressedByRule[rule] = (suppressedByRule[rule] ?? 0) + 1;
        suppressedByMark += 1;
      } else if (judged.outcome === 'no_reason') {
        report.evidence.mark_without_reason = true;
        marksWithoutReason += 1;
      }
    }
  }

  return {
    outcomes,
    optionalOutcomes,
    optionalDetails,
    opengrepTiming,
    opengrepReason,
    gitleaksTiming,
    gitleaksReason,
    opengrepHits,
    opengrepErrorPaths,
    opengrepMs,
    secretHits,
    gitleaksMs,
    readTree,
    models,
    ai,
    mcpTools,
    checkHits,
    agentGuardHits,
    agentGuardTruncated,
    authParity,
    reports,
    opengrepNotShipped,
    unsafeByFile,
    secretsPublic,
    suppressedByRule,
    suppressedByMark,
    marksWithoutReason,
  };
}

interface Settle {
  repoId: string;
  jobId: string;
  assetKey: string;
  branch: string;
  commit: string;
  branches: readonly string[];
  syncState: Record<string, unknown>;
  scanState: Record<string, unknown>;
  /** The ids of the findings this scan filed. */
  reported: ReadonlySet<string>;
  completed: Readonly<Record<Namespace, boolean>>;
  opengrepErrorPaths: ReadonlySet<string>;
  /** The files this scan did not read (tree.ts). */
  unread: UnreadFiles;
  licences: LicenceJudge;
  at: Date;
  counts: { findings_closed: number; findings_waived: number };
}

const SETTLE_NAMESPACES: ReadonlySet<string> = new Set([
  'opengrep',
  'gitleaks',
  'panoptes',
  'trivy_config',
  'trivy_vuln',
  'kingfisher',
  'osv',
  'zizmor',
  'actionlint',
]);

type CodeEngineKey =
  'opengrep' | 'gitleaks' | 'panoptes' | 'trivy' | 'kingfisher' | 'osv' | 'zizmor' | 'actionlint';

const ENGINE_BY_NAMESPACE: Readonly<Record<Namespace, CodeEngineKey>> = {
  opengrep: 'opengrep',
  gitleaks: 'gitleaks',
  panoptes: 'panoptes',
  trivy_config: 'trivy',
  trivy_vuln: 'trivy',
  kingfisher: 'kingfisher',
  osv: 'osv',
  zizmor: 'zizmor',
  actionlint: 'actionlint',
};

const CODE_PRODUCTION_BRANCHES: ReadonlySet<string> = new Set(['main', 'master', 'production']);

function namespaceOf(ruleId: string): Namespace | undefined {
  const prefix = ruleId.slice(0, ruleId.indexOf(':'));
  return SETTLE_NAMESPACES.has(prefix) ? (prefix as Namespace) : undefined;
}

function readBranchCommit(stateMap: Record<string, unknown>, branch: string): string | null {
  const raw = stateMap[branch];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const commit = (raw as Record<string, unknown>).commit;
  return typeof commit === 'string' && /^[0-9a-f]{7,64}$/i.test(commit)
    ? commit.toLowerCase()
    : null;
}

function readBranchSyncInfo(
  syncState: Record<string, unknown>,
  branch: string
): { commit: string; syncedAt: Date | null } | null {
  const raw = syncState[branch];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const commit = readBranchCommit(syncState, branch);
  if (commit === null) return null;
  const entry = raw as Record<string, unknown>;
  const syncedRaw = typeof entry.synced_at === 'string' ? new Date(entry.synced_at) : null;
  const syncedAt = syncedRaw !== null && !Number.isNaN(syncedRaw.getTime()) ? syncedRaw : null;
  return { commit, syncedAt };
}

function isCommitSupersededBySync(
  syncState: Record<string, unknown>,
  branch: string,
  scanCommit: string | null,
  scanFinishedAt: Date
): boolean {
  if (scanCommit === null) return false;
  const sync = readBranchSyncInfo(syncState, branch);
  if (sync === null || sync.commit === scanCommit.toLowerCase()) return false;
  return sync.syncedAt === null || sync.syncedAt.getTime() >= scanFinishedAt.getTime();
}

function readBranchLegacyEngineClean(
  scanState: Record<string, unknown>,
  branch: string,
  engine: CodeEngineKey
): { finishedAt: Date; commit: string | null } | null {
  const raw = scanState[branch];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const entry = raw as Record<string, unknown>;
  if (entry.truncated === true) return null;
  const engines =
    typeof entry.engines === 'object' && entry.engines !== null && !Array.isArray(entry.engines)
      ? (entry.engines as Record<string, unknown>)
      : null;
  if (engines?.[engine] !== 'ok') return null;
  const scannedRaw = typeof entry.scanned_at === 'string' ? new Date(entry.scanned_at) : null;
  if (scannedRaw === null || Number.isNaN(scannedRaw.getTime())) return null;
  return { finishedAt: scannedRaw, commit: readBranchCommit(scanState, branch) };
}

/** The most unread files, and the most characters of their paths, one branch's state lists. */
const UNREAD_FILES_MAX = 500;
const UNREAD_CHARS_MAX = 50_000;

/** What a branch's scan state keeps of its unread files: null when they are too many to list. */
function unreadFilesState(unread: UnreadFiles): UnreadFiles | null {
  const paths = [...unread.all, ...unread.engines];
  const chars = paths.reduce((sum, file) => sum + file.length, 0);
  return paths.length > UNREAD_FILES_MAX || chars > UNREAD_CHARS_MAX ? null : unread;
}

const unreadFilesSchema = z.object({
  unread_files: z.object({ all: z.array(z.string()), engines: z.array(z.string()) }),
});

/**
 * The files a branch's last stored scan did not read, or null when its state has no list (they were
 * too many, or it was written before the list was kept).
 */
function readBranchUnreadFiles(
  scanState: Record<string, unknown>,
  branch: string
): UnreadFiles | null {
  const entry = unreadFilesSchema.safeParse(scanState[branch]);
  return entry.success ? entry.data.unread_files : null;
}

function isStaleForBranch(seenOn: Record<string, unknown>, branch: string, at: Date): boolean {
  const raw = seenOn[branch];
  if (typeof raw !== 'string') return false;
  const parsed = Date.parse(raw);
  return Number.isFinite(parsed) && at.getTime() < parsed;
}

/**
 * After the filings: drops this branch from `seen_on` independently per completed engine (so clean
 * `osv` resolves its own findings even when `trivy` fails, while `trivy` findings stay untouched),
 * enforces strict fail-closed multi-branch verification before closing (including `triaged`
 * findings while preserving owner & triage comments), and moves production findings cleared on
 * staging to `awaiting_promotion`.
 */
async function settle(tx: TransactionSql, s: Settle): Promise<void> {
  // Load latest per-(branch, engine) execution health for this repository from `scan_engine_runs`.
  const runRows = await tx<
    {
      branch: string | null;
      engine: string;
      outcome: string;
      partial_coverage: boolean;
      finished_at: Date;
    }[]
  >`
    select distinct on (branch, engine) branch, engine, outcome, partial_coverage, finished_at
    from scan_engine_runs
    where repo_id = ${s.repoId}
      and branch = any(${[...s.branches]}::text[])
      and engine in ('opengrep', 'gitleaks', 'trivy', 'kingfisher', 'osv', 'zizmor', 'actionlint')
    order by branch, engine, finished_at desc, id desc`;

  const latestRunByKey = new Map<
    string,
    { outcome: string; partialCoverage: boolean; finishedAt: Date }
  >();
  for (const row of runRows) {
    if (row.branch === null) continue;
    latestRunByKey.set(`${row.branch}\0${row.engine}`, {
      outcome: row.outcome,
      partialCoverage: row.partial_coverage,
      finishedAt: row.finished_at,
    });
  }

  const currentBranchSuperseded = isCommitSupersededBySync(s.syncState, s.branch, s.commit, s.at);

  const unreadByBranch = new Map(
    s.branches.map((wb) => {
      const unread = wb === s.branch ? s.unread : readBranchUnreadFiles(s.scanState, wb);
      return [
        wb,
        unread === null ? null : { all: new Set(unread.all), engines: new Set(unread.engines) },
      ];
    })
  );
  /** Whether a branch's last scan did not read `file` whole for the namespace, or cannot say. */
  const unscannedOn = (wb: string, namespace: Namespace, file: string | null): boolean => {
    if (file === null) return false;
    const unread = unreadByBranch.get(wb) ?? null;
    if (unread === null || unread.all.has(file)) return true;
    if ((namespace === 'opengrep' || namespace === 'gitleaks') && unread.engines.has(file)) {
      return true;
    }
    return wb === s.branch && namespace === 'opengrep' && s.opengrepErrorPaths.has(file);
  };

  /** The branch's last run of the namespace's engine, when it proves a finding in `file` is gone. */
  const branchCleanRun = (
    wb: string,
    namespace: Namespace,
    file: string | null
  ): { finishedAt: Date; commit: string | null } | null => {
    if (unscannedOn(wb, namespace, file)) return null;
    const engine = ENGINE_BY_NAMESPACE[namespace];
    if (wb === s.branch) {
      return s.completed[namespace] && !currentBranchSuperseded
        ? { finishedAt: s.at, commit: s.commit.toLowerCase() }
        : null;
    }
    const scanCommit = readBranchCommit(s.scanState, wb);
    if (engine === 'panoptes') {
      const legacy = readBranchLegacyEngineClean(s.scanState, wb, 'panoptes');
      if (legacy === null) return null;
      if (isCommitSupersededBySync(s.syncState, wb, legacy.commit, legacy.finishedAt)) {
        return null;
      }
      return legacy;
    }
    const recorded = latestRunByKey.get(`${wb}\0${engine}`);
    if (recorded !== undefined) {
      if (recorded.outcome !== 'ok' || recorded.partialCoverage) return null;
      if (isCommitSupersededBySync(s.syncState, wb, scanCommit, recorded.finishedAt)) return null;
      return { finishedAt: recorded.finishedAt, commit: scanCommit };
    }
    const fallback = readBranchLegacyEngineClean(s.scanState, wb, engine);
    if (fallback === null) return null;
    if (isCommitSupersededBySync(s.syncState, wb, fallback.commit, fallback.finishedAt)) {
      return null;
    }
    return fallback;
  };

  const rows = (
    await tx`
      select f.id, f.rule_id, f.status, f.seen_on, f.location, f.first_seen_at, f.last_seen_at, f.reopened_at,
             f.evidence ->> 'package' as package, f.evidence ->> 'version' as version,
             f.evidence ->> 'licence' as licence
      from findings f join assets a on a.id = f.asset_id
      where a.key = ${s.assetKey} and f.source = 'scanner'
        and (f.status in ('open', 'awaiting_promotion', 'triaged') or (f.status = 'accepted_risk'
          and f.evidence ->> 'suppressed_by' = ${LICENSE_POLICY_MARK}))
        and (
          f.rule_id like 'opengrep:%'
          or f.rule_id like 'gitleaks:%'
          or f.rule_id like 'panoptes:%'
          or f.rule_id like 'trivy_config:%'
          or f.rule_id like 'trivy_vuln:%'
          or f.rule_id like 'kingfisher:%'
          or f.rule_id like 'osv:%'
          or f.rule_id like 'zizmor:%'
          or f.rule_id like 'actionlint:%'
        )
        and not exists (select 1 from intake_entries e where e.finding_id = f.id)
      for no key update of f`
  ).map((row) => findingRowSchema.parse(row));

  for (const row of rows) {
    const namespace = namespaceOf(row.rule_id);
    if (namespace === undefined) continue;
    const engine = ENGINE_BY_NAMESPACE[namespace];
    const staleScan =
      currentBranchSuperseded ||
      s.at.getTime() < row.last_seen_at.getTime() ||
      isStaleForBranch(row.seen_on, s.branch, s.at);
    if (staleScan) continue;

    const pkg = licencePackageOf(row.rule_id, {
      ecosystem: null,
      package: row.package,
      version: row.version,
    });
    const waiver = pkg === null || s.reported.has(row.id) ? null : s.licences.waived(pkg);
    if (pkg !== null && waiver !== null) {
      // The package is still on this branch, so the finding is neither fixed nor promoted.
      await tx`
        update findings set seen_on = seen_on || jsonb_build_object(${s.branch}::text, ${s.at}::timestamptz)
        where id = ${row.id}`;
      const elsewhere = Object.keys(row.seen_on).some(
        (key) => key !== s.branch && s.branches.includes(key)
      );
      // Another branch may hold it under other terms: the finding keeps what was last reported.
      const file = row.location?.path;
      const accepted = elsewhere
        ? s.licences.wouldWaive(
            { ...pkg, version: row.version ?? '', path: typeof file === 'string' ? file : null },
            row.licence
          )
        : waiver;
      if (accepted !== null && (await acceptByLicensePolicy(tx, row.id, accepted, s.at))) {
        s.counts.findings_waived += 1;
      }
      continue;
    }

    // A run that did not read the finding's file is no evidence that the finding is gone.
    const file = typeof row.location?.path === 'string' ? row.location.path : null;
    const unscanned = unscannedOn(s.branch, namespace, file);
    const seen = Object.keys(row.seen_on).filter((key) => s.branches.includes(key));
    let keep = seen;
    if (!s.reported.has(row.id) && s.completed[namespace] && !unscanned) {
      keep = seen.filter((key) => key !== s.branch);
    }
    if (keep.length !== Object.keys(row.seen_on).length) {
      await tx`
        update findings set seen_on = coalesce(
          (select jsonb_object_agg(key, value) from jsonb_each(seen_on)
           where key = any(${keep}::text[])), '{}'::jsonb)
        where id = ${row.id}`;
    }
    if (keep.length === 0) {
      // A finding that was never filed by a branch scan (empty seen_on and no location.branch) is left alone.
      const hadBranchProvenance =
        Object.keys(row.seen_on).length > 0 || typeof row.location?.branch === 'string';
      if (!hadBranchProvenance || !s.completed[namespace]) continue;

      // Fail closed: require every watched branch to have a clean full-coverage run for THIS engine
      // at or after the finding's latest observation/reopen before closing as fixed.
      const verificationAnchor = row.reopened_at ?? row.first_seen_at;
      const commits: Record<string, string> = {};
      let allBranchesClean = true;
      for (const wb of s.branches) {
        const clean = branchCleanRun(wb, namespace, file);
        if (clean === null || clean.finishedAt.getTime() < verificationAnchor.getTime()) {
          allBranchesClean = false;
          break;
        }
        if (clean.commit !== null) commits[wb] = clean.commit;
      }
      const branchesVerified = [...s.branches].sort();
      if (
        allBranchesClean &&
        (await closeFinding(
          tx,
          row.id,
          s.at,
          closureCommentFor(engine, branchesVerified, commits),
          {
            includeTriaged: true,
            closureEvidence: {
              engine,
              branches_verified: branchesVerified,
              commits,
              job_id: s.jobId,
              verified_at: s.at.toISOString(),
              mode: 'auto_all_watched_branches',
            },
          }
        ))
      ) {
        s.counts.findings_closed += 1;
      }
      continue;
    }
    if (row.status === 'triaged' || row.status === 'accepted_risk') {
      // Preserve a triage acknowledgment or a waiver while the finding is on remaining branches.
      continue;
    }
    const stagingCleanRun = s.branches.includes('staging')
      ? branchCleanRun('staging', namespace, file)
      : null;
    const stagingWasObserved = Object.prototype.hasOwnProperty.call(row.seen_on, 'staging');
    const stagingObservedRaw = stagingWasObserved ? row.seen_on.staging : undefined;
    const stagingObservedAt =
      typeof stagingObservedRaw === 'string' ? Date.parse(stagingObservedRaw) : Number.NaN;
    // When a finding has only ever been seen on production (never on staging) and was not
    // reopened, a clean full-coverage staging run from the same sweep proves staging is already
    // clean regardless of whether staging or main claimed first. If it was observed on staging
    // or reopened, require a clean staging run strictly at or after that anchor.
    const stagingAnchor =
      row.reopened_at !== null
        ? row.reopened_at.getTime()
        : stagingWasObserved
          ? Math.max(
              row.first_seen_at.getTime(),
              Number.isFinite(stagingObservedAt) ? stagingObservedAt : 0
            )
          : null;
    const stagingCleanForEngine =
      stagingCleanRun !== null &&
      (stagingAnchor === null || stagingCleanRun.finishedAt.getTime() >= stagingAnchor);
    const hasProd = keep.some((b) => CODE_PRODUCTION_BRANCHES.has(b));
    const status =
      hasProd &&
      !keep.includes('staging') &&
      s.branches.includes('staging') &&
      (stagingCleanForEngine || row.status === 'awaiting_promotion')
        ? 'awaiting_promotion'
        : 'open';
    if (status !== row.status) {
      await setStatus(
        tx,
        [row.id],
        status,
        status === 'awaiting_promotion' ? COMMENT_AWAITING : COMMENT_BACK_ON_STAGING,
        { kind: 'system' },
        s.at
      );
    }
  }
}
