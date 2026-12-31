// Budgeted deep security audit and PR diff review job handlers (`audit.unit_review` and
// `audit.diff_review`). Strictly off by default: the scanner registers these handlers only when
// PANOPTES_SCANNER_DEEP_AUDIT_ENABLED=true, AND every run checks model_settings.enabled before
// fetching or calling a model. All model calls route through @panoptes/capabilities' spend ledger
// (runModelCallTracked) and @panoptes/models' OpenRouter provider (with source-aware redaction,
// data_collection: deny and zdr: true).
import {
  branchSchema,
  ciAuditBudgetLeft,
  fileFinding,
  isWatchableUrl,
  repoNameSchema,
  repositoryAsset,
  runModelCallTracked,
} from '@panoptes/capabilities';
import {
  DEEP_AUDIT_DEFAULT_BUDGET_MICROS,
  DEEP_AUDIT_SKILL_COMMIT,
  DEEP_AUDIT_SKILL_VERSION,
  DEFAULT_UNIT_MAX_BYTES,
  DEFAULT_UNIT_MAX_FILES,
  MODEL_CAP_MAX_MICROS,
  SEVERITIES,
  type DeepAuditRunState,
  type DeepAuditVerdict,
  type ModelProfileSettings,
  type ModelProvider,
  type ModelResult,
  type RankedAuditUnit,
  classifyAuditFile,
  computeUnitBlobHash,
  effectiveModelProfiles,
  modelCallBoundMicros,
  modelProfileOverridesSchema,
  modelSettingsFromRow,
  rankAuditUnits,
  untrustedSource,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { redactSourceForAudit } from '@panoptes/models';
import { z } from 'zod';
import { cutText } from '../close.js';
import { fetchBranch } from '../inventory/git.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { fetchBranchDiff } from './git-diff.js';
import { loadOpenHighCriticalFindings, planRepositoryAudit } from './planner.js';
import {
  type DiffReviewFinding,
  type NormalizedVerifyVerdict,
  type UnitReviewFinding,
  candidateFindingId,
  deepAuditRuleId,
  parseDiffReviewOutput,
  parseUnitReviewOutput,
  parseVerifyOutput,
} from './schemas.js';
import {
  type DeterministicFindingSummary,
  type LoadedAuditSkill,
  MAX_VERIFY_CANDIDATES_BYTES,
  MAX_VERIFY_EXCERPTS_BYTES,
  type VerifyCandidatePromptItem,
  loadVerifiedAuditSkill,
  redactRawPreservingLines,
  renderDiffReviewPrompt,
  renderUnitReviewPrompt,
  renderVerifyPrompt,
  sanitizeLine,
} from './skill.js';

const SYSTEM_ACTOR = { kind: 'system' } as const;
const UNIT_MAX_OUTPUT_TOKENS = 4_000;
const VERIFY_MAX_OUTPUT_TOKENS = 4_000;
const VERIFY_BATCH_SIZE = 10;
const VERIFY_EXCERPT_RADIUS = 30;
const MAX_PROVENANCE_JSON_CHARS = 95_000;

export interface DeepAuditConfig {
  readonly scratchDir: string;
  readonly token: () => Promise<string | undefined>;
  readonly checkoutMaxBytes: number;
  readonly provider: ModelProvider;
  readonly skillDir?: string;
  readonly now?: () => Date;
  readonly fetchBranchFn?: typeof fetchBranch;
  readonly fetchBranchDiffFn?: typeof fetchBranchDiff;
}

const unitPayloadSchema = z.object({
  run_id: z.guid().optional(),
  repo: repoNameSchema,
  branch: branchSchema,
  budget_micros: z.int().min(0).max(MODEL_CAP_MAX_MICROS).default(DEEP_AUDIT_DEFAULT_BUDGET_MICROS),
  stale_only: z.boolean().default(true),
  max_files: z.int().min(1).max(50).default(DEFAULT_UNIT_MAX_FILES),
  max_bytes: z.int().min(1024).max(96_000).default(DEFAULT_UNIT_MAX_BYTES),
  scope: z.array(z.string().min(1).max(300)).max(50).optional(),
  exclude: z.array(z.string().min(1).max(300)).max(50).optional(),
});

const deterministicSummaryItemSchema = z.object({
  engine: z.string().min(1).max(40),
  rule_id: z.string().min(1).max(120),
  severity: z.enum(SEVERITIES),
  path: z.string().min(1).max(400),
  line: z.int().min(1).optional(),
});

const diffPayloadSchema = z.object({
  run_id: z.guid().optional(),
  repo: repoNameSchema,
  branch: branchSchema,
  base_branch: branchSchema,
  head_sha: z
    .string()
    .regex(/^([0-9a-f]{40}|[0-9a-f]{64})$/)
    .optional(),
  pr_number: z.int().min(1).max(2_147_483_647).optional(),
  budget_micros: z.int().min(0).max(MODEL_CAP_MAX_MICROS).default(DEEP_AUDIT_DEFAULT_BUDGET_MICROS),
  diff_hash: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .optional(),
  deterministic_summary: z.array(deterministicSummaryItemSchema).max(40).optional(),
});

interface PendingCandidate {
  readonly id: string;
  readonly unitId: string;
  readonly blobHash: string;
  readonly modelCallId: string;
  readonly modelUsed: string | null;
  readonly providerRequestId: string | null;
  readonly finding: UnitReviewFinding | DiffReviewFinding;
  readonly change?: 'introduced' | 'reopened' | 'exposed';
}

function stripUnsafeControlChars(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (
      (code >= 0x00 && code <= 0x08) ||
      code === 0x0b ||
      code === 0x0c ||
      code === 0x0d ||
      (code >= 0x0e && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069)
    ) {
      continue;
    }
    out += text[i];
  }
  return out;
}

function scrubStored(text: string, maxLen: number): string {
  const normalized = stripUnsafeControlChars(text.replace(/\r\n/g, '\n'));
  return cutText(redactSourceForAudit(normalized).text.trim(), maxLen);
}

const PROVENANCE_TRIM_FIELDS = [
  'path',
  'fix',
  'verify_reason',
  'attacker',
  'missing_control',
  'impact',
  'before',
  'gain',
  'preconditions',
  'would_need',
  'would_give',
  'verify_evidence',
  'holds_if',
  'input_controller',
] as const;

/** Ensures serialized provenance stays comfortably under fileFinding's 100,000-character JSON cap. */
function fitProvenance(provenance: Record<string, unknown>): Record<string, unknown> {
  if (JSON.stringify(provenance).length <= MAX_PROVENANCE_JSON_CHARS) return provenance;
  const copy: Record<string, unknown> = { ...provenance };
  for (const cap of [1500, 800, 300, 120]) {
    for (const key of PROVENANCE_TRIM_FIELDS) {
      const value = copy[key];
      if (typeof value === 'string' && value.length > cap) {
        copy[key] = cutText(value, cap);
      }
    }
    if (JSON.stringify(copy).length <= MAX_PROVENANCE_JSON_CHARS) return copy;
  }
  return copy;
}

function billedMicros(
  outcome:
    | { ok: true; result: ModelResult }
    | {
        ok: false;
        charge: { sent: boolean; charge?: string; usage?: { costMicros: number | null } };
      },
  boundMicros: number | null
): number {
  if (outcome.ok) return outcome.result.costMicros ?? boundMicros ?? 0;
  if (!outcome.charge.sent || outcome.charge.charge === 'none') return 0;
  if (outcome.charge.charge === 'reported')
    return outcome.charge.usage?.costMicros ?? boundMicros ?? 0;
  return boundMicros ?? 0;
}

function toVerifyPromptItems(batch: readonly PendingCandidate[]): VerifyCandidatePromptItem[] {
  return batch.map((c) => ({
    id: c.id,
    unitId: c.unitId,
    title: c.finding.title,
    severity: c.finding.severity,
    confidence: c.finding.confidence,
    category: c.finding.category,
    file: c.finding.file,
    line: c.finding.line,
    attacker: c.finding.attacker,
    path: c.finding.path,
    missing_control: c.finding.missing_control,
    impact: c.finding.impact,
    fix: c.finding.fix,
    ...('holds_if' in c.finding && c.finding.holds_if != null
      ? { holds_if: c.finding.holds_if }
      : {}),
    ...(c.change === undefined ? {} : { change: c.change }),
  }));
}

/**
 * Computes the exact budget reserve needed to verify all already-collected candidates (using exact
 * serialized request bytes via `provider.prepare`) plus a realistic worst-case verify session for
 * potential findings from the upcoming unit or diff.
 */
function verifyReserveMicrosFor(options: {
  provider: ModelProvider;
  skill: LoadedAuditSkill;
  mode: 'unit' | 'diff';
  auditProfile: ModelProfileSettings;
  candidates: readonly PendingCandidate[];
  contents: ReadonlyMap<string, string>;
  upcomingCodeBytes: number;
}): number {
  if (options.provider.name === 'ollama' || options.provider.name === 'llamacpp') {
    return 0;
  }
  let reserve = 0;
  for (let offset = 0; offset < options.candidates.length; offset += VERIFY_BATCH_SIZE) {
    const batch = options.candidates.slice(offset, offset + VERIFY_BATCH_SIZE);
    const excerpts = buildExcerptsForBatch(batch, options.contents);
    const prompt = renderVerifyPrompt(
      options.skill,
      options.mode,
      toVerifyPromptItems(batch),
      excerpts
    );
    const prep = options.provider.prepare(
      {
        profile: 'audit_review',
        purpose: 'deep_audit:verify',
        messages: [
          { role: 'system', content: [prompt.systemPrompt] },
          { role: 'user', content: [untrustedSource(prompt.userSourcePacket)] },
        ],
        maxOutputTokens: VERIFY_MAX_OUTPUT_TOKENS,
      },
      options.auditProfile
    );
    if (prep.ok) {
      reserve += prep.call.boundMicros;
    } else if (prep.refusal.kind === 'per_call_cap') {
      reserve += prep.refusal.boundMicros;
    } else {
      reserve += options.auditProfile.call_cap_micros;
    }
  }

  // Reserve for one additional verify session sized from the verify instructions plus the
  // upcoming unit/diff's bounded candidate metadata and source excerpts (with 1.2x JSON escaping).
  const instructions =
    options.mode === 'diff'
      ? options.skill.diffVerifyInstructions
      : options.skill.unitVerifyInstructions;
  const instrBytes = Buffer.byteLength(instructions, 'utf8');
  const candidateBytes = Math.min(
    MAX_VERIFY_CANDIDATES_BYTES,
    Math.max(8_000, options.upcomingCodeBytes * 2)
  );
  const excerptBytes = Math.min(MAX_VERIFY_EXCERPTS_BYTES, options.upcomingCodeBytes + 2_048);
  const estUpcomingBytes = Math.ceil((instrBytes + candidateBytes + excerptBytes) * 1.2) + 1_024;
  reserve += modelCallBoundMicros(options.auditProfile, estUpcomingBytes, VERIFY_MAX_OUTPUT_TOKENS);
  return reserve;
}

function lineCountOf(content: string | undefined): number {
  if (content === undefined || content === '') return 0;
  const withoutTrailing = content.endsWith('\n') ? content.slice(0, -1) : content;
  if (withoutTrailing === '') return 0;
  return withoutTrailing.split(/\r?\n/).length;
}

function clampFindingLine<T extends UnitReviewFinding | DiffReviewFinding>(
  finding: T,
  contents: ReadonlyMap<string, string>
): T {
  const maxLines = lineCountOf(contents.get(finding.file));
  if (maxLines <= 0 || finding.line <= maxLines) return finding;
  return { ...finding, line: maxLines };
}

async function readModelGate(
  db: Sql
): Promise<{ enabled: boolean; auditProfile: ModelProfileSettings }> {
  const [raw] = await db`select * from model_settings`;
  const row = modelSettingsFromRow(raw);
  const profiles = effectiveModelProfiles(modelProfileOverridesSchema.parse(row.profiles));
  return { enabled: row.enabled, auditProfile: profiles.audit_review };
}

async function ensureRunRow(
  db: Sql,
  input: {
    runId?: string;
    repo: string;
    branch: string;
    mode: 'unit' | 'diff';
    prNumber?: number;
    budgetMicros: number;
    skillCommit: string;
    skillVersion: string;
    diffHash?: string;
    now: Date;
  }
): Promise<string> {
  if (input.runId !== undefined) {
    const existing = await db<{ id: string }[]>`
      update deep_audit_runs
      set state = 'running',
          skill_commit = ${input.skillCommit},
          skill_version = ${input.skillVersion},
          diff_hash = coalesce(diff_hash, ${input.diffHash ?? null})
      where id = ${input.runId}
      returning id`;
    if (existing[0] !== undefined) return existing[0].id;
  }
  const [created] = await db<{ id: string }[]>`
    insert into deep_audit_runs (
      repo, branch, mode, pr_number, budget_micros, state, model_profile,
      skill_commit, skill_version, diff_hash, created_at
    )
    values (
      ${input.repo}, ${input.branch}, ${input.mode}, ${input.prNumber ?? null},
      ${input.budgetMicros}, 'running', 'audit_review',
      ${input.skillCommit}, ${input.skillVersion}, ${input.diffHash ?? null}, ${input.now}
    )
    returning id`;
  if (!created) throw new Error('Could not create deep_audit_runs record');
  return created.id;
}

async function finishRun(
  db: Sql,
  runId: string,
  state: DeepAuditRunState,
  counts: { spentMicros: number; unitsPlanned: number; unitsReviewed: number },
  now: Date
): Promise<void> {
  await db`
    update deep_audit_runs
    set state = ${state},
        spent_micros = ${counts.spentMicros},
        units_planned = ${counts.unitsPlanned},
        units_reviewed = ${counts.unitsReviewed},
        finished_at = ${now}
    where id = ${runId}`;
}

function buildExcerptsForBatch(
  candidates: readonly PendingCandidate[],
  contents: ReadonlyMap<string, string>
): Map<string, string> {
  const excerpts = new Map<string, string>();
  const linesByFile = new Map<string, Set<number>>();
  for (const item of candidates) {
    const set = linesByFile.get(item.finding.file) ?? new Set<number>();
    set.add(item.finding.line);
    linesByFile.set(item.finding.file, set);
  }
  for (const [filePath, targetLines] of linesByFile) {
    const full = contents.get(filePath);
    if (full === undefined) continue;
    const allLines = redactRawPreservingLines(full).split(/\r?\n/);
    if (allLines.length === 0) continue;
    const wanted = new Set<number>();
    for (const lineNo of targetLines) {
      const clamped = Math.min(allLines.length, Math.max(1, lineNo));
      const from = Math.max(1, clamped - VERIFY_EXCERPT_RADIUS);
      const to = Math.min(allLines.length, clamped + VERIFY_EXCERPT_RADIUS);
      for (let n = from; n <= to; n += 1) wanted.add(n);
    }
    const sorted = [...wanted].sort((a, b) => a - b);
    const rendered: string[] = [];
    let prev = 0;
    for (const lineNo of sorted) {
      if (prev !== 0 && lineNo > prev + 1) rendered.push('...');
      rendered.push(`${lineNo}\t${sanitizeLine(allLines[lineNo - 1] ?? '')}`);
      prev = lineNo;
    }
    excerpts.set(filePath, rendered.join('\n'));
  }
  return excerpts;
}

async function verifyAndPersistCandidates(options: {
  db: Sql;
  provider: ModelProvider;
  skill: LoadedAuditSkill;
  mode: 'unit' | 'diff';
  runId: string;
  repo: string;
  branch: string;
  commit: string;
  prNumber?: number;
  candidates: readonly PendingCandidate[];
  contents: ReadonlyMap<string, string>;
  runBudgetMicros: number;
  spentMicros: number;
  onSpend?: (totalSpentMicros: number) => void;
  auditProfile: ModelProfileSettings;
  now: () => Date;
  signal: AbortSignal;
}): Promise<{
  spentMicros: number;
  verifyCalls: number;
  confirmed: number;
  primitive: number;
  refuted: number;
  notSecurity: number;
  unclear: number;
  findingsFiled: number;
  budgetCapped: boolean;
  disabledMidRun: boolean;
  aborted: boolean;
}> {
  let spentMicros = options.spentMicros;
  let verifyCalls = 0;
  let confirmed = 0;
  let primitive = 0;
  let refuted = 0;
  let notSecurity = 0;
  let unclear = 0;
  let findingsFiled = 0;
  let budgetCapped = false;
  let disabledMidRun = false;
  let aborted = false;

  // Deduplicate candidates by id defensively before batching.
  const deduped: PendingCandidate[] = [];
  const seenIds = new Set<string>();
  for (const item of options.candidates) {
    if (seenIds.has(item.id)) continue;
    seenIds.add(item.id);
    deduped.push(item);
  }

  for (let offset = 0; offset < deduped.length; offset += VERIFY_BATCH_SIZE) {
    if (options.signal.aborted) {
      aborted = true;
      break;
    }
    const batch = deduped.slice(offset, offset + VERIFY_BATCH_SIZE);
    const promptItems = toVerifyPromptItems(batch);
    const excerpts = buildExcerptsForBatch(batch, options.contents);
    const prompt = renderVerifyPrompt(options.skill, options.mode, promptItems, excerpts);
    const verifyRequest = {
      profile: 'audit_review' as const,
      purpose: 'deep_audit:verify',
      messages: [
        { role: 'system' as const, content: [prompt.systemPrompt] },
        { role: 'user' as const, content: [untrustedSource(prompt.userSourcePacket)] },
      ],
      maxOutputTokens: VERIFY_MAX_OUTPUT_TOKENS,
    };

    // Compute exact serialized bound via provider.prepare without Math.min(call_cap_micros, ...).
    const prepared = options.provider.prepare(verifyRequest, options.auditProfile);

    let verdicts = new Map<string, NormalizedVerifyVerdict>();
    let verifyCallId: string | null = null;
    let verifyModelUsed: string | null = null;
    let verifyRequestId: string | null = null;

    if (disabledMidRun) {
      // Stop sending further verify calls once model use is disabled or profile is held.
    } else if (!prepared.ok) {
      if (prepared.refusal.kind === 'per_call_cap') {
        budgetCapped = true;
      }
    } else if (spentMicros + prepared.call.boundMicros <= options.runBudgetMicros) {
      const tracked = await runModelCallTracked({
        db: options.db,
        provider: options.provider,
        actor: SYSTEM_ACTOR,
        now: options.now,
        signal: options.signal,
        request: verifyRequest,
      });
      spentMicros += billedMicros(tracked.outcome, tracked.boundMicros);
      options.onSpend?.(spentMicros);
      if (tracked.callId !== null) verifyCallId = tracked.callId;
      if (tracked.reserved) verifyCalls += 1;
      if (options.signal.aborted) {
        aborted = true;
        break;
      }
      if (tracked.outcome.ok && tracked.outcome.result.output.kind === 'text') {
        verifyModelUsed = tracked.outcome.result.modelUsed;
        verifyRequestId = tracked.outcome.result.providerRequestId;
        const expected = new Set(batch.map((c) => c.id));
        const parsed = parseVerifyOutput(tracked.outcome.result.output.text, expected);
        if (parsed.ok) verdicts = parsed.data;
      } else if (!tracked.outcome.ok) {
        if (tracked.outcome.refusal.kind === 'budget_exceeded') {
          budgetCapped = true;
        } else if (tracked.outcome.refusal.kind === 'disabled') {
          disabledMidRun = true;
        }
      }
    } else {
      budgetCapped = true;
    }

    if (options.signal.aborted) {
      aborted = true;
      break;
    }

    const at = options.now();
    for (const candidate of batch) {
      if (options.signal.aborted) {
        aborted = true;
        break;
      }
      const checked = verdicts.get(candidate.id);
      const verdict: DeepAuditVerdict = checked?.verdict ?? 'unclear';
      const severity = checked?.severity ?? candidate.finding.severity;
      const safeTitle = scrubStored(candidate.finding.title, 500) || 'Deep audit finding';
      const safeFile = cutText(candidate.finding.file, 1000);
      const rawProvenance = {
        reviewed_by: 'model',
        no_code_ran: true,
        candidate_id: candidate.id,
        run_id: options.runId,
        unit_id: candidate.unitId,
        blob_hash: candidate.blobHash,
        commit: options.commit,
        branch: options.branch,
        ...(options.prNumber === undefined ? {} : { pr_number: options.prNumber }),
        skill_commit: options.skill.commit,
        skill_version: options.skill.skillVersion,
        model_call_id: candidate.modelCallId,
        model_used: candidate.modelUsed,
        provider_request_id: candidate.providerRequestId,
        verify_call_id: verifyCallId,
        verify_model_used: verifyModelUsed,
        verify_request_id: verifyRequestId,
        verdict,
        confidence: candidate.finding.confidence,
        category: candidate.finding.category,
        ...(candidate.finding.cwe == null ? {} : { cwe: scrubStored(candidate.finding.cwe, 40) }),
        ...(candidate.change === undefined ? {} : { change: candidate.change }),
        line: candidate.finding.line,
        attacker: scrubStored(candidate.finding.attacker, 2000),
        path: scrubStored(candidate.finding.path, 4000),
        missing_control: scrubStored(candidate.finding.missing_control, 2000),
        impact: scrubStored(candidate.finding.impact, 2000),
        fix: scrubStored(candidate.finding.fix, 4000),
        ...('holds_if' in candidate.finding && candidate.finding.holds_if != null
          ? { holds_if: scrubStored(candidate.finding.holds_if, 1000) }
          : {}),
        ...('tracked' in candidate.finding && candidate.finding.tracked != null
          ? { tracked: scrubStored(candidate.finding.tracked, 500) }
          : {}),
        ...(checked === undefined
          ? { verify_reason: 'Verification did not return a verdict for this candidate.' }
          : {
              verify_reason: scrubStored(checked.reason, 2000),
              verify_evidence: scrubStored(checked.evidence, 1000),
              ...(checked.input_controller === null
                ? {}
                : { input_controller: scrubStored(checked.input_controller, 1000) }),
              ...(checked.before === null ? {} : { before: scrubStored(checked.before, 2000) }),
              ...(checked.gain === null ? {} : { gain: scrubStored(checked.gain, 2000) }),
              ...(checked.blast_radius === null ? {} : { blast_radius: checked.blast_radius }),
              ...(checked.preconditions === null
                ? {}
                : { preconditions: scrubStored(checked.preconditions, 2000) }),
              ...(checked.would_need === null
                ? {}
                : { would_need: scrubStored(checked.would_need, 2000) }),
              ...(checked.would_give === null
                ? {}
                : { would_give: scrubStored(checked.would_give, 2000) }),
            }),
      };
      const provenance = fitProvenance(rawProvenance);

      if (verdict === 'confirmed') confirmed += 1;
      else if (verdict === 'primitive') primitive += 1;
      else if (verdict === 'refuted') refuted += 1;
      else if (verdict === 'not_security') notSecurity += 1;
      else unclear += 1;

      await options.db.begin(async (tx) => {
        let findingId: string | null = null;
        // File ONLY confirmed and primitive verdicts into `findings`. Refuted, not_security and
        // unclear verdicts are recorded permanently in `deep_audit_findings` and never deleted.
        // Deep audit never auto-closes findings.
        if (verdict === 'confirmed' || verdict === 'primitive') {
          const asset = await repositoryAsset(tx, options.repo, at);
          const ruleId = deepAuditRuleId(candidate.finding.category);
          const anchor = `${safeFile}:${candidate.finding.line}:${candidate.finding.category.toLowerCase()}`;
          const ref =
            options.prNumber === undefined ? options.branch : `pr-${String(options.prNumber)}`;
          const descriptionLines = [
            `Verdict: ${verdict} (confidence: ${candidate.finding.confidence}).`,
            `Attacker: ${rawProvenance.attacker}`,
            `Path: ${rawProvenance.path}`,
            `Missing control: ${rawProvenance.missing_control}`,
            `Impact: ${rawProvenance.impact}`,
            ...(checked === undefined
              ? []
              : [`Second-pass check: ${scrubStored(checked.reason, 1500)}`]),
            'Reviewed by language model using vendored cloudflare/security-audit-skill; no code ran.',
          ];
          const { filed } = await fileFinding(tx, at, {
            source: 'deep_analysis',
            rule_id: ruleId,
            asset_key: asset.key,
            severity,
            title: safeTitle,
            anchor: cutText(anchor, 2000),
            ref: cutText(ref, 500),
            location: {
              file: safeFile,
              line: candidate.finding.line,
              unit_id: candidate.unitId,
              commit: options.commit,
              branch: options.branch,
              ...(options.prNumber === undefined ? {} : { pr_number: options.prNumber }),
            },
            evidence: provenance,
            description: cutText(descriptionLines.join('\n'), 10_000),
            remediation: cutText(rawProvenance.fix, 10_000),
          });
          findingId = filed.id;
          findingsFiled += 1;
        }
        await tx`
          insert into deep_audit_findings (
            run_id, unit_id, finding_id, verdict, severity, confidence,
            title, file_path, evidence, model_call_id, verify_call_id, created_at
          )
          values (
            ${options.runId}, ${candidate.unitId}, ${findingId}, ${verdict}, ${severity},
            ${candidate.finding.confidence}, ${safeTitle}, ${safeFile},
            ${tx.json(provenance)}, ${candidate.modelCallId}, ${verifyCallId}, ${at}
          )`;
      });
    }
    if (aborted) break;
  }

  return {
    spentMicros,
    verifyCalls,
    confirmed,
    primitive,
    refuted,
    notSecurity,
    unclear,
    findingsFiled,
    budgetCapped,
    disabledMidRun,
    aborted,
  };
}

/** Job handler for `audit.unit_review`: deterministic unit plan, risk ranking, budgeted review + verification. */
export function auditUnitReview(config: DeepAuditConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  const doFetchBranch = config.fetchBranchFn ?? fetchBranch;

  return async (job, ctx) => {
    const payload = readPayload(job.payload.text, unitPayloadSchema);
    const gate = await readModelGate(ctx.db);
    if (!gate.enabled) {
      if (payload.run_id !== undefined) {
        await finishRun(
          ctx.db,
          payload.run_id,
          'failed',
          { spentMicros: 0, unitsPlanned: 0, unitsReviewed: 0 },
          now()
        );
      }
      return {
        disabled: true,
        units_planned: 0,
        units_reviewed: 0,
        model_calls: 0,
        findings_filed: 0,
      };
    }

    let runId: string | undefined = payload.run_id;
    let cleanup: (() => Promise<void>) | undefined;
    let spentMicros = 0;
    let unitsPlanned = 0;
    let unitsReviewed = 0;

    try {
      if (ctx.signal.aborted) {
        if (runId !== undefined) {
          await finishRun(
            ctx.db,
            runId,
            'failed',
            { spentMicros: 0, unitsPlanned: 0, unitsReviewed: 0 },
            now()
          );
        }
        return {
          ...(runId === undefined ? {} : { run_id: runId }),
          state: 'failed',
          units_planned: 0,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      const skill = loadVerifiedAuditSkill(config.skillDir);
      runId = await ensureRunRow(ctx.db, {
        ...(payload.run_id === undefined ? {} : { runId: payload.run_id }),
        repo: payload.repo,
        branch: payload.branch,
        mode: 'unit',
        budgetMicros: payload.budget_micros,
        skillCommit: skill.commit,
        skillVersion: skill.skillVersion,
        now: now(),
      });

      const [repoRow] = await ctx.db<{ url: string; enabled: boolean }[]>`
        select url, enabled from repos where name = ${payload.repo}`;
      if (!repoRow || !repoRow.enabled) {
        throw new Error('Watched repository is missing or paused');
      }
      if (!isWatchableUrl(repoRow.url)) {
        throw new Error('the repository location is not one the platform fetches');
      }
      if (ctx.signal.aborted) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros: 0, unitsPlanned: 0, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          units_planned: 0,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      const token = repoRow.url.startsWith('https://github.com/')
        ? await config.token()
        : undefined;
      const fetched = await doFetchBranch({
        scratchDir: config.scratchDir,
        url: repoRow.url,
        branch: payload.branch,
        ...(token === undefined ? {} : { token }),
        prefix: 'audit-',
        maxBytes: config.checkoutMaxBytes,
        signal: ctx.signal,
      });
      cleanup = fetched.cleanup;

      if (ctx.signal.aborted) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros: 0, unitsPlanned: 0, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          units_planned: 0,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      await ctx.db`update deep_audit_runs set commit = ${fetched.commit} where id = ${runId}`;

      const planned = await planRepositoryAudit(ctx.db, payload.repo, payload.branch, fetched, {
        skillVersion: skill.skillVersion,
        budgetMicros: payload.budget_micros,
        staleOnly: payload.stale_only,
        maxFiles: payload.max_files,
        maxBytes: payload.max_bytes,
        ...(payload.scope === undefined ? {} : { scope: payload.scope }),
        ...(payload.exclude === undefined ? {} : { exclude: payload.exclude }),
      });

      unitsPlanned = planned.ranked.length;
      if (ctx.signal.aborted) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros, unitsPlanned, unitsReviewed },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          units_planned: unitsPlanned,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      await ctx.db`update deep_audit_runs set units_planned = ${unitsPlanned} where id = ${runId}`;

      // Persist all planned units with risk score, reasons, blob hash and initial status.
      for (const unit of planned.plan.units) {
        const initialStatus =
          unit.decision === 'skipped_unchanged' ? 'skipped_unchanged' : 'planned';
        await ctx.db`
          insert into deep_audit_units (
            run_id, unit_id, files, risk_score, risk_reasons, blob_hash, status
          )
          values (
            ${runId}, ${unit.unitId}, ${ctx.db.json(unit.files.map((f) => f.path))},
            ${unit.riskScore}, ${ctx.db.json([...unit.riskReasons])}, ${unit.blobHash},
            ${initialStatus}
          )
          on conflict (run_id, unit_id) do nothing`;
      }

      let unitsFailed = 0;
      let unitsSkippedBudget = 0;
      let unitModelCalls = 0;
      let budgetCapped = false;
      let disabledMidRun = false;
      let aborted = false;
      const candidates: PendingCandidate[] = [];
      const seenCandidateIds = new Set<string>();

      const reviewOrder: RankedAuditUnit[] = planned.plan.units.filter(
        (u) => u.decision !== 'skipped_unchanged'
      );

      for (let idx = 0; idx < reviewOrder.length; idx += 1) {
        const unit = reviewOrder[idx];
        if (!unit) continue;

        if (ctx.signal.aborted) {
          aborted = true;
          break;
        }
        if (budgetCapped || disabledMidRun) {
          await ctx.db`
            update deep_audit_units set status = 'skipped_budget'
            where run_id = ${runId} and unit_id = ${unit.unitId} and status = 'planned'`;
          unitsSkippedBudget += 1;
          continue;
        }

        const prompt = renderUnitReviewPrompt(skill, unit, planned.contents, {
          repo: payload.repo,
          branch: payload.branch,
          commit: fetched.commit,
          totalUnits: unitsPlanned,
        });
        const unitRequest = {
          profile: 'audit_review' as const,
          purpose: `deep_audit:unit:${unit.unitId}`,
          messages: [
            { role: 'system' as const, content: [prompt.systemPrompt] },
            { role: 'user' as const, content: [untrustedSource(prompt.userSourcePacket)] },
          ],
          maxOutputTokens: UNIT_MAX_OUTPUT_TOKENS,
        };
        const prepared = config.provider.prepare(unitRequest, gate.auditProfile);
        if (!prepared.ok) {
          await ctx.db`
            update deep_audit_units set status = 'failed'
            where run_id = ${runId} and unit_id = ${unit.unitId}`;
          unitsFailed += 1;
          continue;
        }
        const unitExactBound = prepared.call.boundMicros;

        // Reserve budget for second-pass verification BEFORE launching another unit review call.
        const verifyReserve = verifyReserveMicrosFor({
          provider: config.provider,
          skill,
          mode: 'unit',
          auditProfile: gate.auditProfile,
          candidates,
          contents: planned.contents,
          upcomingCodeBytes: unit.bytes,
        });
        if (spentMicros + unitExactBound + verifyReserve > payload.budget_micros) {
          budgetCapped = true;
          await ctx.db`
            update deep_audit_units set status = 'skipped_budget'
            where run_id = ${runId} and unit_id = ${unit.unitId}`;
          unitsSkippedBudget += 1;
          continue;
        }

        await ctx.db`
          update deep_audit_units set status = 'reviewing'
          where run_id = ${runId} and unit_id = ${unit.unitId}`;

        const tracked = await runModelCallTracked({
          db: ctx.db,
          provider: config.provider,
          actor: SYSTEM_ACTOR,
          now,
          signal: ctx.signal,
          request: unitRequest,
        });

        spentMicros += billedMicros(tracked.outcome, tracked.boundMicros);
        if (tracked.reserved) unitModelCalls += 1;

        if (ctx.signal.aborted) {
          aborted = true;
          break;
        }

        if (!tracked.outcome.ok) {
          const kind = tracked.outcome.refusal.kind;
          if (kind === 'budget_exceeded') {
            budgetCapped = true;
            await ctx.db`
              update deep_audit_units set status = 'skipped_budget', model_call_id = ${tracked.callId}
              where run_id = ${runId} and unit_id = ${unit.unitId}`;
            unitsSkippedBudget += 1;
          } else {
            if (kind === 'disabled') disabledMidRun = true;
            await ctx.db`
              update deep_audit_units set status = 'failed', model_call_id = ${tracked.callId}
              where run_id = ${runId} and unit_id = ${unit.unitId}`;
            unitsFailed += 1;
          }
          continue;
        }

        if (tracked.outcome.result.output.kind !== 'text' || tracked.callId === null) {
          await ctx.db`
            update deep_audit_units set status = 'failed', model_call_id = ${tracked.callId}
            where run_id = ${runId} and unit_id = ${unit.unitId}`;
          unitsFailed += 1;
          continue;
        }

        const allowedFiles = new Set(unit.files.map((f) => f.path));
        const parsed = parseUnitReviewOutput(tracked.outcome.result.output.text, allowedFiles);
        if (!parsed.ok) {
          // Malformed JSON or prompt-injection failure is NEVER treated as "no findings".
          await ctx.db`
            update deep_audit_units set status = 'failed', model_call_id = ${tracked.callId}
            where run_id = ${runId} and unit_id = ${unit.unitId}`;
          unitsFailed += 1;
          continue;
        }

        await ctx.db`
          update deep_audit_units
          set status = 'reviewed',
              model_call_id = ${tracked.callId},
              findings_count = ${parsed.data.findings.length}
          where run_id = ${runId} and unit_id = ${unit.unitId}`;
        unitsReviewed += 1;

        for (const rawFinding of parsed.data.findings) {
          const finding = clampFindingLine(rawFinding, planned.contents);
          const id = candidateFindingId(unit.unitId, finding);
          if (seenCandidateIds.has(id)) continue;
          seenCandidateIds.add(id);
          candidates.push({
            id,
            unitId: unit.unitId,
            blobHash: unit.blobHash,
            modelCallId: tracked.callId,
            modelUsed: tracked.outcome.result.modelUsed,
            providerRequestId: tracked.outcome.result.providerRequestId,
            finding,
          });
        }

        await ctx.db`
          update deep_audit_runs
          set spent_micros = ${spentMicros}, units_reviewed = ${unitsReviewed}
          where id = ${runId}`;
        await ctx.heartbeat();
      }

      if (aborted || ctx.signal.aborted) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros, unitsPlanned, unitsReviewed },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          units_planned: unitsPlanned,
          units_reviewed: unitsReviewed,
          units_unchanged: planned.plan.unchangedUnits,
          units_skipped_budget: unitsSkippedBudget,
          units_failed: unitsFailed,
          model_calls: unitModelCalls,
          verify_calls: 0,
          spent_micros: spentMicros,
          findings_confirmed: 0,
          findings_primitive: 0,
          findings_refuted: 0,
          findings_not_security: 0,
          findings_unclear: 0,
          findings_filed: 0,
        };
      }

      const verified = await verifyAndPersistCandidates({
        db: ctx.db,
        provider: config.provider,
        skill,
        mode: 'unit',
        runId,
        repo: payload.repo,
        branch: payload.branch,
        commit: fetched.commit,
        candidates,
        contents: planned.contents,
        runBudgetMicros: payload.budget_micros,
        spentMicros,
        onSpend: (total) => {
          spentMicros = total;
        },
        auditProfile: gate.auditProfile,
        now,
        signal: ctx.signal,
      });

      spentMicros = verified.spentMicros;
      const allFailed = unitsReviewed === 0 && unitsFailed > 0;
      const finalState: DeepAuditRunState =
        verified.aborted || disabledMidRun || verified.disabledMidRun || allFailed
          ? 'failed'
          : budgetCapped || verified.budgetCapped
            ? 'budget_capped'
            : 'done';

      await finishRun(
        ctx.db,
        runId,
        finalState,
        { spentMicros, unitsPlanned, unitsReviewed },
        now()
      );

      return {
        run_id: runId,
        state: finalState,
        units_planned: unitsPlanned,
        units_reviewed: unitsReviewed,
        units_unchanged: planned.plan.unchangedUnits,
        units_skipped_budget: unitsSkippedBudget,
        units_failed: unitsFailed,
        model_calls: unitModelCalls + verified.verifyCalls,
        verify_calls: verified.verifyCalls,
        spent_micros: spentMicros,
        findings_confirmed: verified.confirmed,
        findings_primitive: verified.primitive,
        findings_refuted: verified.refuted,
        findings_not_security: verified.notSecurity,
        findings_unclear: verified.unclear,
        findings_filed: verified.findingsFiled,
      };
    } catch (error) {
      if (runId !== undefined) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros, unitsPlanned, unitsReviewed },
          now()
        ).catch(() => undefined);
      }
      throw error;
    } finally {
      if (cleanup !== undefined) await cleanup();
    }
  };
}

/** Job handler for `audit.diff_review`: budgeted PR diff review + second-pass verification. */
export function auditDiffReview(config: DeepAuditConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  const doFetchDiff = config.fetchBranchDiffFn ?? fetchBranchDiff;

  return async (job, ctx) => {
    const payload = readPayload(job.payload.text, diffPayloadSchema);
    const gate = await readModelGate(ctx.db);
    if (!gate.enabled) {
      if (payload.run_id !== undefined) {
        await finishRun(
          ctx.db,
          payload.run_id,
          'failed',
          { spentMicros: 0, unitsPlanned: 0, unitsReviewed: 0 },
          now()
        );
      }
      return {
        disabled: true,
        units_planned: 0,
        units_reviewed: 0,
        model_calls: 0,
        findings_filed: 0,
      };
    }

    let runId: string | undefined = payload.run_id;
    let cleanup: (() => Promise<void>) | undefined;
    let spentMicros = 0;
    let unitsPlanned = 0;
    let unitsReviewed = 0;

    try {
      if (ctx.signal.aborted) {
        if (runId !== undefined) {
          await finishRun(
            ctx.db,
            runId,
            'failed',
            { spentMicros: 0, unitsPlanned: 0, unitsReviewed: 0 },
            now()
          );
        }
        return {
          ...(runId === undefined ? {} : { run_id: runId }),
          state: 'failed',
          units_planned: 0,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      const skill = loadVerifiedAuditSkill(config.skillDir);
      runId = await ensureRunRow(ctx.db, {
        ...(payload.run_id === undefined ? {} : { runId: payload.run_id }),
        repo: payload.repo,
        branch: payload.branch,
        mode: 'diff',
        ...(payload.pr_number === undefined ? {} : { prNumber: payload.pr_number }),
        budgetMicros: payload.budget_micros,
        skillCommit: skill.commit,
        skillVersion: skill.skillVersion,
        ...(payload.diff_hash === undefined ? {} : { diffHash: payload.diff_hash }),
        now: now(),
      });

      const [repoRow] = await ctx.db<{ url: string; enabled: boolean }[]>`
        select url, enabled from repos where name = ${payload.repo}`;
      if (!repoRow || !repoRow.enabled) {
        throw new Error('Watched repository is missing or paused');
      }
      if (!isWatchableUrl(repoRow.url)) {
        throw new Error('the repository location is not one the platform fetches');
      }
      if (ctx.signal.aborted) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros: 0, unitsPlanned: 0, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          units_planned: 0,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      const token = repoRow.url.startsWith('https://github.com/')
        ? await config.token()
        : undefined;
      const diff = await doFetchDiff({
        scratchDir: config.scratchDir,
        url: repoRow.url,
        baseBranch: payload.base_branch,
        headBranch: payload.branch,
        ...(token === undefined ? {} : { token }),
        maxBytes: config.checkoutMaxBytes,
        signal: ctx.signal,
      });
      cleanup = diff.cleanup;

      if (ctx.signal.aborted) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros: 0, unitsPlanned: 0, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          units_planned: 0,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      await ctx.db`update deep_audit_runs set commit = ${diff.headCommit} where id = ${runId}`;

      // The branch moved between the request and this checkout. Reviewing the new tip would hand its
      // verdict to the commit that asked, and that tip gets a run of its own.
      if (payload.head_sha !== undefined && diff.headCommit !== payload.head_sha) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros: 0, unitsPlanned: 0, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          head_moved: true,
          units_planned: 0,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      const reviewable = diff.changedFiles.filter(
        (file) =>
          classifyAuditFile({ path: file.path, bytes: file.bytes, content: file.content }).review
      );
      const diffTruncated = diff.truncated === true;
      if (reviewable.length === 0) {
        const emptyState: DeepAuditRunState = diffTruncated ? 'failed' : 'done';
        await finishRun(
          ctx.db,
          runId,
          emptyState,
          { spentMicros: 0, unitsPlanned: 0, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: emptyState,
          diff_truncated: diffTruncated,
          units_planned: 0,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      const openFindings = await loadOpenHighCriticalFindings(ctx.db, payload.repo);
      const blobHash = computeUnitBlobHash(reviewable.map((f) => ({ path: f.path, oid: f.oid })));
      const diffBytes = reviewable.reduce((sum, f) => sum + f.bytes, 0);
      const [rankedDiffUnit] = rankAuditUnits(
        [
          {
            unitId: 'diff',
            files: reviewable.map((f) => ({
              path: f.path,
              bytes: f.bytes,
              oid: f.oid,
              kind: 'code',
              content: f.content,
            })),
            bytes: diffBytes,
            blobHash,
            stale: true,
          },
        ],
        {
          openFindings,
          changedFiles: new Set(reviewable.map((f) => f.path)),
        }
      );
      const riskScore = rankedDiffUnit?.riskScore ?? 0;
      const riskReasons = rankedDiffUnit?.riskReasons ?? [];

      unitsPlanned = 1;
      await ctx.db`update deep_audit_runs set units_planned = ${unitsPlanned} where id = ${runId}`;
      await ctx.db`
        insert into deep_audit_units (
          run_id, unit_id, files, risk_score, risk_reasons, blob_hash, status
        )
        values (
          ${runId}, 'diff', ${ctx.db.json(reviewable.map((f) => f.path))},
          ${riskScore}, ${ctx.db.json([...riskReasons])}, ${blobHash}, 'planned'
        )
        on conflict (run_id, unit_id) do nothing`;

      let deterministicSummary: readonly DeterministicFindingSummary[] =
        payload.deterministic_summary ?? [];
      if (deterministicSummary.length === 0) {
        const [ctxRow] = await ctx.db<{ ci_context: unknown }[]>`
          select ci_context from deep_audit_runs where id = ${runId}`;
        if (
          ctxRow &&
          typeof ctxRow.ci_context === 'object' &&
          ctxRow.ci_context !== null &&
          !Array.isArray(ctxRow.ci_context)
        ) {
          const parsedContext = z
            .object({
              deterministic_summary: z.array(deterministicSummaryItemSchema).max(40).optional(),
            })
            .safeParse(ctxRow.ci_context);
          if (parsedContext.success && parsedContext.data.deterministic_summary) {
            deterministicSummary = parsedContext.data.deterministic_summary;
          }
        }
      }

      const prompt = renderDiffReviewPrompt(skill, {
        repo: payload.repo,
        branch: payload.branch,
        baseBranch: payload.base_branch,
        commit: diff.headCommit,
        baseCommit: diff.baseCommit,
        ...(payload.pr_number === undefined ? {} : { prNumber: payload.pr_number }),
        changedFiles: reviewable.map((f) => ({ path: f.path, text: f.content })),
        unifiedDiff: diff.unifiedDiff,
        riskScore,
        riskReasons,
        truncated: diffTruncated,
        ...(diff.totalReviewableFiles === undefined
          ? {}
          : { totalReviewableFiles: diff.totalReviewableFiles }),
        ...(deterministicSummary.length === 0 ? {} : { deterministicSummary }),
      });

      const diffRequest = {
        profile: 'audit_review' as const,
        purpose:
          payload.pr_number === undefined
            ? 'deep_audit:diff'
            : `deep_audit:diff:pr-${String(payload.pr_number)}`,
        messages: [
          { role: 'system' as const, content: [prompt.systemPrompt] },
          { role: 'user' as const, content: [untrustedSource(prompt.userSourcePacket)] },
        ],
        maxOutputTokens: UNIT_MAX_OUTPUT_TOKENS,
      };
      const prepared = config.provider.prepare(diffRequest, gate.auditProfile);
      if (!prepared.ok) {
        await ctx.db`
          update deep_audit_units set status = 'failed'
          where run_id = ${runId} and unit_id = 'diff'`;
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros: 0, unitsPlanned: 1, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          diff_truncated: diffTruncated,
          units_planned: 1,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      const diffExactBound = prepared.call.boundMicros;
      const contents = new Map(reviewable.map((f) => [f.path, f.content]));
      const verifyReserve = verifyReserveMicrosFor({
        provider: config.provider,
        skill,
        mode: 'diff',
        auditProfile: gate.auditProfile,
        candidates: [],
        contents,
        upcomingCodeBytes: diffBytes,
      });
      if (ctx.signal.aborted) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros: 0, unitsPlanned: 1, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          diff_truncated: diffTruncated,
          units_planned: 1,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      // Other CI audits of the repository may have spent since this one was queued, so its share of
      // the monthly cap is settled here, in the transaction that marks it as spending.
      const claimant = runId;
      const budgetMicros = await ctx.db.begin(async (tx) => {
        const left = await ciAuditBudgetLeft(tx, claimant, now());
        const budget = Math.min(payload.budget_micros, left ?? payload.budget_micros);
        const fits = diffExactBound + verifyReserve <= budget;
        await tx`
          update deep_audit_units set status = ${fits ? 'reviewing' : 'skipped_budget'}
          where run_id = ${claimant} and unit_id = 'diff'`;
        if (fits) {
          await tx`update deep_audit_runs set budget_micros = ${budget} where id = ${claimant}`;
        }
        return fits ? budget : null;
      });
      if (budgetMicros === null) {
        await finishRun(
          ctx.db,
          runId,
          'budget_capped',
          { spentMicros: 0, unitsPlanned: 1, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'budget_capped',
          diff_truncated: diffTruncated,
          units_planned: 1,
          units_reviewed: 0,
          model_calls: 0,
          findings_filed: 0,
        };
      }

      const tracked = await runModelCallTracked({
        db: ctx.db,
        provider: config.provider,
        actor: SYSTEM_ACTOR,
        now,
        signal: ctx.signal,
        request: diffRequest,
      });

      spentMicros = billedMicros(tracked.outcome, tracked.boundMicros);
      if (ctx.signal.aborted) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros, unitsPlanned: 1, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          diff_truncated: diffTruncated,
          units_planned: 1,
          units_reviewed: 0,
          model_calls: tracked.reserved ? 1 : 0,
          spent_micros: spentMicros,
          findings_filed: 0,
        };
      }

      if (!tracked.outcome.ok) {
        const capped = tracked.outcome.refusal.kind === 'budget_exceeded';
        await ctx.db`
          update deep_audit_units set status = ${capped ? 'skipped_budget' : 'failed'}, model_call_id = ${tracked.callId}
          where run_id = ${runId} and unit_id = 'diff'`;
        await finishRun(
          ctx.db,
          runId,
          capped ? 'budget_capped' : 'failed',
          { spentMicros, unitsPlanned: 1, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: capped ? 'budget_capped' : 'failed',
          diff_truncated: diffTruncated,
          units_planned: 1,
          units_reviewed: 0,
          model_calls: tracked.reserved ? 1 : 0,
          spent_micros: spentMicros,
          findings_filed: 0,
        };
      }

      if (tracked.outcome.result.output.kind !== 'text' || tracked.callId === null) {
        await ctx.db`
          update deep_audit_units set status = 'failed', model_call_id = ${tracked.callId}
          where run_id = ${runId} and unit_id = 'diff'`;
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros, unitsPlanned: 1, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          diff_truncated: diffTruncated,
          units_planned: 1,
          units_reviewed: 0,
          model_calls: tracked.reserved ? 1 : 0,
          spent_micros: spentMicros,
          findings_filed: 0,
        };
      }

      const allowedFiles = new Set(reviewable.map((f) => f.path));
      const parsed = parseDiffReviewOutput(tracked.outcome.result.output.text, allowedFiles);
      if (!parsed.ok) {
        await ctx.db`
          update deep_audit_units set status = 'failed', model_call_id = ${tracked.callId}
          where run_id = ${runId} and unit_id = 'diff'`;
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros, unitsPlanned: 1, unitsReviewed: 0 },
          now()
        );
        return {
          run_id: runId,
          state: 'failed',
          diff_truncated: diffTruncated,
          units_planned: 1,
          units_reviewed: 0,
          model_calls: 1,
          spent_micros: spentMicros,
          findings_filed: 0,
        };
      }

      await ctx.db`
        update deep_audit_units
        set status = 'reviewed',
            model_call_id = ${tracked.callId},
            findings_count = ${parsed.data.findings.length}
        where run_id = ${runId} and unit_id = 'diff'`;
      unitsReviewed = 1;

      const diffCallId = tracked.callId;
      const diffResult = tracked.outcome.result;
      const candidates: PendingCandidate[] = [];
      const seenCandidateIds = new Set<string>();
      for (const rawFinding of parsed.data.findings) {
        const finding = clampFindingLine(rawFinding, contents);
        const id = candidateFindingId('diff', finding);
        if (seenCandidateIds.has(id)) continue;
        seenCandidateIds.add(id);
        candidates.push({
          id,
          unitId: 'diff',
          blobHash,
          modelCallId: diffCallId,
          modelUsed: diffResult.modelUsed,
          providerRequestId: diffResult.providerRequestId,
          finding,
          change: finding.change,
        });
      }

      const verified = await verifyAndPersistCandidates({
        db: ctx.db,
        provider: config.provider,
        skill,
        mode: 'diff',
        runId,
        repo: payload.repo,
        branch: payload.branch,
        commit: diff.headCommit,
        ...(payload.pr_number === undefined ? {} : { prNumber: payload.pr_number }),
        candidates,
        contents,
        runBudgetMicros: budgetMicros,
        spentMicros,
        onSpend: (total) => {
          spentMicros = total;
        },
        auditProfile: gate.auditProfile,
        now,
        signal: ctx.signal,
      });

      spentMicros = verified.spentMicros;
      const finalState: DeepAuditRunState =
        verified.aborted || verified.disabledMidRun
          ? 'failed'
          : verified.budgetCapped
            ? 'budget_capped'
            : 'done';
      await finishRun(
        ctx.db,
        runId,
        finalState,
        { spentMicros, unitsPlanned, unitsReviewed },
        now()
      );

      return {
        run_id: runId,
        state: finalState,
        diff_truncated: diffTruncated,
        units_planned: unitsPlanned,
        units_reviewed: unitsReviewed,
        model_calls: 1 + verified.verifyCalls,
        verify_calls: verified.verifyCalls,
        spent_micros: spentMicros,
        findings_confirmed: verified.confirmed,
        findings_primitive: verified.primitive,
        findings_refuted: verified.refuted,
        findings_not_security: verified.notSecurity,
        findings_unclear: verified.unclear,
        findings_filed: verified.findingsFiled,
      };
    } catch (error) {
      if (runId !== undefined) {
        await finishRun(
          ctx.db,
          runId,
          'failed',
          { spentMicros, unitsPlanned, unitsReviewed },
          now()
        ).catch(() => undefined);
      }
      throw error;
    } finally {
      if (cleanup !== undefined) await cleanup();
    }
  };
}

export { DEEP_AUDIT_SKILL_COMMIT, DEEP_AUDIT_SKILL_VERSION };
