// Institutional triage memory (`findings.precedents`) and compensating-control drift
// detection (`workflow.exceptions_drift`). Both capabilities are strictly read-only and
// advisory: they never auto-close or auto-suppress findings.

import {
  DEFAULT_PRECEDENT_MIN_SCORE,
  PanoptesError,
  SEVERITIES,
  driftSeveritySchema,
  evaluateCompensatingControlDrift,
  extractRuleFamilySqlPrefix,
  matchTriagePrecedents,
  normalizeTriageAssetIdentity,
  normalizeTriageRepo,
  precedentMatchSignalSchema,
  precedentStatusSchema,
  precedentSuggestionSchema,
  untrusted,
  untrustedTextSchema,
  type CompensatingControlDriftSignal,
  type DriftSeverity,
  type TriagePrecedentCandidate,
} from '@panoptes/core';
import { z } from 'zod';
import { defineCapability } from './define.js';
import { repoScopeSql } from './repo-scope.js';
import { repoNameSchema } from './repos.js';
import { readableExceptionsSql } from './workflow-review.js';

const PRECEDENT_POOL_LIMIT = 500;
const DRIFT_SIGNAL_POOL_LIMIT = 2000;

const uuid = z.guid();
const severitySchema = z.enum(SEVERITIES);
const nullableJsonRecord = z.record(z.string(), z.unknown()).nullable();

const targetFindingRowSchema = z.object({
  id: uuid,
  rule_id: z.string(),
  title: z.string(),
  severity: severitySchema,
  status: z.string(),
  location: nullableJsonRecord,
  evidence: nullableJsonRecord,
  asset_id: uuid,
  asset_key: z.string(),
  parent_key: z.string().nullable(),
});

const precedentCandidateRowSchema = z.object({
  id: uuid,
  rule_id: z.string(),
  title: z.string(),
  severity: severitySchema,
  status: z.string(),
  location: nullableJsonRecord,
  evidence: nullableJsonRecord,
  asset_key: z.string(),
  parent_key: z.string().nullable(),
  rationale: z.string().nullable(),
  decided_at: z.date().nullable(),
});

const approvedExceptionRowSchema = z.object({
  exception_id: uuid,
  finding_id: uuid,
  exception_severity: severitySchema,
  decided_at: z.date().nullable(),
  requested_at: z.date(),
  expires_at: z.date().nullable(),
  compensating_controls: z.string().nullable(),
  finding_title: z.string(),
  finding_severity: severitySchema,
  asset_id: uuid,
  asset_key: z.string(),
  parent_key: z.string().nullable(),
});

const driftSignalFindingRowSchema = z.object({
  id: uuid,
  rule_id: z.string(),
  title: z.string(),
  severity: severitySchema,
  status: z.string(),
  description: z.string().nullable(),
  location: nullableJsonRecord,
  evidence: nullableJsonRecord,
  asset_key: z.string(),
  parent_key: z.string().nullable(),
  observed_at: z.date(),
});

function nonEmptyString(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function extractPrimaryPath(
  location: Record<string, unknown> | null,
  evidence: Record<string, unknown> | null
): string | null {
  for (const source of [location, evidence]) {
    if (!source) continue;
    for (const key of ['path', 'file', 'file_path', 'filename']) {
      const candidate = nonEmptyString(source[key]);
      if (candidate !== null) return candidate.slice(0, 1024);
    }
    const files = source.files;
    if (Array.isArray(files)) {
      for (const entry of files) {
        const candidate = nonEmptyString(entry);
        if (candidate !== null) return candidate.slice(0, 1024);
      }
    }
  }
  return null;
}

function extractAllPaths(
  location: Record<string, unknown> | null,
  evidence: Record<string, unknown> | null
): string[] {
  const seen = new Set<string>();
  const add = (value: unknown) => {
    const text = nonEmptyString(value);
    if (text !== null) seen.add(text.slice(0, 1024));
  };
  for (const source of [location, evidence]) {
    if (!source) continue;
    add(source.path);
    add(source.file);
    add(source.file_path);
    add(source.filename);
    if (Array.isArray(source.files)) {
      for (const entry of source.files.slice(0, 20)) add(entry);
    }
  }
  return [...seen];
}

function extractAnchorAndSnippet(
  location: Record<string, unknown> | null,
  evidence: Record<string, unknown> | null
): { anchor: string | null; snippet: string | null } {
  const anchorParts: string[] = [];
  const snippetParts: string[] = [];

  for (const source of [location, evidence]) {
    if (!source) continue;
    for (const key of ['anchor', 'symbol', 'function', 'package', 'component', 'resource']) {
      const val = nonEmptyString(source[key]);
      if (val !== null) anchorParts.push(val.slice(0, 200));
    }
    for (const key of ['snippet', 'match', 'code', 'line_text', 'summary', 'message']) {
      const val = nonEmptyString(source[key]);
      if (val !== null) snippetParts.push(val.slice(0, 300));
    }
  }

  return {
    anchor: anchorParts.length > 0 ? anchorParts.join(' ').slice(0, 500) : null,
    snippet: snippetParts.length > 0 ? snippetParts.join(' ').slice(0, 500) : null,
  };
}

function extractRepoDisplay(assetKey: string, parentKey: string | null): string | null {
  return normalizeTriageRepo(parentKey, assetKey);
}

function identityKey(repo: string | null, assetKey: string): string {
  const identity = normalizeTriageAssetIdentity(repo, assetKey);
  if (identity === null) return `asset:${assetKey.toLowerCase()}`;
  return `${identity.kind}:${identity.value}`;
}

export const findingPrecedentItemSchema = z.object({
  finding_id: uuid,
  title: untrustedTextSchema,
  status: precedentStatusSchema,
  severity: severitySchema,
  repo: untrustedTextSchema.nullable(),
  path: untrustedTextSchema.nullable(),
  similarity_score: z.int().min(0).max(100),
  matched_signals: z.array(precedentMatchSignalSchema),
  rationale: untrustedTextSchema.nullable(),
  decided_at: z.date().nullable(),
});
export type FindingPrecedentItem = z.output<typeof findingPrecedentItemSchema>;

export const findingsPrecedentsOutputSchema = z.object({
  finding_id: uuid,
  precedents: z.array(findingPrecedentItemSchema),
  suggestion: precedentSuggestionSchema.nullable(),
  advisory_note: z.string(),
});
export type FindingsPrecedentsOutput = z.output<typeof findingsPrecedentsOutputSchema>;

export const exceptionDriftItemSchema = z.object({
  exception_id: uuid,
  finding_id: uuid,
  title: untrustedTextSchema,
  repo: untrustedTextSchema.nullable(),
  expires_at: z.date().nullable(),
  compensating_controls: untrustedTextSchema.nullable(),
  drifted: z.boolean(),
  drift_severity: driftSeveritySchema,
  drift_signals: z.array(untrustedTextSchema),
  recommendation: z.string(),
});
export type ExceptionDriftItem = z.output<typeof exceptionDriftItemSchema>;

export const workflowExceptionsDriftOutputSchema = z.object({
  checked_count: z.int().min(0),
  drifted_count: z.int().min(0),
  items: z.array(exceptionDriftItemSchema),
});
export type WorkflowExceptionsDriftOutput = z.output<typeof workflowExceptionsDriftOutputSchema>;

export const findingsPrecedents = defineCapability({
  name: 'findings.precedents',
  title: 'Match triage precedents',
  scope: 'read',
  write: false,
  repeatableRead: true,
  description:
    'Deterministically matches a finding against up to 500 recent historical human-decided findings (false_positive, accepted_risk, fixed) sharing its rule family or repository/asset using weighted similarity scoring (0 to 100) across rule ID, repository/asset, normalized file path/directory/module, and title/snippet tokens. Emits advisory-only suggestions (suppression-rule promotion when >= 3 high-similarity false positives exist in the same repo/rule, likely regression when the top match was previously fixed, or prior risk acceptance) and never auto-closes or auto-suppresses findings. Returned title, repo, path, and rationale fields are untrusted.',
  input: z.strictObject({
    finding_id: uuid,
    limit: z.int().min(1).max(10).default(5),
  }),
  output: findingsPrecedentsOutputSchema,
  async handler({ db }, input) {
    const [rawTarget] = await db`
      select f.id, f.rule_id, f.title, f.severity, f.status, f.location, f.evidence,
             f.asset_id, a.key as asset_key, parent.key as parent_key
      from findings f
      join assets a on a.id = f.asset_id
      left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'
      where f.id = ${input.finding_id}::uuid`;

    if (!rawTarget) {
      throw new PanoptesError('not_found', 'no matching finding');
    }

    const target = targetFindingRowSchema.parse(rawTarget);
    const targetRepo = extractRepoDisplay(target.asset_key, target.parent_key);
    const targetPath = extractPrimaryPath(target.location, target.evidence);
    const targetContext = extractAnchorAndSnippet(target.location, target.evidence);
    const ruleFamilyPrefix = extractRuleFamilySqlPrefix(target.rule_id);

    const sameScopeSql =
      targetRepo !== null
        ? repoScopeSql(db, targetRepo, true, { asset: 'a', parent: 'parent' })
        : db`f.asset_id = ${target.asset_id}::uuid`;

    const rawCandidates = await db`
      select f.id, f.rule_id, f.title, f.severity, f.status, f.location, f.evidence,
             a.key as asset_key, parent.key as parent_key,
             coalesce(
               nullif(btrim(f.suppressed_reason), ''),
               (
                 select nullif(btrim(c.body), '')
                 from finding_comments c
                 where c.finding_id = f.id
                   and c.author_kind in ('account', 'token')
                 order by c.created_at desc, c.id desc
                 limit 1
               ),
               (
                 select nullif(btrim(c.body), '')
                 from finding_comments c
                 where c.finding_id = f.id
                 order by c.created_at desc, c.id desc
                 limit 1
               )
             ) as rationale,
             coalesce(f.resolved_at, f.last_seen_at) as decided_at
      from findings f
      join assets a on a.id = f.asset_id
      left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'
      where f.id <> ${target.id}::uuid
        and f.status in ('false_positive', 'accepted_risk', 'fixed')
        and (
          lower(f.rule_id) = lower(${target.rule_id})
          ${ruleFamilyPrefix !== null ? db`or starts_with(lower(f.rule_id), ${ruleFamilyPrefix})` : db``}
          or ${sameScopeSql}
        )
      order by coalesce(f.resolved_at, f.last_seen_at) desc, f.id asc
      limit ${PRECEDENT_POOL_LIMIT}`;

    const candidates: TriagePrecedentCandidate[] = rawCandidates.map((raw) => {
      const row = precedentCandidateRowSchema.parse(raw);
      const repo = extractRepoDisplay(row.asset_key, row.parent_key);
      const path = extractPrimaryPath(row.location, row.evidence);
      const ctx = extractAnchorAndSnippet(row.location, row.evidence);
      return {
        finding_id: row.id,
        status: row.status,
        severity: row.severity,
        rule_id: row.rule_id,
        repo,
        asset_key: row.asset_key,
        path,
        title: row.title,
        anchor: ctx.anchor,
        snippet: ctx.snippet,
        rationale: row.rationale,
        decided_at: row.decided_at,
      };
    });

    const matched = matchTriagePrecedents(
      {
        finding_id: target.id,
        rule_id: target.rule_id,
        repo: targetRepo,
        asset_key: target.asset_key,
        path: targetPath,
        title: target.title,
        anchor: targetContext.anchor,
        snippet: targetContext.snippet,
      },
      candidates,
      { minScore: DEFAULT_PRECEDENT_MIN_SCORE, limit: input.limit }
    );

    return findingsPrecedentsOutputSchema.parse({
      finding_id: target.id,
      precedents: matched.precedents.map((item) => ({
        finding_id: item.finding_id,
        title: untrusted(item.title),
        status: item.status,
        severity: item.severity,
        repo: item.repo === null ? null : untrusted(item.repo),
        path: item.path === null ? null : untrusted(item.path),
        similarity_score: item.similarity_score,
        matched_signals: item.matched_signals,
        rationale: item.rationale === null ? null : untrusted(item.rationale),
        decided_at: item.decided_at === null ? null : new Date(item.decided_at),
      })),
      suggestion: matched.suggestion,
      advisory_note: matched.advisory_note,
    });
  },
});

const DRIFT_SORT_RANK: Record<DriftSeverity, number> = {
  high: 0,
  medium: 1,
  none: 2,
};

export const workflowExceptionsDrift = defineCapability({
  name: 'workflow.exceptions_drift',
  title: 'Detect compensating-control drift',
  scope: 'read',
  write: false,
  repeatableRead: true,
  description:
    'Evaluates your active approved formal risk exceptions, or all of them for administrators (workflow_exceptions where state is approved), against post-approval findings and severity changes observed after decided_at on the same asset or repository. Extracts referenced paths, filenames, headers, middleware/config identifiers, and control keywords from compensating_controls and reports high, medium, or none drift with recommendations. Finding titles, repositories, compensating controls, and drift signal strings are returned as untrusted text.',
  input: z.strictObject({
    finding_id: uuid.optional(),
    repo: repoNameSchema.optional(),
    limit: z.int().min(1).max(100).default(50),
  }),
  output: workflowExceptionsDriftOutputSchema,
  async handler({ actor, db }, input) {
    const rawExceptions = await db`
      select x.id as exception_id,
             x.finding_id,
             x.severity as exception_severity,
             x.decided_at,
             x.requested_at,
             x.expires_at,
             x.compensating_controls,
             f.title as finding_title,
             f.severity as finding_severity,
             f.asset_id,
             a.key as asset_key,
             parent.key as parent_key
      from workflow_exceptions x
      join findings f on f.id = x.finding_id
      join assets a on a.id = f.asset_id
      left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'
      where x.state = 'approved'
        and ${readableExceptionsSql(db, actor)}
        ${input.finding_id !== undefined ? db`and x.finding_id = ${input.finding_id}::uuid` : db``}
        ${input.repo !== undefined ? db`and ${repoScopeSql(db, input.repo, true, { asset: 'a', parent: 'parent' })}` : db``}
      order by x.expires_at asc nulls last, x.decided_at desc nulls last, x.id asc
      limit ${input.limit}`;

    if (rawExceptions.length === 0) {
      return { checked_count: 0, drifted_count: 0, items: [] };
    }

    const exceptions = rawExceptions.map((raw) => approvedExceptionRowSchema.parse(raw));
    const assetIds = [...new Set(exceptions.map((ex) => ex.asset_id))];
    const repoNamesLower = [
      ...new Set(
        exceptions
          .map((ex) => extractRepoDisplay(ex.asset_key, ex.parent_key))
          .filter((r): r is string => r !== null)
      ),
    ];
    const repoKeysLower = repoNamesLower.map((repo) => `repo:${repo}`);

    let earliestDecidedAt = exceptions[0]!.decided_at ?? exceptions[0]!.requested_at;
    for (const ex of exceptions) {
      const candidateTime = ex.decided_at ?? ex.requested_at;
      if (candidateTime.getTime() < earliestDecidedAt.getTime()) {
        earliestDecidedAt = candidateTime;
      }
    }

    const rawSignals = await db`
      select f.id, f.rule_id, f.title, f.severity, f.status, f.description,
             f.location, f.evidence, a.key as asset_key, parent.key as parent_key,
             greatest(f.first_seen_at, coalesce(f.reopened_at, f.first_seen_at)) as observed_at
      from findings f
      join assets a on a.id = f.asset_id
      left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'
      where f.status not in ('false_positive', 'fixed', 'retired')
        and greatest(f.first_seen_at, coalesce(f.reopened_at, f.first_seen_at)) > ${earliestDecidedAt}::timestamptz
        and (
          a.id = any(${assetIds}::uuid[])
          ${
            repoKeysLower.length > 0
              ? db`
                or lower(a.key) = any(${repoKeysLower}::text[])
                or lower(parent.key) = any(${repoKeysLower}::text[])
                or (
                  a.kind = 'pull_request'
                  and parent.id is null
                  and a.key ~ '^pull:[^#]+#[0-9]+$'
                  and lower(regexp_replace(a.key, '^pull:([^#]+)#[0-9]+$', '\\1')) = any(${repoNamesLower}::text[])
                )`
              : db``
          }
        )
      order by greatest(f.first_seen_at, coalesce(f.reopened_at, f.first_seen_at)) desc, f.id asc
      limit ${DRIFT_SIGNAL_POOL_LIMIT}`;

    const signalsByIdentity = new Map<string, CompensatingControlDriftSignal[]>();
    for (const raw of rawSignals) {
      const row = driftSignalFindingRowSchema.parse(raw);
      const repo = extractRepoDisplay(row.asset_key, row.parent_key);
      const key = identityKey(repo, row.asset_key);
      const allPaths = extractAllPaths(row.location, row.evidence);
      const ctx = extractAnchorAndSnippet(row.location, row.evidence);
      const detailParts = [row.description, ctx.anchor, ctx.snippet].filter(
        (v): v is string => typeof v === 'string' && v.trim().length > 0
      );
      const signal: CompensatingControlDriftSignal = {
        kind: 'finding',
        finding_id: row.id,
        rule_id: row.rule_id,
        title: row.title,
        severity: row.severity,
        status: row.status,
        repo,
        asset_key: row.asset_key,
        path: allPaths[0] ?? null,
        paths: allPaths,
        detail: detailParts.length > 0 ? detailParts.join(' ').slice(0, 1000) : null,
        observed_at: row.observed_at,
      };
      const bucket = signalsByIdentity.get(key);
      if (bucket) {
        bucket.push(signal);
      } else {
        signalsByIdentity.set(key, [signal]);
      }
    }

    const evaluated = exceptions.map((ex) => {
      const repo = extractRepoDisplay(ex.asset_key, ex.parent_key);
      const key = identityKey(repo, ex.asset_key);
      const repoSignals = signalsByIdentity.get(key) ?? [];
      const drift = evaluateCompensatingControlDrift(
        {
          exception_id: ex.exception_id,
          finding_id: ex.finding_id,
          severity: ex.exception_severity,
          current_finding_severity: ex.finding_severity,
          repo,
          asset_key: ex.asset_key,
          compensating_controls: ex.compensating_controls,
          decided_at: ex.decided_at ?? ex.requested_at,
          expires_at: ex.expires_at,
        },
        repoSignals
      );

      return {
        exception_id: ex.exception_id,
        finding_id: ex.finding_id,
        title: untrusted(ex.finding_title),
        repo: repo === null ? null : untrusted(repo),
        expires_at: ex.expires_at,
        compensating_controls:
          ex.compensating_controls === null ? null : untrusted(ex.compensating_controls),
        drifted: drift.drifted,
        drift_severity: drift.severity,
        drift_signals: drift.drift_signals.map((sig) => untrusted(sig)),
        recommendation: drift.recommendation,
      };
    });

    evaluated.sort((a, b) => {
      const rankDiff = DRIFT_SORT_RANK[a.drift_severity] - DRIFT_SORT_RANK[b.drift_severity];
      if (rankDiff !== 0) return rankDiff;
      const aExp = a.expires_at?.getTime() ?? Number.POSITIVE_INFINITY;
      const bExp = b.expires_at?.getTime() ?? Number.POSITIVE_INFINITY;
      if (aExp !== bExp) return aExp - bExp;
      return a.exception_id < b.exception_id ? -1 : a.exception_id > b.exception_id ? 1 : 0;
    });

    const driftedCount = evaluated.filter((item) => item.drifted).length;

    return workflowExceptionsDriftOutputSchema.parse({
      checked_count: evaluated.length,
      drifted_count: driftedCount,
      items: evaluated,
    });
  },
});

export const triageMemoryCapabilities = [findingsPrecedents, workflowExceptionsDrift] as const;
