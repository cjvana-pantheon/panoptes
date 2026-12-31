import { createHash } from 'node:crypto';
import {
  EXCEPTION_EXPIRING_SOON_DAYS,
  EXCEPTION_MAX_DAYS,
  PanoptesError,
  FINDING_SOURCES,
  FINDING_STATUSES,
  type FindingStatus,
  SEVERITIES,
  type Severity,
  assetSchema,
  deploymentStatusSchema,
  extractFindingReachability,
  findingReachabilitySchema,
  findingSchema,
  findingFromRow,
  findingCommentSchema,
  findingCommentFromRow,
  fingerprint,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { auditText, writeAudit } from './audit.js';
import { dualClocksSchema, loadFindingDualClocks } from './clock-policy.js';
import { matchesRulePrefix } from './compliance-scope.js';
import { catalogBuiltinRuleMappings } from './compliance-v2.js';
import {
  type Actor,
  actorAllows,
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  identifierSchema,
  jsonObjectSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { actingAccountId } from './call-events.js';
import {
  type FindingClosureEvidence,
  buildFindingVerification,
  buildFindingVerificationSummaries,
  findingVerificationSchema,
  findingVerificationSummarySchema,
  findingsRecheck,
} from './finding-verification.js';
import { checkOwner, expectedOwner } from './ticket-owner.js';
import { members, searchFilter } from './findings-filter.js';
import { findingObservation } from './dependabot.js';

const uuid = z.guid();
export const note = storedTextSchema(1, 2000).refine((v) => v.trim().length > 0);
export const comment = storedTextSchema(1, 10000).refine((v) => v.trim().length > 0);
const filing = z.strictObject({
  source: z.enum(FINDING_SOURCES),
  rule_id: identifierSchema,
  asset_key: identifierSchema,
  severity: z.enum(SEVERITIES),
  title: storedTextSchema(1, 500).refine((v) => !!v.trim()),
  anchor: storedTextSchema(0, 2000).optional(),
  ref: storedTextSchema(1, 500).optional(),
  location: jsonObjectSchema.optional(),
  evidence: jsonObjectSchema.optional(),
  description: storedTextSchema(0, 10000).optional(),
  remediation: storedTextSchema(0, 10000).optional(),
});
const filedRow = findingSchema
  .pick({ id: true, status: true, first_seen_at: true, last_seen_at: true, fingerprint: true })
  .extend({ created: z.boolean() });

const VOLATILE_DRIFT_KEYS: ReadonlySet<string> = new Set([
  'commit',
  'commit_sha',
  'branch',
  'scanned_at',
  'observed_at',
  'engine_version',
  'marked_branches',
  'suppressed_by',
  'suppression_rule_id',
  'suppression_action',
  'suppression_reason',
  'mark_without_reason',
  // How a license policy read the licence, not what was found.
  'licence_tier',
  'policy_action',
  'policy_source',
]);

/** `evidence.suppressed_by` of a finding a license policy or ignore rule accepts for now. */
export const LICENSE_POLICY_MARK = 'license_policy';

function canonicalizeDriftValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalizeDriftValue);
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([key, val]) => !VOLATILE_DRIFT_KEYS.has(key) && val !== undefined)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, val]) => [key, canonicalizeDriftValue(val)]);
    return Object.fromEntries(entries);
  }
  return value;
}

function evidenceLocationDigest(
  location: Record<string, unknown> | null | undefined,
  evidence: Record<string, unknown> | null | undefined
): string {
  const payload = {
    location: location == null ? null : canonicalizeDriftValue(location),
    evidence: evidence == null ? null : canonicalizeDriftValue(evidence),
  };
  return createHash('sha256').update(JSON.stringify(payload), 'utf8').digest('hex');
}

function sanitizeFreshReviewReason(raw: string): string {
  const cleaned = raw
    .replace(/[\p{Cc}\p{Cf}]+/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.slice(0, 300);
}

function detectFalsePositiveDrift(
  prior: {
    severity: string;
    false_positive_severity: string | null;
    seen_on: Record<string, unknown>;
    location: Record<string, unknown> | null;
    evidence: Record<string, unknown> | null;
  },
  item: z.output<typeof filing>
): string | null {
  const reasons: string[] = [];
  const reviewedSeverity = prior.false_positive_severity ?? prior.severity;
  const oldRank = SEVERITIES.indexOf(reviewedSeverity as (typeof SEVERITIES)[number]);
  const newRank = SEVERITIES.indexOf(item.severity);
  if (oldRank >= 0 && newRank > oldRank) {
    reasons.push(
      `Severity increased from ${reviewedSeverity} to ${item.severity} after false-positive review.`
    );
  }
  if (
    item.ref !== undefined &&
    Object.keys(prior.seen_on).length > 0 &&
    !(item.ref in prior.seen_on)
  ) {
    const safeRef = item.ref.replace(/[^A-Za-z0-9._/-]/g, '').slice(0, 80) || 'new-branch';
    reasons.push(
      `Observed on branch ${safeRef} outside the scope of the prior false-positive review.`
    );
  }
  const nextLocation = item.location ?? prior.location;
  const nextEvidence = item.evidence ?? prior.evidence;
  if (
    (item.location !== undefined || item.evidence !== undefined) &&
    evidenceLocationDigest(prior.location, prior.evidence) !==
      evidenceLocationDigest(nextLocation, nextEvidence)
  ) {
    reasons.push('Finding location or evidence changed since the prior false-positive review.');
  }
  if (reasons.length === 0) return null;
  return sanitizeFreshReviewReason(reasons.join(' '));
}

const priorFilingRowSchema = z.object({
  id: uuid,
  status: z.enum(FINDING_STATUSES),
  severity: z.enum(SEVERITIES),
  false_positive_severity: z.enum(SEVERITIES).nullable(),
  fingerprint: z.string(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
  seen_on: z.record(z.string(), z.unknown()),
  location: z.record(z.string(), z.unknown()).nullable(),
  evidence: z.record(z.string(), z.unknown()).nullable(),
  fresh_review_required: z.boolean(),
  fresh_review_reason: z.string().nullable(),
  stale: z.boolean(),
});

/** Attach a submitted report item to a known asset. The caller owns the transaction. */
export async function fileFinding(
  db: TransactionSql,
  at: Date,
  rawInput: unknown,
  activeOnly = false
) {
  const parsed = filing.safeParse(rawInput);
  if (!parsed.success) throw new PanoptesError('invalid_input', 'invalid report item');
  const item = parsed.data;
  const key = fingerprint({
    source: item.source,
    ruleId: item.rule_id,
    assetKey: item.asset_key,
    anchor: item.anchor ?? '',
  });
  const [asset] = await db`select id from assets where key=${item.asset_key}
  ${activeOnly ? db`and retired_at is null` : db``} for share`;
  if (!asset) throw new PanoptesError('not_found', 'asset unavailable');
  // Serialize duplicate reports for a stable created flag. Only a new observation of a fixed
  // finding, of one a license policy accepted, or of an accepted risk whose severity rose returns
  // it to the active queue.
  await db`select pg_advisory_xact_lock(hashtextextended(${key},1))`;
  const [rawPrior] = await db`select id,status,severity,false_positive_severity,fingerprint,
      first_seen_at,last_seen_at,seen_on,location,evidence,fresh_review_required,fresh_review_reason,
      (last_seen_at>${at} or (resolved_at>=${at} and (status='fixed' or
        (status='accepted_risk'
          and evidence->>'suppressed_by' is not distinct from ${LICENSE_POLICY_MARK}::text)))) as stale
    from findings where fingerprint=${key} for no key update`;
  const prior = rawPrior === undefined ? undefined : priorFilingRowSchema.parse(rawPrior);
  if (prior?.stale === true) return { filed: filedRow.parse({ ...prior, created: false }) };

  // Filed again, so the policy or the rule that accepted it no longer does.
  const waiverEnded =
    prior?.status === 'accepted_risk' && prior.evidence?.suppressed_by === LICENSE_POLICY_MARK;
  const reopens = prior?.status === 'fixed' || waiverEnded;
  const severity =
    prior?.status === 'accepted_risk' && !waiverEnded
      ? await acceptedSeverity(db, { id: prior.id, before: prior.severity, after: item.severity })
      : item.severity;
  let freshReviewRequired = prior?.fresh_review_required ?? false;
  let freshReviewReason: string | null = prior?.fresh_review_reason ?? null;
  if (prior?.status === 'false_positive') {
    const driftReason = detectFalsePositiveDrift(prior, item);
    if (driftReason !== null) {
      freshReviewRequired = true;
      freshReviewReason = driftReason;
    }
  } else if (reopens) {
    freshReviewRequired = false;
    freshReviewReason = null;
  }

  const refs = item.ref ? { [item.ref]: at.toISOString() } : {};
  const [row] =
    await db`insert into findings as f(asset_id,fingerprint,source,rule_id,title,severity,
  description,remediation,location,evidence,seen_on,first_seen_at,last_seen_at)
  values(${uuid.parse(asset.id)},${key},${item.source},${item.rule_id},${item.title},${severity},
   ${item.description ?? null},${item.remediation ?? null},${item.location ? db.json(item.location) : null},
   ${item.evidence ? db.json(item.evidence) : null},${db.json(refs)},${at},${at})
  on conflict(fingerprint) do update set
    title=excluded.title,severity=excluded.severity,
    location=coalesce(excluded.location,f.location),evidence=coalesce(excluded.evidence,f.evidence),
    description=coalesce(excluded.description,f.description),remediation=coalesce(excluded.remediation,f.remediation),
    seen_on=f.seen_on||excluded.seen_on,last_seen_at=greatest(f.last_seen_at,excluded.last_seen_at),
    status=case when ${reopens} then 'open' else f.status end,
    resolved_at=case when ${reopens} then null else f.resolved_at end,
    reopened_at=case when ${reopens} then ${at}::timestamptz else f.reopened_at end,
    suppressed_reason=case when ${waiverEnded} then null else f.suppressed_reason end,
    verified_absent_at=case when ${reopens} then null else f.verified_absent_at end,
    closure_evidence=case when ${reopens} then null else f.closure_evidence end,
    fresh_review_required=${freshReviewRequired},
    fresh_review_reason=${freshReviewReason}
  returning f.id,f.fingerprint,f.status,f.first_seen_at,f.last_seen_at`;
  const filed = filedRow.parse({ ...row, created: !prior });
  if (prior !== undefined && reopens && filed.status === 'open') {
    const branchLabel = item.ref ? ` on branch ${item.ref}` : '';
    const reopenNote =
      (waiverEnded
        ? `Reopened${branchLabel}: the license policy and the ignore rules no longer allow this licence. `
        : `Reopened on regression${branchLabel}: previously closed as fixed and observed again. `) +
      `SLA deadline continues measuring from first_seen_at (${prior.first_seen_at.toISOString()}); ` +
      `reopened_at recorded at ${at.toISOString()}.`;
    await addComment(db, filed.id, { kind: 'system' }, reopenNote, at);
  }
  if (prior?.status === 'accepted_risk' && !waiverEnded)
    filed.status = await reviewAcceptance(
      db,
      { id: filed.id, status: filed.status, before: prior.severity, after: severity },
      at
    );
  return { filed };
}

/**
 * The severity to store when a report covers an accepted_risk finding. An acceptance recorded without
 * an approved exception keeps the severity that was accepted while reports stay at or below it.
 * Storing a lower one would make the next report at the accepted severity look like a rise.
 */
export async function acceptedSeverity(
  db: TransactionSql,
  finding: { id: string; before: Severity; after: Severity }
): Promise<Severity> {
  const { id, before, after } = finding;
  if (SEVERITIES.indexOf(after) >= SEVERITIES.indexOf(before)) return after;
  const [exception] = await db`select 1 from workflow_exceptions
    where finding_id=${id} and state='approved'`;
  return exception ? after : before;
}

/**
 * Settles an acceptance after a report stored a severity on a finding that was accepted_risk, and
 * returns the status the finding now has. An approved exception has already ended in the database
 * (`workflow_end_review`), whichever way the severity moved, so only the reason is missing. An
 * acceptance recorded without one has nothing to end it, so a higher severity reopens the finding.
 * `after` comes from `acceptedSeverity`, and `status` is the one stored after the report.
 */
export async function reviewAcceptance(
  db: TransactionSql,
  finding: { id: string; status: FindingStatus; before: Severity; after: Severity },
  at: Date
): Promise<FindingStatus> {
  const { id, status, before, after } = finding;
  if (before === after) return status;
  const system = { kind: 'system' } as const;
  const change = `severity was ${before} and is now ${after}.`;
  if (status !== 'accepted_risk') {
    await addComment(db, id, system, `Risk exception ended: ${change}`, at);
    return status;
  }
  await setStatus(db, [id], 'open', `Risk acceptance ended: ${change}`, system, at);
  return 'open';
}

// Only the worker can establish the provenance of a managed alert.
export const DEPENDABOT_RULE = 'github.dependabot';

/**
 * The rule names and sources kept for the desk scanner:
 * - posture source: Dependabot, GitHub settings, inventory coverage, website surface, discovery,
 *   live catalog drift, and opt-in parity checks (CIEM, DSPM, probe, hosted drift, site crawl);
 * - scanner source: end-of-life, supply chain, opengrep, gitleaks, custom panoptes: checks and
 *   git-history secret findings;
 * - intel source: advisory matches;
 * - deep_analysis source: deep_audit: findings carrying scanner-verified model provenance.
 * They are kept for the platform itself, in any letter case, so a finding under one of them is
 * always the scanner's own word and its closing rules never touch another caller's finding.
 */
const SCANNER_POSTURE_PREFIXES = [
  'dependabot:',
  'github:',
  'inventory:',
  'surface:',
  'discovery:',
  'drift:',
  'ciem:',
  'dspm:',
  'probe:',
  'hosted_drift:',
  'crawl:',
] as const;
const SCANNER_REPORT_PREFIXES = [
  'eol:',
  'supply:',
  'opengrep:',
  'gitleaks:',
  'panoptes:',
  'history:',
] as const;
export const DEEP_AUDIT_RULE_PREFIX = 'deep_audit:';
export const SCANNER_RULE_KEPT =
  'Posture rules starting with dependabot:, github:, inventory:, surface:, discovery:, drift:, ciem:, dspm:, probe:, hosted_drift: or crawl:, scanner rules starting with eol:, supply:, opengrep:, gitleaks:, panoptes: or history:, and intel findings are kept for the desk scanner. Use another source or rule name.';
export const DEEP_AUDIT_RULE_KEPT =
  'Deep analysis rule names that start with deep_audit: are kept for the desk scanner. Use another rule name.';

/** Whether `ruleId` under `source` is one of the names kept for the scanner. */
export function isScannerRule(source: string, ruleId: string): boolean {
  const rule = ruleId.toLowerCase();
  if (source === 'intel') return true;
  if (source === 'posture')
    return SCANNER_POSTURE_PREFIXES.some((prefix) => rule.startsWith(prefix));
  if (source === 'scanner')
    return SCANNER_REPORT_PREFIXES.some((prefix) => rule.startsWith(prefix));
  if (source === 'deep_analysis') return rule.startsWith(DEEP_AUDIT_RULE_PREFIX);
  return false;
}

export const findingsFile = defineCapability({
  name: 'findings.file',
  title: 'Record a report item',
  scope: 'run',
  write: true,
  input: filing.extend({
    rule_id: identifierSchema.refine((id) => id !== DEPENDABOT_RULE, 'reserved provider rule'),
  }),
  output: filedRow,
  description:
    'Files an existing report item on an active asset. The same source, rule, asset and optional anchor update the same record. A previously fixed item reopens on recurrence. The github.dependabot rule is reserved for the managed feed. Posture rule names starting with dependabot:, github:, inventory:, surface:, discovery:, drift:, ciem:, dspm:, probe:, hosted_drift: or crawl:, scanner rule names starting with eol:, supply:, opengrep:, gitleaks:, panoptes: or history:, deep_analysis rule names starting with deep_audit:, and intel findings are kept for the desk scanner.',
  async handler({ db, now, actor }, item) {
    // The scanner files through fileFinding as the platform itself. Nobody else may use its rule
    // names: posture checks manage their findings' lifecycle and deep_audit findings carry model
    // provenance verified by the scanner.
    if (actor.kind !== 'system' && isScannerRule(item.source, item.rule_id)) {
      throw new PanoptesError(
        'invalid_input',
        item.source === 'deep_analysis' ? DEEP_AUDIT_RULE_KEPT : SCANNER_RULE_KEPT
      );
    }
    return (await fileFinding(db, now(), item, true)).filed;
  },
});

const due = z.object({ due_at: z.date().nullable(), overdue: z.boolean() });

/** Materialized CTE aggregating staging and production deployed SHAs per repository. */
function repoDeploymentsCte(db: TransactionSql) {
  return db`
    with repo_deployments as materialized (
      select
        dc.repo_name,
        max(dc.commit_sha) filter (where dc.environment = 'production') as prod_sha,
        max(dc.commit_sha) filter (where dc.environment = 'staging') as staging_sha,
        coalesce(r.sync_state -> 'main' ->> 'commit', r.sync_state -> 'master' ->> 'commit') as main_sha
      from deployed_commits dc
      left join repos r on r.name = dc.repo_name
      group by dc.repo_name, r.sync_state
    )`;
}

/** Joins `repo_deployments` to a finding's repo (either the asset itself or its repo parent). */
function repoDeploymentsJoin(db: TransactionSql) {
  return db`
    left join repo_deployments rd
      on rd.repo_name = case
        when coalesce(parent.key, a.key) like 'repo:%' then substr(coalesce(parent.key, a.key), 6)
      end`;
}

/** Computes `live_in_prod` | `staging_only` | `ahead_of_prod` | `unknown` for finding row `f`. */
function deploymentStatusExpr(db: TransactionSql) {
  return db`
    case
      when rd.repo_name is null then 'unknown'
      when (
        coalesce(f.seen_on, '{}'::jsonb) ?| array['main', 'master', 'production']::text[]
        or f.location ->> 'branch' in ('main', 'master', 'production')
      ) and rd.prod_sha is not null then
        case
          when rd.main_sha is not null and rd.main_sha <> rd.prod_sha then 'ahead_of_prod'
          else 'live_in_prod'
        end
      when f.evidence ->> 'commit' is not null and f.evidence ->> 'commit' = rd.prod_sha then 'live_in_prod'
      when (
        coalesce(f.seen_on, '{}'::jsonb) ?| array['staging', 'stage']::text[]
        or f.location ->> 'branch' in ('staging', 'stage')
        or (f.evidence ->> 'commit' is not null and f.evidence ->> 'commit' = rd.staging_sha)
      ) then 'staging_only'
      else 'unknown'
    end`;
}

const card = findingSchema
  .pick({
    id: true,
    title: true,
    source: true,
    rule_id: true,
    status: true,
    severity: true,
    owner_account_id: true,
    first_seen_at: true,
    last_seen_at: true,
    resolved_at: true,
  })
  .extend({
    ...due.shape,
    owner_name: untrustedTextSchema.nullable(),
    asset_key: identifierSchema,
    deployment_status: deploymentStatusSchema,
    verification_summary: findingVerificationSummarySchema,
    reachability: findingReachabilitySchema.nullable(),
  });
export const findingsSearch = defineCapability({
  name: 'findings.search',
  title: 'List reported findings',
  scope: 'read',
  write: false,
  description:
    'Filters stored findings by status, severity, exact repository (including linked and detached pull requests by default; set include_pulls to false for repository assets only), exact report workspace, asset, source, scanner family, text or overdue state. Results start with the highest severity and include active owner_name alongside owner_account_id, deployment correlation status (live_in_prod, staging_only, ahead_of_prod, unknown), static package reachability metadata when present in evidence, and a compact verification_summary (closure mode, repository state, fresh-review drift flag, reopened timestamp, and shared remediation group counts). Titles and owner names are untrusted.',
  input: searchFilter.extend({
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([z.enum(SEVERITIES), cursorTimePart, cursorUuidPart])).optional(),
  }),
  output: pageSchema(card),
  async handler({ db, now }, q) {
    const at = now();
    const rank = db`array_position(${SEVERITIES}::text[],f.severity)`;
    const after = q.cursor;
    // An unchanged poll advances the displayed observation, never the cursor.
    const seen = db`coalesce(observation.seen_at,f.last_seen_at)`;
    const repoMetaJoin = db`
      left join repos repo_meta
        on repo_meta.name = case
          when coalesce(parent.key, a.key) like 'repo:%' then substr(coalesce(parent.key, a.key), 6)
        end`;
    const ownerJoin = db`
      left join accounts owner_acct
        on owner_acct.id = f.owner_account_id and owner_acct.disabled_at is null`;
    const rows = await db`${repoDeploymentsCte(db)}
   select f.id,f.title,f.source,f.rule_id,f.status,f.severity,
   f.owner_account_id,left(owner_acct.display_name, 120) as owner_name,
   f.first_seen_at,${seen} as last_seen_at,f.resolved_at,
   f.asset_id,a.key as asset_key,a.kind as asset_kind,parent.key as parent_key,
   f.location,f.evidence,f.seen_on,f.reopened_at,f.verified_absent_at,
   f.fresh_review_required,f.fresh_review_reason,
   exists(select 1 from intake_entries ie where ie.finding_id=f.id) as is_intake_report,
   repo_meta.enabled as repo_enabled,repo_meta.branches as repo_branches,
   t.due_at,coalesce(t.due_at<${at},false) as overdue,
   ${deploymentStatusExpr(db)} as deployment_status,
   to_char(f.last_seen_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as position_time
   ${members(db, q, at, false, db`${findingObservation(db)} ${repoDeploymentsJoin(db)} ${repoMetaJoin} ${ownerJoin}`)}
   ${after ? db`and (${rank},f.last_seen_at,f.id)<(${SEVERITIES.indexOf(after[0]) + 1}::int,${after[1]}::timestamptz,${after[2]}::uuid)` : db``}
   order by ${rank} desc,f.last_seen_at desc,f.id desc limit ${q.limit + 1}`;
    const pageRows = rows.slice(0, q.limit);
    const summaries = await buildFindingVerificationSummaries(
      db,
      pageRows.map((row) => ({
        id: uuid.parse(row.id),
        asset_id: uuid.parse(row.asset_id),
        asset_key: z.string().parse(row.asset_key),
        asset_kind: z.string().parse(row.asset_kind),
        parent_key: z.string().nullable().parse(row.parent_key),
        source: z.string().parse(row.source),
        rule_id: z.string().parse(row.rule_id),
        status: z.enum(FINDING_STATUSES).parse(row.status),
        location: z.record(z.string(), z.unknown()).nullable().parse(row.location),
        evidence: z.record(z.string(), z.unknown()).nullable().parse(row.evidence),
        seen_on: z.record(z.string(), z.unknown()).parse(row.seen_on),
        reopened_at: z.date().nullable().parse(row.reopened_at),
        verified_absent_at: z.date().nullable().parse(row.verified_absent_at),
        fresh_review_required: z.boolean().parse(row.fresh_review_required),
        fresh_review_reason: z.string().nullable().parse(row.fresh_review_reason),
        is_intake_report: z.boolean().parse(row.is_intake_report),
        repo_enabled: z.boolean().nullable().parse(row.repo_enabled),
        repo_branches: z.array(z.string()).nullable().parse(row.repo_branches),
      }))
    );
    return pageFrom(
      rows,
      q.limit,
      (row) => {
        const id = uuid.parse(row.id);
        return card.parse({
          ...row,
          title: untrusted(z.string().parse(row.title)),
          owner_name:
            typeof row.owner_name === 'string' && row.owner_name ? untrusted(row.owner_name) : null,
          verification_summary: summaries.get(id),
          reachability: extractFindingReachability(row.evidence),
        });
      },
      (r) => [z.string().parse(r.severity), z.string().parse(r.position_time), uuid.parse(r.id)]
    );
  },
});

const RISK_EXCEPTION_REVIEW_WINDOW_MS = 7 * 86_400_000;
const activeRiskExceptionSchema = z.object({
  id: uuid,
  state: z.enum(['pending', 'approved']),
  days: z.int().min(1).max(EXCEPTION_MAX_DAYS),
  reason: untrustedTextSchema,
  compensating_controls: untrustedTextSchema.nullable(),
  risk_owner_account_id: uuid.nullable(),
  risk_owner_name: untrustedTextSchema.nullable(),
  requester_name: untrustedTextSchema,
  reviewer_name: untrustedTextSchema.nullable(),
  requested_at: z.date(),
  decided_at: z.date().nullable(),
  decision_by: z.date(),
  expires_at: z.date().nullable(),
  days_remaining: z.int().nullable(),
  expiring_soon: z.boolean(),
  renewed_from_id: uuid.nullable(),
  can_approve: z.boolean(),
  can_decline: z.boolean(),
  can_revoke: z.boolean(),
});
const findingRiskExceptionSchema = z.object({
  require_review: z.boolean(),
  active_exception: activeRiskExceptionSchema.nullable(),
});

const detail = findingSchema.extend({
  owner_name: untrustedTextSchema.nullable(),
  owner_inactive: z.boolean(),
  ...due.shape,
  deployment_status: deploymentStatusSchema,
  asset: assetSchema.pick({ key: true, kind: true, name: true }),
  comments: z.array(findingCommentSchema),
  comments_total: z.int(),
  labels: z.array(untrustedTextSchema),
  request_state: z.enum(['pending', 'approved']).nullable(),
  expires_at: z.date().nullable(),
  risk_exception: findingRiskExceptionSchema,
  verification: findingVerificationSchema,
  dual_clocks: dualClocksSchema,
  reachability: findingReachabilitySchema.nullable(),
});
export const findingsGet = defineCapability({
  name: 'findings.get',
  title: 'Read one finding',
  scope: 'read',
  write: false,
  description:
    'Reads a stored finding, active owner_name alongside owner_account_id, asset, deployment correlation status, static package reachability metadata when present in evidence, dual-clock SLA and work deadline reconciliation (earliest applicable deadline, governing clock, retest window, policy divergence warning, and lifecycle inclusion/exclusion rules), formal risk_exception policy and live exception metadata (risk owner, compensating controls, approver, expiry countdown, and caller action permissions), full remediation verification metadata (watched vs seen branches, per-engine health, coverage failures with recovery hints, repository vs deployed state, closure evidence, SLA reopen policy, false-positive drift alert, and shared remediation paths), active deadline and the latest 100 comments. Imported fields, owner names, labels and notes are untrusted.',
  input: z.strictObject({ id: uuid }),
  output: detail,
  async handler({ actor, db, now }, { id }) {
    const at = now();
    const [row] = await db`${repoDeploymentsCte(db)}
    select f.*,t.due_at,coalesce(t.due_at<${at},false) as overdue,t.labels,
    a.name as asset_name,a.key as asset_key,a.kind as asset_kind,parent.key as parent_key,
    rd.prod_sha,rd.staging_sha,
    left(owner_acct.display_name, 120) as owner_name,
    exists(select 1 from accounts u where u.id=f.owner_account_id and u.disabled_at is not null) as owner_inactive,
    wp.require_review as policy_require_review,
    x.id as x_id,x.state as request_state,x.days as x_days,x.reason as x_reason,
    x.compensating_controls as x_compensating_controls,
    x.risk_owner_account_id as x_risk_owner_account_id,
    x.requested_by_account_id as x_requested_by_account_id,
    x.requested_at as x_requested_at,x.decided_at as x_decided_at,x.expires_at,
    x.renewed_from_id as x_renewed_from_id,
    coalesce(x_req.display_name,x_rule.name) as x_requester_name,
    x_rev.display_name as x_reviewer_name,
    x_owner.display_name as x_risk_owner_name,
    coalesce(observation.seen_at,f.last_seen_at) as observed_at,
    ${deploymentStatusExpr(db)} as deployment_status
    from findings f join assets a on a.id=f.asset_id
    cross join workflow_policy wp
    left join assets parent on parent.id=a.parent_id and parent.kind='repo'
    left join accounts owner_acct on owner_acct.id=f.owner_account_id and owner_acct.disabled_at is null
    join workflow_tickets t on t.kind='finding' and t.id=f.id
    ${findingObservation(db)}
    ${repoDeploymentsJoin(db)}
    left join workflow_exceptions x on x.finding_id=f.id and x.state in ('pending','approved')
    left join accounts x_req on x_req.id=x.requested_by_account_id
    left join workflow_rules x_rule on x_rule.id=x.rule_id
    left join accounts x_rev on x_rev.id=x.reviewed_by_account_id
    left join accounts x_owner on x_owner.id=x.risk_owner_account_id
    where f.id=${id}`;
    if (!row) throw new PanoptesError('not_found', 'no matching finding');
    const comments = await db`select c.*,count(*) over()::int as total from finding_comments c
    where c.finding_id=${id} order by c.created_at desc,c.id desc limit 100`;
    const observedAt = z.date().parse(row.observed_at);
    const deploymentStatus = deploymentStatusSchema.parse(row.deployment_status);
    const findingSource = z.string().parse(row.source);
    const findingRuleId = identifierSchema.parse(row.rule_id);
    const findingAssetKey = identifierSchema.parse(row.asset_key);
    const findingAssetKind = assetSchema.shape.kind.parse(row.asset_kind);
    const findingStatus = z.enum(FINDING_STATUSES).parse(row.status);
    const findingSeverity = z.enum(SEVERITIES).parse(row.severity);
    const findingFirstSeenAt = z.date().parse(row.first_seen_at);
    const findingResolvedAt = z.date().nullable().parse(row.resolved_at);
    const findingReopenedAt = z.date().nullable().parse(row.reopened_at);
    const findingVerifiedAbsentAt = z.date().nullable().parse(row.verified_absent_at);
    const workflowDue = due.parse(row);

    const mappedFrameworks = [
      ...new Set(
        catalogBuiltinRuleMappings()
          .filter(
            (rule) =>
              (rule.finding_source === null || rule.finding_source === findingSource) &&
              matchesRulePrefix(findingRuleId, rule.rule_prefix)
          )
          .map((rule) => rule.framework)
      ),
    ];

    const [verification, dual_clocks] = await Promise.all([
      buildFindingVerification(
        db,
        {
          id: uuid.parse(row.id),
          asset_id: uuid.parse(row.asset_id),
          asset_key: findingAssetKey,
          asset_kind: findingAssetKind,
          parent_key: z.string().nullable().parse(row.parent_key),
          source: findingSource,
          rule_id: findingRuleId,
          status: findingStatus,
          severity: findingSeverity,
          location: z.record(z.string(), z.unknown()).nullable().parse(row.location),
          evidence: z.record(z.string(), z.unknown()).nullable().parse(row.evidence),
          seen_on: z.record(z.string(), z.unknown()).parse(row.seen_on),
          first_seen_at: findingFirstSeenAt,
          last_seen_at: observedAt,
          resolved_at: findingResolvedAt,
          reopened_at: findingReopenedAt,
          fresh_review_required: z.boolean().parse(row.fresh_review_required),
          fresh_review_reason: z.string().nullable().parse(row.fresh_review_reason),
          verified_absent_at: findingVerifiedAbsentAt,
          closure_evidence: z
            .record(z.string(), z.unknown())
            .nullable()
            .parse(row.closure_evidence),
          deployment_status: deploymentStatus,
          prod_sha: z.string().nullable().parse(row.prod_sha),
          staging_sha: z.string().nullable().parse(row.staging_sha),
        },
        at
      ),
      loadFindingDualClocks(
        db,
        {
          status: findingStatus,
          severity: findingSeverity,
          first_seen_at: findingFirstSeenAt,
          last_seen_at: observedAt,
          resolved_at: findingResolvedAt,
          reopened_at: findingReopenedAt,
          verified_absent_at: findingVerifiedAbsentAt,
          workflow_due_at: workflowDue.due_at,
          asset_key: findingAssetKey,
          asset_kind: findingAssetKind,
          mapped_frameworks: mappedFrameworks,
        },
        at
      ),
    ]);
    const requireReview = z.boolean().parse(row.policy_require_review);
    let activeException: z.output<typeof activeRiskExceptionSchema> | null = null;
    if (row.x_id !== null) {
      const xState = z.enum(['pending', 'approved']).parse(row.request_state);
      const xRequestedAt = z.date().parse(row.x_requested_at);
      const xExpiresAt = z.date().nullable().parse(row.expires_at);
      const xRequestedBy = uuid.nullable().parse(row.x_requested_by_account_id);
      const decisionBy = new Date(xRequestedAt.getTime() + RISK_EXCEPTION_REVIEW_WINDOW_MS);
      const signedInAdmin = actor.kind === 'account' && actorAllows(actor, 'admin');
      const caller = actingAccountId(actor);
      const openPending = signedInAdmin && xState === 'pending' && decisionBy > at;
      const daysRemaining =
        xState === 'approved' && xExpiresAt !== null
          ? xExpiresAt.getTime() <= at.getTime()
            ? 0
            : Math.ceil((xExpiresAt.getTime() - at.getTime()) / 86_400_000)
          : null;
      activeException = activeRiskExceptionSchema.parse({
        id: uuid.parse(row.x_id),
        state: xState,
        days: z.int().parse(row.x_days),
        reason: untrusted(z.string().parse(row.x_reason)),
        compensating_controls:
          typeof row.x_compensating_controls === 'string'
            ? untrusted(row.x_compensating_controls)
            : null,
        risk_owner_account_id: uuid.nullable().parse(row.x_risk_owner_account_id),
        risk_owner_name:
          typeof row.x_risk_owner_name === 'string' ? untrusted(row.x_risk_owner_name) : null,
        requester_name: untrusted(z.string().parse(row.x_requester_name)),
        reviewer_name:
          typeof row.x_reviewer_name === 'string' ? untrusted(row.x_reviewer_name) : null,
        requested_at: xRequestedAt,
        decided_at: z.date().nullable().parse(row.x_decided_at),
        decision_by: decisionBy,
        expires_at: xExpiresAt,
        days_remaining: daysRemaining,
        expiring_soon:
          xState === 'approved' &&
          daysRemaining !== null &&
          daysRemaining <= EXCEPTION_EXPIRING_SOON_DAYS,
        renewed_from_id: uuid.nullable().parse(row.x_renewed_from_id),
        can_approve: openPending && (!requireReview || caller !== xRequestedBy),
        can_decline: openPending,
        can_revoke: signedInAdmin && xState === 'approved',
      });
    }
    return detail.parse({
      ...findingFromRow({ ...row, last_seen_at: observedAt }),
      ...workflowDue,
      owner_name:
        typeof row.owner_name === 'string' && row.owner_name ? untrusted(row.owner_name) : null,
      deployment_status: deploymentStatus,
      asset: {
        key: findingAssetKey,
        kind: findingAssetKind,
        name: untrusted(z.string().parse(row.asset_name)),
      },
      labels: z.array(z.string()).parse(row.labels).map(untrusted),
      ...detail.pick({ request_state: true, expires_at: true, owner_inactive: true }).parse(row),
      risk_exception: {
        require_review: requireReview,
        active_exception: activeException,
      },
      comments: comments.map(findingCommentFromRow),
      comments_total: z.int().parse(comments[0]?.total ?? 0),
      verification,
      dual_clocks,
      reachability: extractFindingReachability(row.evidence),
    });
  },
});

export async function addComment(
  db: TransactionSql,
  id: string,
  actor: Actor,
  body: string,
  at: Date
) {
  const [row] =
    await db`insert into finding_comments(finding_id,author_kind,author_id,body,created_at)
  select id,${actor.kind},${actor.kind === 'system' ? null : actor.id}::uuid,${body},${at}::timestamptz from findings
  where id=${id} returning *`;
  if (!row) throw new PanoptesError('not_found', 'no matching finding');
  return findingCommentFromRow(row);
}

// Accepted risk is only reachable through a signed-in review of a bounded request.
export const transition = z.enum([
  'open',
  'triaged',
  'awaiting_promotion',
  'fixed',
  'false_positive',
]);
export async function setStatus(
  db: TransactionSql,
  ids: string[],
  status: z.output<typeof transition>,
  reason: string,
  actor: Actor,
  at: Date,
  options?: {
    verifiedAbsentAt?: Date | null;
    closureEvidence?: FindingClosureEvidence | null;
  }
) {
  const ended = status === 'fixed' || status === 'false_positive';
  const isActive = status === 'open' || status === 'triaged' || status === 'awaiting_promotion';
  const clearMark = actor.kind !== 'system';
  const clearFreshReview = actor.kind !== 'system' || isActive;
  const setVerifiedAbsent = options?.verifiedAbsentAt !== undefined;
  const setClosureEvidence = options?.closureEvidence !== undefined;
  const changed = await db`update findings set status=${status},resolved_at=${ended ? at : null},
   reopened_at=case when ${isActive} and status not in ('open','triaged','awaiting_promotion') then ${at} else reopened_at end,
   false_positive_severity=case when ${status === 'false_positive'} then severity end,
   suppressed_reason=${status === 'false_positive' ? reason : null},
   fresh_review_required=case when ${clearFreshReview} then false else fresh_review_required end,
   fresh_review_reason=case when ${clearFreshReview} then null else fresh_review_reason end,
   verified_absent_at=case
     when ${setVerifiedAbsent} then ${options?.verifiedAbsentAt ?? null}::timestamptz
     when ${isActive} then null
     else verified_absent_at
   end,
   closure_evidence=case
     when ${setClosureEvidence} then ${options?.closureEvidence ? db.json(options.closureEvidence) : null}::jsonb
     when ${isActive} then null
     else closure_evidence
   end,
   evidence=case when ${clearMark} and evidence is not null then evidence - 'suppressed_by' else evidence end
   where id=any(${ids}::uuid[]) returning id`;
  if (changed.length !== ids.length)
    throw new PanoptesError('not_found', 'one or more findings were removed');
  await addNotes(db, ids, actor, status + ' - ' + reason, at);
}

/**
 * Accepts a finding that is still there because an administrator's license policy or ignore rule
 * allows its licence. It stays accepted only while they do: the scanner files it again when they
 * stop, and `fileFinding` reopens it. Returns whether an active finding was accepted.
 */
export async function acceptByLicensePolicy(
  db: TransactionSql,
  id: string,
  reason: string,
  at: Date
): Promise<boolean> {
  const accepted = await db`
    update findings set status = 'accepted_risk', resolved_at = ${at}, suppressed_reason = ${reason},
      evidence = coalesce(evidence, '{}'::jsonb)
        || jsonb_build_object('suppressed_by', ${LICENSE_POLICY_MARK}::text)
    where id = ${id}::uuid and status in ('open', 'triaged', 'awaiting_promotion')
    returning id`;
  if (accepted.length === 0) return false;
  await addNotes(db, [id], { kind: 'system' }, `accepted_risk - ${reason}`, at);
  return true;
}
export async function addNotes(
  db: TransactionSql,
  ids: string[],
  actor: Actor,
  body: string,
  at: Date
) {
  await db`insert into finding_comments(finding_id,author_kind,author_id,body,created_at)
   select id,${actor.kind},${actor.kind === 'system' ? null : actor.id}::uuid,${body},${at}::timestamptz
   from findings where id=any(${ids}::uuid[])`;
}
export async function setOwner(db: TransactionSql, ids: string[], owner: string | null) {
  if (owner) {
    const found =
      await db`select id from accounts where id=${owner} and disabled_at is null for share`;
    if (!found.length) throw new PanoptesError('invalid_input', 'choose an active assignee');
  }
  const updated =
    await db`update findings set owner_account_id=${owner} where id=any(${ids}::uuid[]) returning id`;
  if (updated.length !== ids.length)
    throw new PanoptesError('not_found', 'one or more findings were removed');
}

export const findingsTriage = defineCapability({
  name: 'findings.triage',
  title: 'Set finding status',
  scope: 'triage',
  write: true,
  description:
    'Records a decision and reason at the current severity. Supply expected_severity to reject a change since review. Use open to return to the queue. Risk acceptance needs a separate review.',
  input: z.strictObject({
    id: uuid,
    status: transition,
    reason: note,
    expected_severity: z.enum(SEVERITIES).optional(),
  }),
  output: z.object({ id: uuid, status: transition }),
  async handler({ db, actor, now }, { id, status, reason, expected_severity }) {
    if (expected_severity !== undefined) {
      const [current] = await db`select severity from findings where id=${id} for no key update`;
      if (!current) throw new PanoptesError('not_found', 'no finding has this id');
      if (current.severity !== expected_severity)
        throw new PanoptesError('conflict', 'refresh the finding and review its severity');
    }
    const at = now();
    await setStatus(db, [id], status, reason.trim(), actor, at);
    // Only sync remediation_followups here (never inside setStatus) because panoptes_scanner
    // invokes setStatus and intentionally has zero DB privileges on mitigation/follow-up tables.
    if (status === 'fixed') {
      const [active] = await db<{ has_active: boolean }[]>`
        select exists (
          select 1
          from finding_mitigations
          where finding_id = ${id}::uuid
            and rule_mode in ('audit_only', 'enforcing')
        ) as has_active`;
      if (active?.has_active === true) {
        await db`
          update remediation_followups
          set waf_cleanup_required = true,
              waf_retired_at = null,
              updated_at = ${at}::timestamptz
          where finding_id = ${id}::uuid
            and status <> 'cancelled'
            and (waf_cleanup_required = false or waf_retired_at is not null)`;
      }
    }
    return { id, status };
  },
});
const owner = z.object({ id: uuid, owner_account_id: uuid.nullable() });
export const findingsAssign = defineCapability({
  name: 'findings.assign',
  title: 'Set finding owner',
  scope: 'triage',
  write: true,
  description:
    'Assigns a finding to an active account or clears the assignment. Pass expected_owner from the displayed assignment to reject a changed owner.',
  input: z.strictObject({ ...owner.shape, expected_owner: expectedOwner.optional() }),
  output: owner,
  async handler({ db }, input) {
    if (input.expected_owner !== undefined) {
      const [current] = await db<{ owner_account_id: string | null }[]>`select owner_account_id
        from findings where id=${input.id} for no key update`;
      if (!current) throw new PanoptesError('not_found', 'no finding has this id');
      await checkOwner(db, current.owner_account_id, input.expected_owner, input.owner_account_id);
    }
    await setOwner(db, [input.id], input.owner_account_id);
    return { id: input.id, owner_account_id: input.owner_account_id };
  },
});
export const findingsComment = defineCapability({
  name: 'findings.comment',
  title: 'Add a finding comment',
  scope: 'triage',
  write: true,
  description: 'Saves a note on a single finding. The comment body is untrusted.',
  input: z.strictObject({ id: uuid, body: comment }),
  output: findingCommentSchema,
  async handler({ db, actor, now }, input) {
    return addComment(db, input.id, actor, input.body.trim(), now());
  },
});
const bulkTriageStatusSchema = z.enum(['triaged', 'false_positive', 'accepted_risk', 'open']);
const bulkTriageReasonSchema = storedTextSchema(8, 500).refine(
  (value) => value.trim().length >= 8,
  'Provide a per-record review reason of at least 8 non-space characters.'
);
const optionalReviewField = (max: number) =>
  storedTextSchema(1, max)
    .refine((value) => value.trim().length > 0)
    .nullable()
    .optional();
const reviewEvidenceRecordSchema = z.object({
  reference: z.string().nullable(),
  evidence: z.string().nullable(),
  reviewer_note: z.string().nullable(),
});
const bulkTriageItemSchema = z.strictObject({
  finding_id: uuid,
  status: bulkTriageStatusSchema,
  reason: bulkTriageReasonSchema,
  owner_account_id: uuid.nullable().optional(),
  review_reference: optionalReviewField(120),
  review_evidence: optionalReviewField(500),
  reviewer_note: optionalReviewField(500),
});
const bulkTriageResultItemSchema = z.object({
  finding_id: uuid,
  current_status: z.enum(FINDING_STATUSES).nullable(),
  target_status: bulkTriageStatusSchema,
  allowed: z.boolean(),
  warning: z.string().nullable(),
  admin_bypass_used: z.boolean(),
  exception_review_recorded: z.boolean(),
  review_evidence: reviewEvidenceRecordSchema.nullable(),
});

function buildReviewEvidencePayload(item: {
  review_reference?: string | null | undefined;
  review_evidence?: string | null | undefined;
  reviewer_note?: string | null | undefined;
}): {
  recorded: boolean;
  payload: {
    reference: string | null;
    evidence: string | null;
    reviewer_note: string | null;
  } | null;
} {
  const reference = item.review_reference?.trim() || null;
  const evidence = item.review_evidence?.trim() || null;
  const reviewer_note = item.reviewer_note?.trim() || null;
  if (reference === null && evidence === null && reviewer_note === null) {
    return { recorded: false, payload: null };
  }
  return {
    recorded: true,
    payload: {
      reference: reference === null ? null : auditText(reference),
      evidence: evidence === null ? null : auditText(evidence),
      reviewer_note: reviewer_note === null ? null : auditText(reviewer_note),
    },
  };
}

export const findingsBulkTriage = defineCapability({
  name: 'findings.bulk_triage',
  title: 'Bulk triage findings with per-record reasons',
  scope: 'triage',
  accountOnly: true,
  mcp: false,
  write: true,
  // The handler writes a single structured audit_log row atomically when dry_run is false.
  auditOk: 'never',
  description:
    'Previews (dry_run: true) or atomically commits reviewed bulk triage transitions across 1 to 100 unique findings with an explicit per-record reason (8 to 500 characters) for every item. Requires a signed-in active browser account (never exposed over MCP or API tokens). Preserves strict role boundaries and admin bypass: active administrators may record accepted_risk directly unless independent two-administrator review (workflow_policy.require_review) is enabled, optionally attaching structured exception-review evidence (review_reference, review_evidence, reviewer_note) while never blocking urgent bypass when omitted. Writes individual finding comments carrying each record reason and admin-bypass provenance, and records all affected finding IDs, per-record reasons, and bypass review provenance in audit_log.',
  input: z.strictObject({
    items: z
      .array(bulkTriageItemSchema)
      .min(1)
      .max(100)
      .refine(
        (items) =>
          new Set(items.map((item) => item.finding_id.toLowerCase())).size === items.length,
        'Each finding_id may appear only once in a bulk triage batch.'
      ),
    dry_run: z.boolean().default(false),
  }),
  output: z.object({
    dry_run: z.boolean(),
    total: z.int().min(1),
    allowed_count: z.int().min(0),
    blocked_count: z.int().min(0),
    updated_count: z.int().min(0),
    admin_bypass_used: z.boolean(),
    exception_review_recorded: z.boolean(),
    results: z.array(bulkTriageResultItemSchema),
  }),
  async handler({ db, actor, now }, input) {
    if (actor.kind !== 'account') {
      throw new PanoptesError('forbidden', 'An active signed-in account is required.');
    }
    const [callerAccount] = await db<{ id: string; role: string }[]>`
      select id, role from accounts where id = ${actor.id} and disabled_at is null for share`;
    if (!callerAccount) {
      throw new PanoptesError('forbidden', 'An active signed-in account is required.');
    }
    const isAdmin = callerAccount.role === 'admin' && actor.scopes.includes('admin');
    const at = now();
    const dryRun = input.dry_run;

    const findingIds = [
      ...new Set(input.items.map((item) => item.finding_id.toLowerCase())),
    ].sort();
    const ownerIds = [
      ...new Set(
        input.items
          .map((item) => item.owner_account_id)
          .filter((value): value is string => typeof value === 'string')
          .map((value) => value.toLowerCase())
      ),
    ].sort();

    const [policyRows, findingRows, approvedExceptionRows, activeOwnerRows] = await Promise.all([
      db<{ require_review: boolean }[]>`select require_review from workflow_policy limit 1`,
      dryRun
        ? db<
            {
              id: string;
              status: (typeof FINDING_STATUSES)[number];
              severity: (typeof SEVERITIES)[number];
              owner_account_id: string | null;
            }[]
          >`
            select id, status, severity, owner_account_id
            from findings
            where id = any(${findingIds}::uuid[])
            order by id`
        : db<
            {
              id: string;
              status: (typeof FINDING_STATUSES)[number];
              severity: (typeof SEVERITIES)[number];
              owner_account_id: string | null;
            }[]
          >`
            select id, status, severity, owner_account_id
            from findings
            where id = any(${findingIds}::uuid[])
            order by id
            for no key update`,
      db<{ finding_id: string }[]>`
        select finding_id
        from workflow_exceptions
        where finding_id = any(${findingIds}::uuid[]) and state = 'approved'`,
      ownerIds.length === 0
        ? Promise.resolve<{ id: string }[]>([])
        : db<{ id: string }[]>`
            select id
            from accounts
            where id = any(${ownerIds}::uuid[]) and disabled_at is null
            order by id
            for share`,
    ]);

    const requireReview = policyRows[0]?.require_review === true;
    const findingsById = new Map(findingRows.map((row) => [row.id.toLowerCase(), row]));
    const approvedExceptionIds = new Set(
      approvedExceptionRows.map((row) => row.finding_id.toLowerCase())
    );
    const activeOwnerIds = new Set(activeOwnerRows.map((row) => row.id.toLowerCase()));

    let firstForbidden: string | null = null;
    let firstInvalidInput: string | null = null;
    let firstNotFound: string | null = null;
    let firstConflict: string | null = null;

    const evaluated = input.items.map((item) => {
      const normalizedId = item.finding_id.toLowerCase();
      const current = findingsById.get(normalizedId);
      const reviewEvidenceInfo = buildReviewEvidencePayload(item);

      if (!current) {
        const warning = 'Finding not found.';
        if (firstNotFound === null) firstNotFound = 'One or more findings were not found.';
        return {
          finding_id: item.finding_id,
          current_status: null,
          target_status: item.status,
          allowed: false,
          warning,
          admin_bypass_used: false,
          exception_review_recorded: false,
          review_evidence: reviewEvidenceInfo.payload,
        };
      }

      if (
        typeof item.owner_account_id === 'string' &&
        !activeOwnerIds.has(item.owner_account_id.toLowerCase())
      ) {
        const warning = 'Selected owner account does not exist or is disabled.';
        if (firstInvalidInput === null) {
          firstInvalidInput = 'Choose an active assignee for every assigned finding.';
        }
        return {
          finding_id: item.finding_id,
          current_status: current.status,
          target_status: item.status,
          allowed: false,
          warning,
          admin_bypass_used: false,
          exception_review_recorded: false,
          review_evidence: reviewEvidenceInfo.payload,
        };
      }

      if (item.status === 'accepted_risk') {
        if (!isAdmin) {
          const warning =
            'An active administrator account is required to set accepted_risk status.';
          if (firstForbidden === null) firstForbidden = warning;
          return {
            finding_id: item.finding_id,
            current_status: current.status,
            target_status: item.status,
            allowed: false,
            warning,
            admin_bypass_used: false,
            exception_review_recorded: false,
            review_evidence: reviewEvidenceInfo.payload,
          };
        }
        if (requireReview) {
          const warning =
            'Independent two-administrator review is enabled; use workflow.exceptions_request and workflow.exceptions_decide for accepted_risk.';
          if (firstForbidden === null) firstForbidden = warning;
          return {
            finding_id: item.finding_id,
            current_status: current.status,
            target_status: item.status,
            allowed: false,
            warning,
            admin_bypass_used: false,
            exception_review_recorded: false,
            review_evidence: reviewEvidenceInfo.payload,
          };
        }
        if (current.status === 'accepted_risk' && approvedExceptionIds.has(normalizedId)) {
          const warning =
            'Finding already has an active approved timed exception; reopen it first before replacing accepted_risk.';
          if (firstConflict === null) firstConflict = warning;
          return {
            finding_id: item.finding_id,
            current_status: current.status,
            target_status: item.status,
            allowed: false,
            warning,
            admin_bypass_used: false,
            exception_review_recorded: false,
            review_evidence: reviewEvidenceInfo.payload,
          };
        }
      }

      if (current.status === 'retired' && !isAdmin) {
        const warning =
          'An active administrator account is required to re-triage a retired finding.';
        if (firstForbidden === null) firstForbidden = warning;
        return {
          finding_id: item.finding_id,
          current_status: current.status,
          target_status: item.status,
          allowed: false,
          warning,
          admin_bypass_used: false,
          exception_review_recorded: false,
          review_evidence: reviewEvidenceInfo.payload,
        };
      }

      const adminBypassUsed =
        isAdmin && (item.status === 'accepted_risk' || current.status === 'retired');
      const exceptionReviewRecorded = reviewEvidenceInfo.recorded;
      const warnings: string[] = [];
      if (current.status === 'retired') {
        warnings.push('Finding is currently retired; committing overrides its retired status.');
      }
      if (item.status === 'accepted_risk' && current.severity === 'critical') {
        warnings.push('Critical finding marked accepted_risk under administrator authority.');
      }
      if (adminBypassUsed && !exceptionReviewRecorded) {
        warnings.push(
          'Administrator bypass used without optional exception-review reference/evidence; provenance will record exception_review_recorded=false.'
        );
      }
      if (current.status === 'fixed' && (item.status === 'open' || item.status === 'triaged')) {
        warnings.push('Reopening a fixed finding resumes SLA tracking from first_seen_at.');
      }
      if (
        current.status === item.status &&
        (item.owner_account_id === undefined || item.owner_account_id === current.owner_account_id)
      ) {
        warnings.push('Finding already has this status; committing records a new review comment.');
      }

      return {
        finding_id: item.finding_id,
        current_status: current.status,
        target_status: item.status,
        allowed: true,
        warning: warnings.length > 0 ? warnings.join(' ') : null,
        admin_bypass_used: adminBypassUsed,
        exception_review_recorded: exceptionReviewRecorded,
        review_evidence: reviewEvidenceInfo.payload,
      };
    });

    const allowedCount = evaluated.filter((entry) => entry.allowed).length;
    const blockedCount = evaluated.length - allowedCount;
    const anyAdminBypass = evaluated.some((entry) => entry.admin_bypass_used);
    const allBypassHaveReview =
      anyAdminBypass &&
      evaluated
        .filter((entry) => entry.admin_bypass_used)
        .every((entry) => entry.exception_review_recorded);

    if (dryRun) {
      return {
        dry_run: true,
        total: evaluated.length,
        allowed_count: allowedCount,
        blocked_count: blockedCount,
        updated_count: 0,
        admin_bypass_used: anyAdminBypass,
        exception_review_recorded: allBypassHaveReview,
        results: evaluated,
      };
    }

    if (firstForbidden !== null) throw new PanoptesError('forbidden', firstForbidden);
    if (firstInvalidInput !== null) throw new PanoptesError('invalid_input', firstInvalidInput);
    if (firstNotFound !== null) throw new PanoptesError('not_found', firstNotFound);
    if (firstConflict !== null) throw new PanoptesError('conflict', firstConflict);

    for (let i = 0; i < input.items.length; i += 1) {
      const item = input.items[i]!;
      const evalEntry = evaluated[i]!;
      const trimmedReason = item.reason.trim();
      const targetStatus = item.status;
      const ended = targetStatus === 'false_positive' || targetStatus === 'accepted_risk';
      const isActive = targetStatus === 'open' || targetStatus === 'triaged';
      const updateOwner = item.owner_account_id !== undefined;
      const ownerValue = item.owner_account_id ?? null;

      const updated = await db<{ id: string }[]>`
        update findings
        set status = ${targetStatus},
            resolved_at = ${ended ? at : null},
            reopened_at = case
              when ${isActive} and status not in ('open', 'triaged', 'awaiting_promotion') then ${at}
              else reopened_at
            end,
            false_positive_severity = case when ${targetStatus === 'false_positive'} then severity else null end,
            suppressed_reason = ${ended ? trimmedReason : null},
            fresh_review_required = false,
            fresh_review_reason = null,
            verified_absent_at = case when ${isActive} then null else verified_absent_at end,
            closure_evidence = case when ${isActive} then null else closure_evidence end,
            evidence = case when evidence is not null then evidence - 'suppressed_by' else evidence end,
            owner_account_id = case when ${updateOwner} then ${ownerValue}::uuid else owner_account_id end
        where id = ${item.finding_id}::uuid
        returning id`;
      if (updated.length !== 1) {
        throw new PanoptesError('not_found', 'One or more findings were removed during triage.');
      }

      let commentBody = `${targetStatus} - ${trimmedReason}`;
      if (evalEntry.admin_bypass_used) {
        const parts = [
          'admin_bypass_used=true',
          `exception_review_recorded=${String(evalEntry.exception_review_recorded)}`,
        ];
        if (evalEntry.review_evidence?.reference) {
          parts.push(`review_reference=${evalEntry.review_evidence.reference}`);
        }
        if (evalEntry.review_evidence?.evidence) {
          parts.push(`review_evidence=${evalEntry.review_evidence.evidence}`);
        }
        if (evalEntry.review_evidence?.reviewer_note) {
          parts.push(`reviewer_note=${evalEntry.review_evidence.reviewer_note}`);
        }
        commentBody += ` [${parts.join('; ')}]`;
      }
      await addComment(db, item.finding_id, actor, commentBody, at);
    }

    const auditItems = input.items.map((item, idx) => {
      const evalEntry = evaluated[idx]!;
      return {
        finding_id: item.finding_id,
        status: item.status,
        reason: auditText(item.reason.trim()),
        owner_account_id: item.owner_account_id ?? null,
        admin_bypass_used: evalEntry.admin_bypass_used,
        exception_review_recorded: evalEntry.exception_review_recorded,
        review_evidence: evalEntry.review_evidence,
      };
    });
    const bypassEvidenceEntries = auditItems
      .filter((entry) => entry.admin_bypass_used)
      .map((entry) => ({
        finding_id: entry.finding_id,
        exception_review_recorded: entry.exception_review_recorded,
        review_evidence: entry.review_evidence,
      }));
    await writeAudit(db, {
      actor,
      capability: 'findings.bulk_triage',
      args: {
        dry_run: false,
        affected_finding_ids: input.items.map((item) => item.finding_id),
        admin_bypass_used: anyAdminBypass,
        exception_review_recorded: allBypassHaveReview,
        review_evidence: bypassEvidenceEntries,
        items: auditItems,
      },
      outcome: 'ok',
      errorCode: null,
    });

    return {
      dry_run: false,
      total: evaluated.length,
      allowed_count: allowedCount,
      blocked_count: 0,
      updated_count: input.items.length,
      admin_bypass_used: anyAdminBypass,
      exception_review_recorded: allBypassHaveReview,
      results: evaluated,
    };
  },
});

export const findingsCapabilities = [
  findingsFile,
  findingsSearch,
  findingsGet,
  findingsTriage,
  findingsBulkTriage,
  findingsAssign,
  findingsComment,
  findingsRecheck,
] as const;
