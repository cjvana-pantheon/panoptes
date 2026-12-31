import { ArrowClockwise, Copy, Sparkle } from '@phosphor-icons/react';
import { Activity, type FormEvent, type ReactNode, useCallback, useId, useState } from 'react';
import { findingReachabilitySchema } from '@panoptes/core/reachability';
import { z } from 'zod';
import { errorCodeOf } from '../api.js';
import { FINDING_SOURCES, FINDING_STATUSES, SEVERITIES, label } from '../enums.js';
import { formatTime, prettyJson, shortId } from '../format.js';
import { useLoad } from '../load.js';
import {
  expectedOwner,
  inactiveOwnerLabel,
  OwnerConflict,
  useTicketDetail,
} from './ticket-owner.js';
import { Sharing } from './sharing.js';
import { alertHistory, alertSelection } from './dependabot-schema.js';
import { DEPLOYMENT_STATUSES, deploymentPill } from './desktop-feeds-api.js';
import { FindingStatusBadge } from './finding-status.js';
import { StatusPill, type Tone, formatMicros } from './parity-ui.js';
import {
  ReachabilityBadge,
  ReachabilityCard,
  resolveFindingReachability,
} from './reachability-badge.js';
import {
  type RemediationBriefView,
  formatPrChecklistMarkdown,
  refusalBannerCopy,
  remediationBriefGetSchema,
  remediationBriefRunSchema,
} from './remediation-brief-api.js';
import { ExceptionDriftBadge, FindingPrecedentsCard } from './triage-memory-card.js';
import {
  FindingRemediationFollowupCard,
  type FollowupViewClient,
  type RecommendedFollowupClient,
} from './remediation-followup-card.js';
import { FindingVexCard } from './vex-panel.js';
import { FindingWafMitigationCard } from './waf-mitigation-card.js';
import { navigate } from '../navigation.js';
import { Button, Dialog, Field, INPUT, Link, Mark, Text, useApp } from '../ui.js';
import {
  activeOwnersSchema,
  canDirectAcceptRisk,
  defaultExceptionDaysForSeverity,
  exceptionDurationHint,
  exceptionOptionLabel,
  exceptionStateTone,
  findingRiskExceptionSchema,
  maxExceptionDaysForSeverity,
  requiresCompensatingControls,
  validateRiskExceptionInput,
} from './risk-exceptions-model.js';
import {
  Days,
  Deadline,
  ErrorLine,
  TextArea,
  ack,
  actionLink,
  bar,
  card,
  column,
  field,
  form,
  hint,
  outside,
  useAction,
  useListState,
} from './workflow-ui.js';

const closureEvidenceSchema = z.object({
  engine: z.string(),
  branches_verified: z.array(z.string()),
  commits: z.record(z.string(), z.string()),
  job_id: z.guid().nullable(),
  verified_at: z.string(),
  mode: z.enum(['auto_all_watched_branches', 'manual_review_only']),
});

const verificationSchema = z.object({
  last_observed_commit: z.string().nullable(),
  watched_branches: z.array(z.string()),
  seen_branches: z.array(z.string()),
  relevant_engine: z.string(),
  last_successful_engine_run: z
    .object({
      finished_at: z.string(),
      outcome: z.string(),
      job_id: z.guid().nullable(),
      branch: z.string().nullable(),
    })
    .nullable(),
  failed_or_skipped_coverage: z.array(
    z.object({
      engine: z.string(),
      branch: z.string().nullable(),
      outcome: z.enum(['failed', 'partial', 'not_run', 'never_run']),
      finished_at: z.string().nullable(),
      job_id: z.guid().nullable(),
      reason: z.string(),
      recovery_hint: z.string(),
    })
  ),
  next_scheduled_check: z.object({
    estimated_at: z.string().nullable(),
    cadence: z.enum(['hourly', 'daily', 'change_triggered', 'queued', 'manual', 'unwatched']),
    note: z.string(),
  }),
  closure_mode: z.enum(['auto_all_watched_branches', 'manual_review_only']),
  closure_mode_reason: z.string(),
  repository_state: z.enum([
    'open_on_production',
    'awaiting_promotion',
    'clean_all_watched',
    'stale_or_partial_coverage',
    'unwatched',
  ]),
  deployed_state: z.object({
    deployment_status: z.enum(DEPLOYMENT_STATUSES),
    deployed_revision: z.string().nullable(),
    production_revision: z.string().nullable(),
    staging_revision: z.string().nullable(),
    matches_observed_commit: z.boolean().nullable(),
    note: z.string(),
  }),
  closure_evidence: closureEvidenceSchema.nullable(),
  verified_absent_at: z.string().nullable(),
  reopened_at: z.string().nullable(),
  sla_reopen_policy: z.string(),
  fresh_review_required: z.boolean(),
  fresh_review_reason: z.string().nullable(),
  shared_remediation: z.object({
    group_key: z.string(),
    label: z.string(),
    matching_count: z.int(),
    active_count: z.int(),
    paths: z.array(
      z.object({
        finding_id: z.guid(),
        path: outside,
        status: z.enum(FINDING_STATUSES),
        severity: z.enum(SEVERITIES),
      })
    ),
  }),
});

const recheckResponseSchema = z.object({
  finding_id: z.guid(),
  queued_jobs: z.array(
    z.object({
      id: z.guid(),
      kind: z.string(),
      repo: z.string().nullable(),
      branch: z.string().nullable(),
      state: z.string(),
      deduplicated: z.boolean(),
    })
  ),
  progress_url: z.string(),
  manual_only_reason: z.string().nullable(),
});
type RecheckResult = z.output<typeof recheckResponseSchema>;

const dualClocksSchema = z.object({
  lifecycle_state: z.enum([
    'open',
    'triaged',
    'fixed_pending_verification',
    'dismissed',
    'reopened',
    'fixed',
  ]),
  is_pr_only: z.boolean(),
  pr_scope_note: z.string().nullable(),
  mapped_frameworks: z.array(z.string()),
  reopened_at: z.string().nullable(),
  reopen_rule_note: z.string().nullable(),
  workflow_clock: z.object({
    window_hours: z.int().nullable(),
    start_at: z.string(),
    due_at: z.string().nullable(),
    included: z.boolean(),
    exclusion_reason: z.string().nullable(),
    overdue: z.boolean(),
  }),
  framework_sla_clock: z.object({
    framework: z.string(),
    remediate_within_hours: z.int(),
    retest_within_hours: z.int(),
    escalate_at_pct: z.int(),
    at_risk_after_hours: z.number(),
    start_at: z.string(),
    due_at: z.string(),
    retest_due_at: z.string().nullable(),
    included: z.boolean(),
    exclusion_reason: z.string().nullable(),
    breached: z.boolean(),
    at_risk: z.boolean(),
  }),
  earliest_applicable_due_at: z.string().nullable(),
  governing_clock: z.enum(['framework_sla', 'workflow_due', 'equal', 'none']),
  policy_divergence_warning: z.boolean(),
  policy_divergence_note: z.string().nullable(),
});
export type FindingDualClocks = z.output<typeof dualClocksSchema>;

export const decisions = [
  'open',
  'triaged',
  'awaiting_promotion',
  'false_positive',
  'fixed',
] as const;
const record = z.object({
  id: z.guid(),
  title: outside,
  severity: z.enum(SEVERITIES),
  source: z.enum(FINDING_SOURCES),
  status: z.enum(FINDING_STATUSES),
  deployment_status: z.enum(DEPLOYMENT_STATUSES).optional(),
  rule_id: z.string(),
  asset: z.object({ name: outside, key: z.string() }),
  labels: z.array(outside),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
  owner_account_id: z.guid().nullable(),
  owner_inactive: z.boolean(),
  due_at: z.string().nullable(),
  overdue: z.boolean(),
  suppressed_reason: outside.nullable(),
  false_positive_severity: z.enum(SEVERITIES).nullable(),
  reopened_at: z.string().nullable().optional(),
  fresh_review_required: z.boolean().optional(),
  fresh_review_reason: z.string().nullable().optional(),
  verified_absent_at: z.string().nullable().optional(),
  closure_evidence: closureEvidenceSchema.nullable().optional(),
  verification: verificationSchema.optional(),
  dual_clocks: dualClocksSchema.optional(),
  reachability: findingReachabilitySchema.nullable().optional(),
  description: outside.nullable(),
  remediation: outside.nullable(),
  evidence: outside.nullable(),
  location: outside.nullable(),
  request_state: z.enum(['pending', 'approved']).nullable(),
  expires_at: z.string().nullable(),
  risk_exception: findingRiskExceptionSchema.optional(),
  comments_total: z.int(),
  comments: z.array(
    z.object({ id: z.guid(), body: outside, author_kind: z.string(), created_at: z.string() })
  ),
});
type Item = z.output<typeof record>;

export function DualClocksPanel({ clocks }: { clocks: FindingDualClocks }): ReactNode {
  const governingLabel: Record<FindingDualClocks['governing_clock'], string> = {
    framework_sla: 'Framework SLA governs',
    workflow_due: 'Work queue governs',
    equal: 'Clocks aligned',
    none: 'Excluded from active deadlines',
  };
  const lifecycleLabel: Record<FindingDualClocks['lifecycle_state'], string> = {
    open: 'Open',
    triaged: 'Triaged',
    fixed_pending_verification: 'Fixed pending verification',
    dismissed: 'Dismissed',
    reopened: 'Reopened',
    fixed: 'Verified fixed',
  };
  const governingTone: Tone =
    clocks.governing_clock === 'none'
      ? 'neutral'
      : clocks.framework_sla_clock.breached || clocks.workflow_clock.overdue
        ? 'stop'
        : clocks.framework_sla_clock.at_risk
          ? 'warn'
          : 'signal';
  return (
    <section
      aria-label="Dual-clock SLA and deadline reconciliation"
      className={card + ' ph-no-capture space-y-3 text-sm'}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Dual-clock SLA &amp; deadline reconciliation</h2>
        <div className="flex flex-wrap items-center gap-2">
          <StatusPill tone="neutral">{lifecycleLabel[clocks.lifecycle_state]}</StatusPill>
          <StatusPill tone={governingTone} dot>
            {governingLabel[clocks.governing_clock]}
          </StatusPill>
        </div>
      </div>

      <div className="rounded-[var(--radius-control)] border border-line bg-page px-3 py-2 text-xs">
        <span className="font-semibold text-ink">Earliest applicable deadline: </span>
        {clocks.earliest_applicable_due_at ? (
          <time dateTime={clocks.earliest_applicable_due_at} className="font-mono text-ink">
            {formatTime(clocks.earliest_applicable_due_at)}
          </time>
        ) : (
          <span className="text-muted">None (excluded from active clocks)</span>
        )}
        {clocks.mapped_frameworks.length > 0 ? (
          <span className="ml-2 text-muted">
            &middot; Mapped frameworks: {clocks.mapped_frameworks.join(', ')}
          </span>
        ) : null}
      </div>

      {clocks.policy_divergence_warning && clocks.policy_divergence_note ? (
        <div
          role="status"
          className="flex flex-wrap items-start gap-2 rounded-[var(--radius-control)] border border-line bg-page px-3 py-2 text-xs"
        >
          <StatusPill tone="warn" dot>
            Policy divergence
          </StatusPill>
          <p className="min-w-0 flex-1 text-muted">{clocks.policy_divergence_note}</p>
        </div>
      ) : null}

      <div className="grid gap-3 md:grid-cols-2">
        <div className="space-y-1 rounded-[var(--radius-control)] border border-line bg-page p-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-semibold text-ink">Work queue clock (workflow_policy)</h3>
            <StatusPill
              tone={
                !clocks.workflow_clock.included
                  ? 'neutral'
                  : clocks.workflow_clock.overdue
                    ? 'stop'
                    : 'go'
              }
            >
              {!clocks.workflow_clock.included
                ? 'Excluded'
                : clocks.workflow_clock.overdue
                  ? 'Overdue'
                  : 'Within deadline'}
            </StatusPill>
          </div>
          <p className="text-muted">
            Window:{' '}
            {clocks.workflow_clock.window_hours !== null
              ? `${clocks.workflow_clock.window_hours}h (${Math.round((clocks.workflow_clock.window_hours / 24) * 10) / 10}d)`
              : 'No default deadline'}
          </p>
          <p className="text-muted">
            Start:{' '}
            <time dateTime={clocks.workflow_clock.start_at}>
              {formatTime(clocks.workflow_clock.start_at)}
            </time>
          </p>
          <p className="text-muted">
            Due:{' '}
            {clocks.workflow_clock.due_at ? (
              <time dateTime={clocks.workflow_clock.due_at}>
                {formatTime(clocks.workflow_clock.due_at)}
              </time>
            ) : (
              'None'
            )}
          </p>
          {clocks.workflow_clock.exclusion_reason ? (
            <p className="text-muted">{clocks.workflow_clock.exclusion_reason}</p>
          ) : null}
        </div>

        <div className="space-y-1 rounded-[var(--radius-control)] border border-line bg-page p-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-semibold text-ink">
              Framework SLA ({clocks.framework_sla_clock.framework})
            </h3>
            <StatusPill
              tone={
                !clocks.framework_sla_clock.included
                  ? 'neutral'
                  : clocks.framework_sla_clock.breached
                    ? 'stop'
                    : clocks.framework_sla_clock.at_risk
                      ? 'warn'
                      : 'go'
              }
            >
              {!clocks.framework_sla_clock.included
                ? 'Excluded'
                : clocks.framework_sla_clock.breached
                  ? 'Breached'
                  : clocks.framework_sla_clock.at_risk
                    ? 'At risk'
                    : 'Within SLA'}
            </StatusPill>
          </div>
          <p className="text-muted">
            Remediate: {clocks.framework_sla_clock.remediate_within_hours}h &middot; Retest:{' '}
            {clocks.framework_sla_clock.retest_within_hours}h &middot; Escalate:{' '}
            {clocks.framework_sla_clock.escalate_at_pct}% (
            {clocks.framework_sla_clock.at_risk_after_hours}h)
          </p>
          <p className="text-muted">
            Start:{' '}
            <time dateTime={clocks.framework_sla_clock.start_at}>
              {formatTime(clocks.framework_sla_clock.start_at)}
            </time>
          </p>
          <p className="text-muted">
            SLA due:{' '}
            <time dateTime={clocks.framework_sla_clock.due_at}>
              {formatTime(clocks.framework_sla_clock.due_at)}
            </time>
          </p>
          {clocks.framework_sla_clock.retest_due_at ? (
            <p className="font-medium text-accent">
              Retest verification due ({clocks.framework_sla_clock.retest_within_hours}h window):{' '}
              <time dateTime={clocks.framework_sla_clock.retest_due_at}>
                {formatTime(clocks.framework_sla_clock.retest_due_at)}
              </time>
            </p>
          ) : null}
          {clocks.framework_sla_clock.exclusion_reason ? (
            <p className="text-muted">{clocks.framework_sla_clock.exclusion_reason}</p>
          ) : null}
        </div>
      </div>

      {clocks.reopen_rule_note ? (
        <p className="text-xs text-muted">{clocks.reopen_rule_note}</p>
      ) : null}
      {clocks.is_pr_only && clocks.pr_scope_note ? (
        <p className="text-xs text-muted">{clocks.pr_scope_note}</p>
      ) : null}
    </section>
  );
}

export function FindingDetail({ id }: { id: string }): ReactNode {
  const { api } = useApp();
  const info = useTicketDetail(id, () => api.call('findings.get', { id }, record));
  const item = info.editor;
  const reachability = item ? resolveFindingReachability(item.reachability, item.evidence) : null;
  const previous = useListState();
  const alerts = alertSelection(previous);
  const [mitigationSyncVersion, setMitigationSyncVersion] = useState(0);
  const [openFollowupCreateSignal, setOpenFollowupCreateSignal] = useState(0);
  const [blueprintState, setBlueprintState] = useState<{
    readonly findingId: string;
    readonly blueprint: RecommendedFollowupClient;
  } | null>(null);
  const [openFollowupsState, setOpenFollowupsState] = useState<{
    readonly findingId: string;
    readonly items: readonly FollowupViewClient[];
  } | null>(null);

  const handleBlueprintLoaded = useCallback(
    (blueprint: RecommendedFollowupClient) => {
      setBlueprintState({ findingId: id, blueprint });
    },
    [id]
  );

  const handleOpenFollowupsLoaded = useCallback(
    (items: readonly FollowupViewClient[]) => {
      setOpenFollowupsState({ findingId: id, items });
    },
    [id]
  );

  const handleJumpToFollowup = useCallback(() => {
    setOpenFollowupCreateSignal((value) => value + 1);
  }, []);

  const handleMitigationOrFollowupMutated = useCallback(() => {
    setMitigationSyncVersion((value) => value + 1);
    info.reload();
  }, [info.reload]);

  const activeBlueprint =
    item && blueprintState?.findingId === item.id ? blueprintState.blueprint : null;
  const activeOpenFollowups =
    item && openFollowupsState?.findingId === item.id ? openFollowupsState.items : [];
  return (
    <section className={column + ' work-surface finding-detail ph-no-capture'}>
      <div className="finding-return">
        <nav aria-label="Return to list" className={bar + ' gap-4 text-sm'}>
          {alerts ? (
            <Link to="/providers" state={alertHistory(alerts)} className={actionLink}>
              Back to alerts
            </Link>
          ) : null}
          <Link
            to="/findings"
            state={previous.origin === 'findings' ? previous : {}}
            className={actionLink}
          >
            Back to findings
          </Link>
          <Link
            to="/work"
            state={previous.origin === 'work' ? previous : {}}
            className={actionLink}
          >
            Back to work
          </Link>
        </nav>
        {info.data ? <Sharing id={id} /> : null}
      </div>
      {info.loading ? (
        <p className={hint} role="status">
          Loading...
        </p>
      ) : null}
      <ErrorLine error={info.error} retry={info.reload} />
      {item ? (
        <Activity mode={info.data ? 'visible' : 'hidden'}>
          <header className="finding-heading">
            <h1>
              <Text value={item.title} />
            </h1>
            <div className={bar + ' text-sm'}>
              <Mark value={item.severity} />
              <FindingStatusBadge status={item.status} />
              {item.verification?.fresh_review_required || item.fresh_review_required ? (
                <StatusPill tone="warn">Fresh review needed</StatusPill>
              ) : null}
              {item.verification?.reopened_at || item.reopened_at ? (
                <StatusPill tone="stop">Reopened</StatusPill>
              ) : null}
              {(() => {
                const pill = deploymentPill(item.deployment_status);
                return pill ? (
                  <span title={pill.title}>
                    <StatusPill tone={pill.tone}>{pill.label}</StatusPill>
                  </span>
                ) : null;
              })()}
              <ReachabilityBadge reachability={reachability} />
              <code className="text-muted" title={item.id}>
                ID {shortId(item.id)}
              </code>
              <Deadline date={item.due_at} late={item.overdue} />
              {item.labels.map((tag) => (
                <span className="rounded bg-sunken px-2 py-1 text-xs" key={tag.text}>
                  <Text value={tag} />
                </span>
              ))}
            </div>
          </header>
          <div className="finding-body">
            <article className={card + ' finding-report text-sm'}>
              <h2 className="font-semibold">Report details</h2>
              <dl>
                <dt className="text-muted">Asset</dt>
                <dd>
                  {item.asset.key === `repo:${item.asset.name.text}` ? null : (
                    <>
                      <Text value={item.asset.name} />{' '}
                    </>
                  )}
                  <code>{item.asset.key}</code>
                </dd>
                <dt className="text-muted">Source</dt>
                <dd>{label(item.source)}</dd>
                <dt className="text-muted">Rule</dt>
                <dd>
                  <code>{item.rule_id}</code>
                </dd>
                <dt className="text-muted">First seen</dt>
                <dd>
                  <time dateTime={item.first_seen_at}>{formatTime(item.first_seen_at)}</time>
                </dd>
                <dt className="text-muted">Last seen</dt>
                <dd>
                  <time dateTime={item.last_seen_at}>{formatTime(item.last_seen_at)}</time>
                </dd>
                {item.suppressed_reason ? (
                  <>
                    <dt className="text-muted">Decision</dt>
                    <dd>
                      <Text value={item.suppressed_reason} />
                    </dd>
                  </>
                ) : null}
                {item.status === 'false_positive' ? (
                  <>
                    <dt className="text-muted">Reviewed severity</dt>
                    <dd>
                      {item.false_positive_severity
                        ? label(item.false_positive_severity)
                        : 'Not recorded'}
                    </dd>
                  </>
                ) : null}
                {item.expires_at ? (
                  <>
                    <dt className="text-muted">Expires</dt>
                    <dd>
                      <time dateTime={item.expires_at}>{formatTime(item.expires_at)}</time>
                    </dd>
                  </>
                ) : null}
              </dl>
              {(['description', 'remediation', 'location', 'evidence'] as const).map((key) => {
                const value = item[key];
                if (!value) return null;
                return key === 'location' || key === 'evidence' ? (
                  <details key={key}>
                    <summary className="cursor-pointer font-medium">{label(key)}</summary>
                    <pre className="mt-2 max-h-72 overflow-y-auto rounded bg-sunken p-3 text-xs whitespace-pre-wrap">
                      {prettyJson(value.text)}
                    </pre>
                  </details>
                ) : (
                  <div key={key} className="max-w-prose">
                    <h3 className="mb-1 font-medium">{label(key)}</h3>
                    <p className="whitespace-pre-wrap">
                      <Text value={value} />
                    </p>
                  </div>
                );
              })}
            </article>
            <Decide item={item} saved={info.reload} />
            {reachability ? <ReachabilityCard reachability={reachability} /> : null}
            {item.dual_clocks ? <DualClocksPanel clocks={item.dual_clocks} /> : null}
            {item.verification ? (
              <VerificationPanel
                item={item}
                verification={item.verification}
                onRechecked={info.reload}
              />
            ) : null}
            <RemediationBriefCard key={item.id} item={item} />
            <FindingWafMitigationCard
              key={`waf-${item.id}`}
              findingId={item.id}
              findingStatus={item.status}
              findingSeverity={item.severity}
              refreshKey={mitigationSyncVersion}
              existingOpenFollowups={activeOpenFollowups}
              onBlueprintLoaded={handleBlueprintLoaded}
              onJumpToFollowup={handleJumpToFollowup}
              onMutated={handleMitigationOrFollowupMutated}
            />
            <FindingRemediationFollowupCard
              key={`followups-${item.id}`}
              findingId={item.id}
              refreshKey={mitigationSyncVersion}
              recommendedFollowup={activeBlueprint}
              openCreateSignal={openFollowupCreateSignal}
              onOpenFollowupsLoaded={handleOpenFollowupsLoaded}
              onMutated={handleMitigationOrFollowupMutated}
            />
            <FindingPrecedentsCard key={`precedents-${item.id}`} findingId={item.id} />
            <FindingVexCard key={`vex-${item.id}`} findingId={item.id} />
            <Comments item={item} saved={info.reload} />
          </div>
        </Activity>
      ) : null}
    </section>
  );
}

function Comments({ item, saved }: { item: Item; saved: () => void }): ReactNode {
  const { api } = useApp();
  const write = useAction();
  const [problem, setProblem] = useState('');
  function submit(e: FormEvent<HTMLFormElement>): void {
    const node = e.currentTarget;
    const body = field(form(e), 'body');
    if (!body) {
      setProblem('Enter a comment.');
      e.currentTarget.querySelector('textarea')?.focus();
      return;
    }
    write.run(async () => {
      await api.call('findings.comment', { id: item.id, body }, ack);
      node.reset();
      saved();
      return 'Comment saved.';
    });
  }
  return (
    <section className={card + ' finding-comments text-sm'}>
      <h2 className="font-semibold">Comments ({item.comments_total})</h2>
      <form
        className={column}
        onSubmit={submit}
        onChange={() => {
          setProblem('');
          write.reset();
        }}
      >
        <fieldset disabled={write.busy}>
          <TextArea problem={problem} title="Comment" name="body" max={10000} />
        </fieldset>
        {write.feedback}
        <Button className="self-start" type="submit" busy={write.busy} busyLabel="Adding...">
          Add comment
        </Button>
      </form>
      {item.comments_total > item.comments.length ? (
        <p className={hint}>Showing the latest {item.comments.length} comments.</p>
      ) : null}
      {item.comments.map((entry) => (
        <article key={entry.id} className="border-t border-line pt-3">
          <p className="text-xs text-muted">
            {label(entry.author_kind)} / {formatTime(entry.created_at)}
          </p>
          <p className="mt-1 whitespace-pre-wrap">
            <Text value={entry.body} />
          </p>
        </article>
      ))}
    </section>
  );
}

function Decide({ item, saved }: { item: Item; saved: () => void }): ReactNode {
  const { api, account } = useApp();
  const write = useAction();
  const assignment = useAction();
  const exceptionAction = useAction({ focusSuccess: true });
  const [status, setStatus] = useState('');
  const [submitAsPending, setSubmitAsPending] = useState(false);
  const [problem, setProblem] = useState('');
  const [controlsProblem, setControlsProblem] = useState('');
  const [daysProblem, setDaysProblem] = useState('');
  const [decisionModal, setDecisionModal] = useState<'approve' | 'decline' | null>(null);
  const [revokeModal, setRevokeModal] = useState(false);
  const [renewModal, setRenewModal] = useState(false);
  const [dialogProblem, setDialogProblem] = useState('');
  const [renewControlsProblem, setRenewControlsProblem] = useState('');
  const [renewDaysProblem, setRenewDaysProblem] = useState('');
  const [renewApproveNow, setRenewApproveNow] = useState(false);

  const isActive = ['open', 'triaged', 'awaiting_promotion'].includes(item.status);
  const eligible = isActive && !item.request_state;
  const requireReview = item.risk_exception?.require_review ?? false;
  const activeException = item.risk_exception?.active_exception ?? null;
  const canDirectAccept = canDirectAcceptRisk({ role: account.role, requireReview });
  const pending = status === 'request';
  const willAcceptDirectly = pending && canDirectAccept && !submitAsPending;
  const maxDays = maxExceptionDaysForSeverity(item.severity);
  const defaultDays = defaultExceptionDaysForSeverity(item.severity);
  const controlsRequired = requiresCompensatingControls(item.severity);
  const mine = item.owner_account_id === account.id && !item.owner_inactive;

  const ownersLoad = useLoad(
    () => api.call('workflow.rules_list', {}, activeOwnersSchema),
    'risk-owners-' + account.id,
    { enabled: account.role === 'admin' && (pending || renewModal) }
  );
  const ownerOptions = ownersLoad.data?.owners ?? [];

  function assign(): void {
    assignment.run(async () => {
      await api.call(
        'findings.assign',
        {
          id: item.id,
          owner_account_id: mine ? null : account.id,
          expected_owner: expectedOwner(item.owner_account_id, item.owner_inactive),
        },
        ack
      );
      saved();
      return mine ? 'Owner cleared.' : 'Assigned to you.';
    });
  }

  function submit(e: FormEvent<HTMLFormElement>): void {
    const node = e.currentTarget;
    const fields = form(e);
    const reason = field(fields, 'reason');
    if (pending) {
      const checkResult = validateRiskExceptionInput({
        severity: item.severity,
        daysRaw: field(fields, 'days'),
        reasonRaw: reason,
        compensatingControlsRaw: field(fields, 'compensating_controls'),
      });
      if (!checkResult.ok) {
        if (checkResult.field === 'days') {
          setDaysProblem(checkResult.message);
          node.querySelector<HTMLElement>('input[name="days"]')?.focus();
        } else if (checkResult.field === 'compensating_controls') {
          setControlsProblem(checkResult.message);
          node.querySelector<HTMLElement>('textarea[name="compensating_controls"]')?.focus();
        } else {
          setProblem(checkResult.message);
          node.querySelector<HTMLElement>('textarea[name="reason"]')?.focus();
        }
        return;
      }
      const selectedRiskOwner = field(fields, 'risk_owner_account_id') || undefined;
      const direct = willAcceptDirectly;
      write.run(async () => {
        if (direct) {
          await api.call(
            'workflow.exceptions_accept',
            {
              finding_id: item.id,
              days: checkResult.days,
              reason: checkResult.reason,
              ...(checkResult.compensatingControls
                ? { compensating_controls: checkResult.compensatingControls }
                : {}),
              ...(selectedRiskOwner ? { risk_owner_account_id: selectedRiskOwner } : {}),
              expected_severity: item.severity,
            },
            ack
          );
        } else {
          await api.call(
            'workflow.exceptions_request',
            {
              finding_id: item.id,
              days: checkResult.days,
              reason: checkResult.reason,
              ...(checkResult.compensatingControls
                ? { compensating_controls: checkResult.compensatingControls }
                : {}),
              ...(selectedRiskOwner ? { risk_owner_account_id: selectedRiskOwner } : {}),
            },
            ack
          );
        }
        setStatus('');
        setSubmitAsPending(false);
        node.reset();
        saved();
        return direct
          ? 'Risk exception approved and recorded.'
          : 'Risk exception request sent for review.';
      });
      return;
    }
    if (!reason || !status) {
      setProblem('Choose a status and enter a reason.');
      e.currentTarget.querySelector<HTMLElement>('textarea[name="reason"]')?.focus();
      return;
    }
    write.run(async () => {
      await api.call(
        'findings.triage',
        { id: item.id, status, reason, expected_severity: item.severity },
        ack
      );
      setStatus('');
      node.reset();
      saved();
      return 'Status saved.';
    });
  }

  function submitDecision(e: FormEvent<HTMLFormElement>): void {
    const noteText = field(form(e), 'note');
    if (!decisionModal || !activeException) return;
    if (!noteText) {
      setDialogProblem('Enter a decision note.');
      e.currentTarget.querySelector('textarea')?.focus();
      return;
    }
    const mode = decisionModal;
    exceptionAction.run(async () => {
      await api.call(
        'workflow.exceptions_decide',
        { id: activeException.id, decision: mode, note: noteText },
        ack
      );
      setDecisionModal(null);
      saved();
      return mode === 'approve' ? 'Exception approved.' : 'Exception declined.';
    });
  }

  function submitRevoke(e: FormEvent<HTMLFormElement>): void {
    const noteText = field(form(e), 'note');
    if (!activeException) return;
    if (!noteText) {
      setDialogProblem('Enter a revocation reason.');
      e.currentTarget.querySelector('textarea')?.focus();
      return;
    }
    exceptionAction.run(async () => {
      await api.call('workflow.exceptions_revoke', { id: activeException.id, note: noteText }, ack);
      setRevokeModal(false);
      saved();
      return 'Risk exception revoked. Finding returned to active queue.';
    });
  }

  function submitRenew(e: FormEvent<HTMLFormElement>): void {
    const node = e.currentTarget;
    const fields = form(e);
    if (!activeException) return;
    const checkResult = validateRiskExceptionInput({
      severity: item.severity,
      daysRaw: field(fields, 'days'),
      reasonRaw: field(fields, 'reason'),
      compensatingControlsRaw: field(fields, 'compensating_controls'),
    });
    if (!checkResult.ok) {
      if (checkResult.field === 'days') {
        setRenewDaysProblem(checkResult.message);
        node.querySelector<HTMLElement>('input[name="days"]')?.focus();
      } else if (checkResult.field === 'compensating_controls') {
        setRenewControlsProblem(checkResult.message);
        node.querySelector<HTMLElement>('textarea[name="compensating_controls"]')?.focus();
      } else {
        setDialogProblem(checkResult.message);
        node.querySelector<HTMLElement>('textarea[name="reason"]')?.focus();
      }
      return;
    }
    const selectedRiskOwner = field(fields, 'risk_owner_account_id') || undefined;
    const immediate = canDirectAccept && renewApproveNow;
    exceptionAction.run(async () => {
      await api.call(
        'workflow.exceptions_renew',
        {
          id: activeException.id,
          days: checkResult.days,
          reason: checkResult.reason,
          ...(checkResult.compensatingControls
            ? { compensating_controls: checkResult.compensatingControls }
            : {}),
          ...(selectedRiskOwner ? { risk_owner_account_id: selectedRiskOwner } : {}),
          ...(immediate ? { approve_immediately: true } : {}),
        },
        ack
      );
      setRenewModal(false);
      setRenewApproveNow(false);
      saved();
      return immediate
        ? 'Risk exception renewed and approved.'
        : 'Risk exception renewal submitted for review.';
    });
  }

  return (
    <aside className={card + ' finding-review self-start text-sm'}>
      <h2 className="font-semibold">Owner</h2>
      <div className={bar + ' justify-between'}>
        <span>
          {item.owner_inactive
            ? inactiveOwnerLabel
            : mine
              ? 'You'
              : item.owner_account_id
                ? 'Account ' + shortId(item.owner_account_id)
                : 'Unassigned'}
        </span>
        <Button
          disabled={write.busy || assignment.error === 'conflict'}
          busy={assignment.busy}
          busyLabel="Saving..."
          onClick={assign}
        >
          {mine ? 'Clear owner' : 'Assign to me'}
        </Button>
      </div>
      {assignment.error === 'conflict' ? (
        <OwnerConflict
          refresh={() => {
            assignment.reset();
            saved();
          }}
        />
      ) : (
        assignment.feedback
      )}
      {activeException?.state === 'pending' ? (
        <section
          aria-label="Pending risk exception"
          className={column + ' ph-no-capture border-t border-line pt-4'}
        >
          <div className={bar + ' justify-between'}>
            <h2 className="font-semibold">Pending risk exception</h2>
            <StatusPill tone="warn">Pending review</StatusPill>
          </div>
          <p className={hint}>
            <Text value={activeException.requester_name} /> requested {activeException.days}{' '}
            {activeException.days === 1 ? 'day' : 'days'} on{' '}
            {formatTime(activeException.requested_at)}. Review by{' '}
            {formatTime(activeException.decision_by)}.
          </p>
          {activeException.risk_owner_name ? (
            <p className="text-xs text-muted">
              Risk owner:{' '}
              <strong className="text-ink">
                <Text value={activeException.risk_owner_name} />
              </strong>
            </p>
          ) : null}
          <div className="space-y-1">
            <p className="text-xs font-medium text-muted">Business justification</p>
            <p className="whitespace-pre-wrap">
              <Text value={activeException.reason} />
            </p>
          </div>
          {activeException.compensating_controls ? (
            <div className="space-y-1 rounded-[var(--radius-control)] border border-line bg-sunken p-2.5">
              <p className="text-xs font-medium text-muted">Compensating controls</p>
              <p className="whitespace-pre-wrap">
                <Text value={activeException.compensating_controls} />
              </p>
            </div>
          ) : null}
          {activeException.can_decline ? (
            <div className={bar}>
              {activeException.can_approve ? (
                <Button
                  variant="primary"
                  onClick={() => {
                    setDialogProblem('');
                    exceptionAction.reset();
                    setDecisionModal('approve');
                  }}
                >
                  Approve
                </Button>
              ) : (
                <span className={hint}>A different administrator must approve this request.</span>
              )}
              <Button
                onClick={() => {
                  setDialogProblem('');
                  exceptionAction.reset();
                  setDecisionModal('decline');
                }}
              >
                Decline
              </Button>
            </div>
          ) : null}
          <div className={bar}>
            <Button
              variant="quiet"
              onClick={() =>
                navigate('/work', { state: { view: 'exceptions', finding_id: item.id } })
              }
            >
              View in risk register
            </Button>
          </div>
        </section>
      ) : null}
      {item.status === 'accepted_risk' || activeException?.state === 'approved' ? (
        <section
          aria-label="Active accepted risk"
          className={column + ' ph-no-capture border-t border-line pt-4'}
        >
          <div className={bar + ' justify-between'}>
            <h2 className="font-semibold">Active accepted risk</h2>
            <StatusPill
              tone={exceptionStateTone('approved', activeException?.days_remaining ?? null)}
            >
              {activeException?.expiring_soon && activeException.days_remaining !== null
                ? `Expiring soon (${activeException.days_remaining}d)`
                : activeException?.days_remaining !== null &&
                    activeException?.days_remaining !== undefined
                  ? `${activeException.days_remaining}d remaining`
                  : 'Accepted risk'}
            </StatusPill>
          </div>
          <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-xs">
            {activeException?.risk_owner_name ? (
              <>
                <dt className="text-muted">Risk owner</dt>
                <dd className="text-ink">
                  <Text value={activeException.risk_owner_name} />
                </dd>
              </>
            ) : null}
            {activeException?.reviewer_name ? (
              <>
                <dt className="text-muted">Approved by</dt>
                <dd className="text-ink">
                  <Text value={activeException.reviewer_name} />
                  {activeException.decided_at
                    ? ` on ${formatTime(activeException.decided_at)}`
                    : ''}
                </dd>
              </>
            ) : null}
            {activeException?.expires_at || item.expires_at ? (
              <>
                <dt className="text-muted">Expires</dt>
                <dd className="text-ink">
                  <time dateTime={activeException?.expires_at ?? item.expires_at ?? undefined}>
                    {formatTime(activeException?.expires_at ?? item.expires_at)}
                  </time>
                </dd>
              </>
            ) : null}
            {activeException?.renewed_from_id ? (
              <>
                <dt className="text-muted">Lineage</dt>
                <dd className="text-ink">
                  Renewed from <code>{shortId(activeException.renewed_from_id)}</code>
                </dd>
              </>
            ) : null}
          </dl>
          {activeException?.compensating_controls ? (
            <div className="space-y-1 rounded-[var(--radius-control)] border border-line bg-sunken p-2.5">
              <p className="text-xs font-medium text-muted">Compensating controls</p>
              <p className="whitespace-pre-wrap">
                <Text value={activeException.compensating_controls} />
              </p>
            </div>
          ) : null}
          {item.status === 'accepted_risk' ? (
            <ExceptionDriftBadge key={`drift-${item.id}`} findingId={item.id} />
          ) : null}
          <div className={bar}>
            {activeException?.can_revoke ? (
              <Button
                variant="danger"
                onClick={() => {
                  setDialogProblem('');
                  exceptionAction.reset();
                  setRevokeModal(true);
                }}
              >
                Revoke early
              </Button>
            ) : null}
            {activeException ? (
              <Button
                onClick={() => {
                  setDialogProblem('');
                  setRenewControlsProblem('');
                  setRenewDaysProblem('');
                  setRenewApproveNow(canDirectAccept);
                  exceptionAction.reset();
                  setRenewModal(true);
                }}
              >
                Renew
              </Button>
            ) : null}
            <Button
              variant="quiet"
              onClick={() =>
                navigate('/work', { state: { view: 'exceptions', finding_id: item.id } })
              }
            >
              Risk register
            </Button>
          </div>
        </section>
      ) : null}
      {!decisionModal && !revokeModal && !renewModal ? exceptionAction.feedback : null}
      <form
        onSubmit={submit}
        className={column + ' border-t border-line pt-4'}
        onChange={() => {
          write.reset();
          setProblem('');
          setControlsProblem('');
          setDaysProblem('');
        }}
      >
        <h2 className="font-semibold">Triage</h2>
        {item.status === 'false_positive' && item.false_positive_severity !== item.severity ? (
          <p role="status" className={hint}>
            Release checks need a new review at {label(item.severity)}. Check the evidence before
            saving a decision.
          </p>
        ) : null}
        <fieldset className={column} disabled={write.busy || assignment.busy}>
          <Field label="New status" htmlFor="new-status">
            <select
              id="new-status"
              className={INPUT}
              value={status}
              required
              onChange={(e) => {
                setStatus(e.target.value);
                setSubmitAsPending(false);
                setProblem('');
                setControlsProblem('');
                setDaysProblem('');
              }}
            >
              <option value="">Select a status</option>
              {decisions.map((v) => (
                <option key={v} value={v}>
                  {label(v)}
                </option>
              ))}
              {eligible ? (
                <option value="request">
                  {exceptionOptionLabel({ role: account.role, requireReview })}
                </option>
              ) : null}
            </select>
          </Field>
          {pending ? (
            <div
              className={
                column + ' rounded-[var(--radius-control)] border border-line bg-sunken p-3'
              }
            >
              <Days
                key={`${item.id}-${item.severity}`}
                title="Duration (days)"
                name="days"
                initial={defaultDays}
                max={maxDays}
                required
              />
              {daysProblem ? (
                <p className="text-sm text-danger" role="alert">
                  {daysProblem}
                </p>
              ) : null}
              <p className={hint}>{exceptionDurationHint(item.severity)}</p>
              <TextArea
                title={
                  controlsRequired
                    ? 'Compensating controls (required for critical)'
                    : 'Compensating controls (recommended)'
                }
                name="compensating_controls"
                required={controlsRequired}
                problem={controlsProblem}
                placeholder="Document WAF rules, network segmentation, feature flags, or monitoring controls reducing exposure."
              />
              {ownerOptions.length > 0 ? (
                <Field label="Risk owner" htmlFor="risk-owner-select">
                  <select
                    id="risk-owner-select"
                    name="risk_owner_account_id"
                    className={INPUT}
                    defaultValue={account.id}
                  >
                    {ownerOptions.map((owner) => (
                      <option key={owner.id} value={owner.id}>
                        {owner.name.text}
                        {owner.id === account.id ? ' (You)' : ''}
                      </option>
                    ))}
                  </select>
                </Field>
              ) : (
                <p className={hint}>
                  Risk owner: <strong className="text-ink">{account.display_name}</strong> (defaults
                  to you)
                </p>
              )}
              {canDirectAccept ? (
                <label className="flex min-h-9 cursor-pointer items-center gap-2 text-xs text-muted">
                  <input
                    type="checkbox"
                    checked={submitAsPending}
                    onChange={(e) => setSubmitAsPending(e.target.checked)}
                  />
                  Submit as pending for review instead of accepting immediately
                </label>
              ) : (
                <p className={hint}>
                  {requireReview
                    ? 'Two-person review is enabled. Another administrator must approve this request before the finding leaves the active queue.'
                    : 'A signed-in administrator must approve this request. The finding remains active until approved.'}
                </p>
              )}
            </div>
          ) : null}
          <TextArea
            problem={problem}
            title={pending ? 'Business justification' : 'Reason'}
            name="reason"
            placeholder={
              pending
                ? 'Explain why remediation is deferred, business impact, and planned remediation timeline.'
                : undefined
            }
          />
        </fieldset>
        <Button
          type="submit"
          className="self-start"
          variant="primary"
          busy={write.busy}
          disabled={!status || assignment.busy || write.error === 'conflict'}
          busyLabel="Saving..."
        >
          {pending
            ? willAcceptDirectly
              ? 'Accept risk (formal exception)'
              : 'Request risk exception'
            : 'Save status'}
        </Button>
      </form>
      {write.error === 'conflict' && !pending ? (
        <div className={column}>
          <p role="alert" className="text-danger">
            The severity changed. Refresh the finding and review your decision.
          </p>
          <Button
            onClick={() => {
              write.reset();
              setStatus('');
              saved();
            }}
          >
            Refresh finding
          </Button>
        </div>
      ) : (
        write.feedback
      )}
      {!activeException && item.request_state ? (
        <div className={bar}>
          <span>Exception {item.request_state}</span>
          <Button
            variant="quiet"
            onClick={() =>
              navigate('/work', { state: { view: 'exceptions', finding_id: item.id } })
            }
          >
            View requests
          </Button>
        </div>
      ) : null}
      <Dialog
        open={decisionModal !== null && activeException !== null}
        title={decisionModal === 'approve' ? 'Approve risk exception' : 'Decline risk exception'}
        onClose={() => {
          if (!exceptionAction.busy) setDecisionModal(null);
        }}
      >
        {decisionModal && activeException ? (
          <form
            onSubmit={submitDecision}
            className={column + ' ph-no-capture text-sm [overflow-wrap:anywhere]'}
            onChange={() => {
              setDialogProblem('');
              exceptionAction.reset();
            }}
          >
            <p className="font-medium">
              <Text value={item.title} />
            </p>
            <p className={hint}>
              {decisionModal === 'approve'
                ? `This finding will be recorded as accepted risk for ${activeException.days} ${activeException.days === 1 ? 'day' : 'days'} and will automatically reopen on expiry.`
                : 'The finding will remain in the active queue.'}
            </p>
            <fieldset disabled={exceptionAction.busy}>
              <TextArea problem={dialogProblem} name="note" title="Decision note" />
            </fieldset>
            {exceptionAction.feedback}
            <div className={bar + ' justify-end'}>
              <Button onClick={() => setDecisionModal(null)} disabled={exceptionAction.busy}>
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                busy={exceptionAction.busy}
                busyLabel="Saving..."
              >
                Confirm {decisionModal === 'approve' ? 'approval' : 'decline'}
              </Button>
            </div>
          </form>
        ) : null}
      </Dialog>
      <Dialog
        open={revokeModal && activeException !== null}
        title="Revoke risk exception early"
        onClose={() => {
          if (!exceptionAction.busy) setRevokeModal(false);
        }}
      >
        {revokeModal && activeException ? (
          <form
            onSubmit={submitRevoke}
            className={column + ' ph-no-capture text-sm [overflow-wrap:anywhere]'}
            onChange={() => {
              setDialogProblem('');
              exceptionAction.reset();
            }}
          >
            <p className="font-medium">
              <Text value={item.title} />
            </p>
            <p className={hint}>
              Revoking this exception immediately returns the finding to its prior active status and
              records a permanent revocation audit trail.
            </p>
            <fieldset disabled={exceptionAction.busy}>
              <TextArea
                problem={dialogProblem}
                name="note"
                title="Revocation note"
                placeholder="Explain why this accepted risk is being revoked early."
              />
            </fieldset>
            {exceptionAction.feedback}
            <div className={bar + ' justify-end'}>
              <Button onClick={() => setRevokeModal(false)} disabled={exceptionAction.busy}>
                Cancel
              </Button>
              <Button
                type="submit"
                variant="danger"
                busy={exceptionAction.busy}
                busyLabel="Revoking..."
              >
                Confirm revocation
              </Button>
            </div>
          </form>
        ) : null}
      </Dialog>
      <Dialog
        open={renewModal && activeException !== null}
        title="Renew risk exception"
        onClose={() => {
          if (!exceptionAction.busy) setRenewModal(false);
        }}
      >
        {renewModal && activeException ? (
          <form
            onSubmit={submitRenew}
            className={column + ' ph-no-capture text-sm [overflow-wrap:anywhere]'}
            onChange={() => {
              setDialogProblem('');
              setRenewControlsProblem('');
              setRenewDaysProblem('');
              exceptionAction.reset();
            }}
          >
            <p className="font-medium">
              <Text value={item.title} />
            </p>
            <p className={hint}>
              Creates a linked renewal record referencing exception{' '}
              <code>{shortId(activeException.id)}</code>. {exceptionDurationHint(item.severity)}
            </p>
            <fieldset className={column} disabled={exceptionAction.busy}>
              <Days
                title="Renewal duration (days)"
                name="days"
                initial={Math.min(activeException.days, maxDays)}
                max={maxDays}
                required
              />
              {renewDaysProblem ? (
                <p className="text-sm text-danger" role="alert">
                  {renewDaysProblem}
                </p>
              ) : null}
              <TextArea
                problem={dialogProblem}
                name="reason"
                title="Fresh business justification"
                placeholder="Document updated justification and new remediation target date."
              />
              <TextArea
                problem={renewControlsProblem}
                name="compensating_controls"
                title={
                  controlsRequired
                    ? 'Compensating controls (required for critical)'
                    : 'Compensating controls (recommended)'
                }
                required={controlsRequired}
                defaultValue={activeException.compensating_controls?.text ?? ''}
              />
              {ownerOptions.length > 0 ? (
                <Field label="Risk owner" htmlFor="renew-risk-owner-finding">
                  <select
                    id="renew-risk-owner-finding"
                    name="risk_owner_account_id"
                    className={INPUT}
                    defaultValue={activeException.risk_owner_account_id ?? account.id}
                  >
                    {ownerOptions.map((owner) => (
                      <option key={owner.id} value={owner.id}>
                        {owner.name.text}
                      </option>
                    ))}
                  </select>
                </Field>
              ) : null}
              {canDirectAccept ? (
                <label className="flex min-h-9 cursor-pointer items-center gap-2 text-xs text-muted">
                  <input
                    type="checkbox"
                    checked={renewApproveNow}
                    onChange={(e) => setRenewApproveNow(e.target.checked)}
                  />
                  Approve renewal immediately under single-admin policy
                </label>
              ) : (
                <p className={hint}>
                  Submitting a renewal supersedes the active exception and requires administrator
                  approval.
                </p>
              )}
            </fieldset>
            {exceptionAction.feedback}
            <div className={bar + ' justify-end'}>
              <Button onClick={() => setRenewModal(false)} disabled={exceptionAction.busy}>
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                busy={exceptionAction.busy}
                busyLabel="Saving..."
              >
                {canDirectAccept && renewApproveNow ? 'Renew and approve' : 'Submit renewal'}
              </Button>
            </div>
          </form>
        ) : null}
      </Dialog>
    </aside>
  );
}

function RemediationBriefCard({ item }: { item: Item }): ReactNode {
  const { api } = useApp();
  const headingId = useId();
  const loaded = useLoad(
    () =>
      api.call(
        'findings.remediation_brief_get',
        { finding_id: item.id },
        remediationBriefGetSchema
      ),
    item.id
  );
  const [drafting, setDrafting] = useState(false);
  const [generated, setGenerated] = useState<{
    brief: RemediationBriefView | null;
    cached: boolean;
    stale: boolean;
  } | null>(null);
  const [refusal, setRefusal] = useState<string | null>(null);
  const [draftError, setDraftError] = useState<string | null>(null);
  const [copyMessage, setCopyMessage] = useState<string | null>(null);
  const [copyFailed, setCopyFailed] = useState(false);

  const brief = generated !== null ? generated.brief : (loaded.data?.brief ?? null);
  const stale = generated !== null ? generated.stale : (loaded.data?.stale ?? false);
  const fromCache = generated !== null ? generated.cached : brief !== null;

  function draftBrief(): void {
    if (drafting) return;
    setDrafting(true);
    setRefusal(null);
    setDraftError(null);
    setCopyMessage(null);
    setCopyFailed(false);
    void api
      .call('findings.remediation_brief', { finding_id: item.id }, remediationBriefRunSchema)
      .then(
        (result) => {
          if (result.status === 'ok') {
            setGenerated({ brief: result.brief, cached: result.cached, stale: result.stale });
          } else {
            if (result.brief !== null) {
              setGenerated({ brief: result.brief, cached: true, stale: result.stale });
            }
            setRefusal(refusalBannerCopy(result.refusal_reason, result.refusal_message));
          }
        },
        (error: unknown) => {
          setDraftError(errorCodeOf(error));
        }
      )
      .finally(() => setDrafting(false));
  }

  function copyChecklist(): void {
    if (!brief) return;
    setCopyMessage(null);
    setCopyFailed(false);
    const markdown = formatPrChecklistMarkdown(brief.body, item.rule_id);
    if (!navigator.clipboard?.writeText) {
      setCopyFailed(true);
      setCopyMessage('Clipboard access is unavailable in this browser.');
      return;
    }
    void navigator.clipboard.writeText(markdown).then(
      () => {
        setCopyFailed(false);
        setCopyMessage('PR checklist copied as Markdown.');
      },
      () => {
        setCopyFailed(true);
        setCopyMessage('Could not copy to clipboard. Check browser permissions.');
      }
    );
  }

  return (
    <section
      aria-labelledby={headingId}
      className={card + ' finding-brief ph-no-capture col-start-1 text-sm'}
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <h2 id={headingId} className="font-semibold">
            Advisory remediation brief
          </h2>
          <StatusPill tone="neutral">Advisory only</StatusPill>
          {brief ? (
            <StatusPill tone={fromCache ? 'go' : 'signal'}>
              {fromCache ? 'Cached ($0)' : 'Fresh draft'}
            </StatusPill>
          ) : null}
          {brief && stale ? <StatusPill tone="warn">Evidence changed</StatusPill> : null}
          {brief?.model_used ? <StatusPill tone="neutral">{brief.model_used}</StatusPill> : null}
          {brief && brief.cost_micros !== null ? (
            <StatusPill tone="neutral">{formatMicros(brief.cost_micros)}</StatusPill>
          ) : null}
        </div>
        <div className={bar}>
          {brief ? (
            <Button onClick={copyChecklist} disabled={drafting}>
              <Copy aria-hidden="true" size={15} />
              Copy PR checklist
            </Button>
          ) : null}
          {!brief || stale ? (
            <Button
              variant="primary"
              onClick={draftBrief}
              busy={drafting}
              disabled={drafting || loaded.loading}
              busyLabel="Drafting..."
            >
              <Sparkle aria-hidden="true" size={15} />
              Draft fix brief
            </Button>
          ) : null}
        </div>
      </div>

      <p className={hint}>
        Read-only advisory guidance for engineering review. Drafting never modifies repositories,
        opens pull requests, or changes finding status.
      </p>

      {loaded.loading ? (
        <p className={hint} role="status">
          Checking cached remediation brief...
        </p>
      ) : null}

      {drafting ? (
        <p className={bar + ' text-sm text-muted'} role="status">
          <span
            aria-hidden="true"
            className="inline-block size-2 shrink-0 rounded-full bg-[var(--signal)]"
          />
          <span>Drafting advisory remediation brief through the capped ZDR model profile...</span>
        </p>
      ) : null}

      {loaded.error ? <ErrorLine error={loaded.error} retry={loaded.reload} /> : null}
      {draftError ? <ErrorLine error={draftError} retry={draftBrief} /> : null}

      {refusal ? (
        <div
          role="alert"
          className="rounded-[var(--radius-control)] border border-danger/40 bg-sunken p-3 text-sm text-danger"
        >
          {refusal}
        </div>
      ) : null}

      {copyMessage ? (
        <p
          role={copyFailed ? 'alert' : 'status'}
          className={copyFailed ? 'text-danger' : 'text-success'}
        >
          {copyMessage}
        </p>
      ) : null}

      {brief ? (
        <div className={column + ' ph-no-capture border-t border-line pt-3'}>
          <p className="text-xs text-muted">
            Drafted <time dateTime={brief.created_at}>{formatTime(brief.created_at)}</time>
            {brief.tokens_in !== null && brief.tokens_out !== null
              ? ` | ${brief.tokens_in} in / ${brief.tokens_out} out tokens`
              : ''}
            {stale
              ? ' | Finding evidence changed after this draft; click Draft fix brief to refresh.'
              : ''}
          </p>

          <div className="max-w-prose space-y-1">
            <h3 className="font-medium">Root cause</h3>
            <p className="whitespace-pre-wrap">
              <Text value={brief.body.root_cause} />
            </p>
          </div>

          <div className="max-w-prose space-y-1">
            <h3 className="font-medium">Impact</h3>
            <p className="whitespace-pre-wrap">
              <Text value={brief.body.impact} />
            </p>
          </div>

          <div className="max-w-prose space-y-1">
            <h3 className="font-medium">Fix steps</h3>
            <ol className="list-decimal space-y-1 pl-5">
              {brief.body.fix_steps.map((step, index) => (
                <li key={index}>
                  <Text value={step} />
                </li>
              ))}
            </ol>
          </div>

          <div className="space-y-1">
            <h3 className="font-medium">Suggested diff guidance</h3>
            <pre className="max-h-72 overflow-x-auto overflow-y-auto rounded bg-sunken p-3 font-mono text-xs whitespace-pre-wrap">
              <Text value={brief.body.suggested_diff_guidance} />
            </pre>
          </div>

          {brief.body.verification_commands.length > 0 ? (
            <div className="space-y-1">
              <h3 className="font-medium">Verification commands</h3>
              <ul className="space-y-1">
                {brief.body.verification_commands.map((cmd, index) => (
                  <li key={index}>
                    <code className="block rounded bg-sunken px-2.5 py-1.5 font-mono text-xs [overflow-wrap:anywhere]">
                      <Text value={cmd} />
                    </code>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          <div className="max-w-prose space-y-1">
            <h3 className="font-medium">PR checklist</h3>
            <ul className="list-disc space-y-1 pl-5">
              {brief.body.pr_checklist.map((entry, index) => (
                <li key={index}>
                  <Text value={entry} />
                </li>
              ))}
            </ul>
          </div>

          {brief.body.caveats.length > 0 ? (
            <div className="max-w-prose space-y-1">
              <h3 className="font-medium">Caveats</h3>
              <ul className="list-disc space-y-1 pl-5 text-muted">
                {brief.body.caveats.map((caveat, index) => (
                  <li key={index}>
                    <Text value={caveat} />
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : !loaded.loading && !loaded.error ? (
        <p className={hint}>
          No cached brief for this finding yet. Click Draft fix brief to generate a read-only
          remediation plan cached by evidence hash.
        </p>
      ) : null}
    </section>
  );
}

type Verification = z.output<typeof verificationSchema>;

function repoStateDisplay(state: Verification['repository_state']): { label: string; tone: Tone } {
  switch (state) {
    case 'open_on_production':
      return { label: 'Open on production branch', tone: 'stop' };
    case 'awaiting_promotion':
      return { label: 'Awaiting promotion', tone: 'warn' };
    case 'clean_all_watched':
      return { label: 'Clean across watched branches', tone: 'go' };
    case 'stale_or_partial_coverage':
      return { label: 'Stale or partial coverage', tone: 'warn' };
    case 'unwatched':
      return { label: 'Repository unwatched', tone: 'neutral' };
  }
}

function shortCommit(sha: string | null): string {
  if (!sha) return 'Not recorded';
  return sha.length > 12 ? sha.slice(0, 12) : sha;
}

function VerificationPanel({
  item,
  verification,
  onRechecked,
}: {
  item: Item;
  verification: Verification;
  onRechecked: () => void;
}): ReactNode {
  const { api, account } = useApp();
  const headingId = useId();
  const branchSelectId = useId();
  const [selectedBranch, setSelectedBranch] = useState('');
  const [rechecking, setRechecking] = useState(false);
  const [recheckError, setRecheckError] = useState<string | null>(null);
  const [recheckResult, setRecheckResult] = useState<RecheckResult | null>(null);

  const repoPill = repoStateDisplay(verification.repository_state);
  const deployPill = deploymentPill(verification.deployed_state.deployment_status);
  const canRecheck =
    account.role === 'admin' &&
    verification.closure_mode === 'auto_all_watched_branches' &&
    verification.repository_state !== 'unwatched';

  function triggerRecheck(): void {
    if (rechecking) return;
    setRechecking(true);
    setRecheckError(null);
    void api
      .call(
        'findings.recheck',
        {
          finding_id: item.id,
          ...(selectedBranch ? { branch: selectedBranch } : {}),
        },
        recheckResponseSchema
      )
      .then(
        (res) => {
          setRecheckResult(res);
          onRechecked();
        },
        (err: unknown) => {
          setRecheckError(errorCodeOf(err));
        }
      )
      .finally(() => setRechecking(false));
  }

  return (
    <section
      aria-labelledby={headingId}
      className={card + ' finding-verification ph-no-capture col-start-1 text-sm'}
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <h2 id={headingId} className="font-semibold">
            Verification &amp; remediation status
          </h2>
          <StatusPill tone={repoPill.tone}>{repoPill.label}</StatusPill>
          <StatusPill
            tone={verification.closure_mode === 'auto_all_watched_branches' ? 'signal' : 'neutral'}
          >
            {verification.closure_mode === 'auto_all_watched_branches'
              ? 'Auto-verifies across watched branches'
              : 'Manual review only'}
          </StatusPill>
        </div>
        {canRecheck ? (
          <div className={bar}>
            {verification.watched_branches.length > 1 ? (
              <label className="sr-only" htmlFor={branchSelectId}>
                Branch scope for recheck
              </label>
            ) : null}
            {verification.watched_branches.length > 1 ? (
              <select
                id={branchSelectId}
                className={INPUT}
                aria-label="Branch scope for recheck"
                value={selectedBranch}
                disabled={rechecking}
                onChange={(e) => setSelectedBranch(e.target.value)}
              >
                <option value="">All watched branches</option>
                {verification.watched_branches.map((branch) => (
                  <option key={branch} value={branch}>
                    {branch}
                  </option>
                ))}
              </select>
            ) : null}
            <Button
              variant="primary"
              busy={rechecking}
              busyLabel="Queuing..."
              onClick={triggerRecheck}
            >
              <ArrowClockwise aria-hidden="true" size={15} />
              Recheck now
            </Button>
          </div>
        ) : null}
      </div>

      {verification.fresh_review_required ? (
        <div
          role="status"
          className="rounded-[var(--radius-control)] border border-warn/50 bg-sunken p-3 text-sm"
        >
          <p className="font-semibold text-warn">Fresh review required</p>
          <p className="mt-1">
            {verification.fresh_review_reason ??
              'This false-positive finding changed scope, severity, or evidence on re-observation. Re-verify the evidence before keeping it suppressed.'}
          </p>
        </div>
      ) : null}

      {recheckError ? <ErrorLine error={recheckError} retry={triggerRecheck} /> : null}

      {recheckResult ? (
        <div
          role="status"
          className="rounded-[var(--radius-control)] border border-line-strong bg-sunken p-3 text-sm"
        >
          {recheckResult.queued_jobs.length > 0 ? (
            <>
              <p className="font-medium">
                Queued {recheckResult.queued_jobs.length}{' '}
                {recheckResult.queued_jobs.length === 1
                  ? 'verification scan'
                  : 'verification scans'}
                .
              </p>
              <ul className="mt-2 space-y-1 text-xs">
                {recheckResult.queued_jobs.map((job) => (
                  <li key={job.id}>
                    <code>{job.kind}</code>
                    {job.repo ? ` on ${job.repo}` : ''}
                    {job.branch ? ` (${job.branch})` : ''} - {job.state}
                    {job.deduplicated ? ' (already queued)' : ''} - job{' '}
                    <code>{shortId(job.id)}</code>
                  </li>
                ))}
              </ul>
              <p className="mt-2">
                <Link to={recheckResult.progress_url} className={actionLink}>
                  Track progress in Scan jobs
                </Link>
              </p>
            </>
          ) : (
            <p>{recheckResult.manual_only_reason ?? 'Manual verification required.'}</p>
          )}
        </div>
      ) : null}

      <div className="grid gap-3 md:grid-cols-2">
        <div className="rounded-[var(--radius-control)] border border-line bg-sunken/40 p-3">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted">
            Repository scan state
          </h3>
          <p className="mt-1 font-medium">{repoPill.label}</p>
          <dl className="mt-2 space-y-1 text-xs">
            <div className="flex flex-wrap gap-1.5">
              <dt className="text-muted">Last observed commit:</dt>
              <dd>
                <code title={verification.last_observed_commit ?? undefined}>
                  {shortCommit(verification.last_observed_commit)}
                </code>
              </dd>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <dt className="text-muted">Watched branches:</dt>
              <dd>
                {verification.watched_branches.length > 0 ? (
                  verification.watched_branches.map((branch) => (
                    <code key={branch} className="mr-1 rounded bg-sunken px-1.5 py-0.5">
                      {branch}
                    </code>
                  ))
                ) : (
                  <span>None</span>
                )}
              </dd>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <dt className="text-muted">Observed on branches:</dt>
              <dd>
                {verification.seen_branches.length > 0 ? (
                  verification.seen_branches.map((branch) => (
                    <code key={branch} className="mr-1 rounded bg-sunken px-1.5 py-0.5">
                      {branch}
                    </code>
                  ))
                ) : (
                  <span>None currently observed</span>
                )}
              </dd>
            </div>
          </dl>
        </div>

        <div className="rounded-[var(--radius-control)] border border-line bg-sunken/40 p-3">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted">
            Deployed revision state
          </h3>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            {deployPill ? (
              <StatusPill tone={deployPill.tone}>{deployPill.label}</StatusPill>
            ) : (
              <span className="font-medium">
                {label(verification.deployed_state.deployment_status)}
              </span>
            )}
            {verification.deployed_state.matches_observed_commit === true ? (
              <span className="text-xs text-muted">Matches observed commit</span>
            ) : verification.deployed_state.matches_observed_commit === false ? (
              <span className="text-xs text-warn">Differs from observed commit</span>
            ) : null}
          </div>
          <p className="mt-2 text-xs text-muted">{verification.deployed_state.note}</p>
          <dl className="mt-2 space-y-1 text-xs">
            <div className="flex flex-wrap gap-1.5">
              <dt className="text-muted">Deployed revision:</dt>
              <dd>
                <code title={verification.deployed_state.deployed_revision ?? undefined}>
                  {shortCommit(verification.deployed_state.deployed_revision)}
                </code>
              </dd>
            </div>
            {verification.deployed_state.staging_revision ? (
              <div className="flex flex-wrap gap-1.5">
                <dt className="text-muted">Staging revision:</dt>
                <dd>
                  <code title={verification.deployed_state.staging_revision}>
                    {shortCommit(verification.deployed_state.staging_revision)}
                  </code>
                </dd>
              </div>
            ) : null}
          </dl>
        </div>
      </div>

      <dl className="grid gap-y-2 border-t border-line pt-3 text-sm sm:grid-cols-[180px_minmax(0,1fr)] sm:gap-x-4">
        <dt className="text-muted">Relevant engine</dt>
        <dd>
          <code>{verification.relevant_engine}</code>
        </dd>
        <dt className="text-muted">Last clean engine run</dt>
        <dd>
          {verification.last_successful_engine_run ? (
            <>
              <time dateTime={verification.last_successful_engine_run.finished_at}>
                {formatTime(verification.last_successful_engine_run.finished_at)}
              </time>{' '}
              ({verification.last_successful_engine_run.outcome}
              {verification.last_successful_engine_run.branch
                ? ` on ${verification.last_successful_engine_run.branch}`
                : ''}
              {verification.last_successful_engine_run.job_id
                ? `, job ${shortId(verification.last_successful_engine_run.job_id)}`
                : ''}
              )
            </>
          ) : (
            <span className="text-muted">No clean full-coverage run recorded yet.</span>
          )}
        </dd>
        <dt className="text-muted">Next scheduled check</dt>
        <dd>
          <span>{verification.next_scheduled_check.note}</span>
          {verification.next_scheduled_check.estimated_at ? (
            <span className="ml-1 text-muted">
              (next window{' '}
              <time dateTime={verification.next_scheduled_check.estimated_at}>
                {formatTime(verification.next_scheduled_check.estimated_at)}
              </time>
              )
            </span>
          ) : null}
        </dd>
        <dt className="text-muted">Closure policy</dt>
        <dd>{verification.closure_mode_reason}</dd>
        {verification.verified_absent_at ? (
          <>
            <dt className="text-muted">Verified absent</dt>
            <dd>
              <time dateTime={verification.verified_absent_at}>
                {formatTime(verification.verified_absent_at)}
              </time>
            </dd>
          </>
        ) : null}
        {verification.closure_evidence ? (
          <>
            <dt className="text-muted">Closure evidence</dt>
            <dd className="space-y-1 text-xs">
              <div>
                Engine <code>{verification.closure_evidence.engine}</code> verified clean across{' '}
                {verification.closure_evidence.branches_verified.length > 0
                  ? verification.closure_evidence.branches_verified.join(', ')
                  : 'target scope'}{' '}
                at{' '}
                <time dateTime={verification.closure_evidence.verified_at}>
                  {formatTime(verification.closure_evidence.verified_at)}
                </time>
                {verification.closure_evidence.job_id
                  ? ` (job ${shortId(verification.closure_evidence.job_id)})`
                  : ''}
                .
              </div>
              {Object.keys(verification.closure_evidence.commits).length > 0 ? (
                <div className="flex flex-wrap gap-2">
                  {Object.entries(verification.closure_evidence.commits).map(([branch, sha]) => (
                    <code key={branch} className="rounded bg-sunken px-1.5 py-0.5">
                      {branch}@{shortCommit(sha)}
                    </code>
                  ))}
                </div>
              ) : null}
            </dd>
          </>
        ) : null}
        <dt className="text-muted">SLA &amp; reopen policy</dt>
        <dd>
          {verification.reopened_at ? (
            <p className="mb-1 font-medium text-danger">
              Reopened on regression at{' '}
              <time dateTime={verification.reopened_at}>
                {formatTime(verification.reopened_at)}
              </time>
              .
            </p>
          ) : null}
          <p className="text-muted">{verification.sla_reopen_policy}</p>
        </dd>
      </dl>

      {verification.failed_or_skipped_coverage.length > 0 ? (
        <div className="border-t border-line pt-3">
          <h3 className="font-medium text-danger">
            Failed or skipped coverage ({verification.failed_or_skipped_coverage.length})
          </h3>
          <ul className="mt-2 space-y-2">
            {verification.failed_or_skipped_coverage.map((gap, index) => (
              <li
                key={`${gap.engine}-${gap.branch ?? 'all'}-${index}`}
                className="rounded-[var(--radius-control)] border border-danger/35 bg-sunken p-3 text-xs"
              >
                <div className={bar}>
                  <code>{gap.engine}</code>
                  {gap.branch ? (
                    <code className="rounded bg-surface px-1.5 py-0.5">{gap.branch}</code>
                  ) : null}
                  <StatusPill tone={gap.outcome === 'failed' ? 'stop' : 'warn'}>
                    {label(gap.outcome)}
                  </StatusPill>
                  {gap.finished_at ? (
                    <time className="text-muted" dateTime={gap.finished_at}>
                      {formatTime(gap.finished_at)}
                    </time>
                  ) : null}
                </div>
                <p className="mt-1 font-medium">{gap.reason}</p>
                <p className="mt-1 text-muted">Recovery: {gap.recovery_hint}</p>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="border-t border-line pt-3">
        <div className={bar + ' justify-between'}>
          <h3 className="font-medium">Shared remediation group</h3>
          <span className="text-xs text-muted">
            {verification.shared_remediation.matching_count}{' '}
            {verification.shared_remediation.matching_count === 1 ? 'path' : 'paths'} total (
            {verification.shared_remediation.active_count} active)
          </span>
        </div>
        <p className="mt-1 text-xs text-muted">
          {verification.shared_remediation.label} (group{' '}
          <code>{verification.shared_remediation.group_key}</code>)
        </p>
        <ul className="mt-2 space-y-1 text-xs">
          {verification.shared_remediation.paths.map((entry) => (
            <li
              key={entry.finding_id}
              className="flex flex-wrap items-center justify-between gap-2 rounded bg-sunken/60 px-2.5 py-1.5"
            >
              <div className={bar}>
                <Mark value={entry.severity} />
                <span>{label(entry.status)}</span>
                {entry.finding_id === item.id ? (
                  <code className="font-semibold">
                    <Text value={entry.path} /> (current)
                  </code>
                ) : (
                  <Link to={`/findings/${entry.finding_id}`} className={actionLink}>
                    <code>
                      <Text value={entry.path} />
                    </code>
                  </Link>
                )}
              </div>
              <code className="text-muted">ID {shortId(entry.finding_id)}</code>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
