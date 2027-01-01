// The security rundown: one ranked list of what to act on, read like a show rundown. Row 1 is
// what comes next. Every figure comes from rundown.list; the screen invents no text about a record.
import {
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
  type RefObject,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';
import {
  ArrowClockwise,
  ArrowSquareOut,
  CaretRight,
  FileArrowUp,
  Printer,
  UserPlus,
  X,
} from '@phosphor-icons/react';
import { flushSync } from 'react-dom';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { INSPECTOR_QUERY, useMedia } from '../media.js';
import { navigate } from '../navigation.js';
import {
  Button,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  PrintBriefingHeader,
  ScreenHeader,
  Text,
  printCurrentBriefing,
  useApp,
} from '../ui.js';
import { OwnerConflict, inactiveOwnerLabel } from './ticket-owner.js';
import { ErrorLine, ack, outside as word, useAction, useListState } from './workflow-ui.js';
import { PathChips, StatusPill, SteppedAttackPath } from './parity-ui.js';
import { applyInTurn, bulkMessage, reviewRecorded } from './rundown-bulk.js';
import './rundown.css';

const REPO_PATTERN = /^[A-Za-z0-9._:/@+#~=-]{1,295}$/;

const pathStepSchema = z.object({
  kind: z.string(),
  label: word,
  via: z.string().nullable(),
});

const dualClocksSchema = z.object({
  workflow_clock: z.object({
    window_days: z.int().nullable(),
    window_hours: z.int().nullable(),
    start_at: z.iso.datetime().nullable(),
    due_at: z.iso.datetime().nullable(),
    included: z.boolean(),
    inclusion_rule: z.string(),
    exclusion_reason: z.string().nullable(),
    overdue: z.boolean(),
  }),
  framework_sla_clock: z.object({
    framework: z.string(),
    remediate_within_hours: z.int(),
    retest_within_hours: z.int(),
    escalate_at_pct: z.int(),
    at_risk_after_hours: z.number(),
    start_at: z.iso.datetime().nullable(),
    due_at: z.iso.datetime().nullable(),
    retest_due_at: z.iso.datetime().nullable(),
    included: z.boolean(),
    inclusion_rule: z.string(),
    exclusion_reason: z.string().nullable(),
    breached: z.boolean(),
    at_risk: z.boolean(),
  }),
  earliest_applicable_due_at: z.iso.datetime().nullable(),
  governing_clock: z.enum(['framework_sla', 'workflow_due', 'equal', 'none']),
  policy_divergence_warning: z.boolean(),
  policy_divergence_explanation: z.string().nullable(),
  lifecycle_note: z.string().nullable(),
});

const clockPolicySchema = z.object({
  work_queue_deadline: z.object({
    source: z.literal('workflow_policy'),
    clock_start: z.literal('finding_first_seen_or_case_opened'),
    critical_days: z.int(),
    critical_hours: z.int(),
    high_days: z.int(),
    medium_days: z.int(),
    low_days: z.int(),
    governs: z.string(),
  }),
  framework_remediation_sla: z.object({
    source: z.literal('compliance_sla_rules'),
    clock_start: z.literal('findings.first_seen_at'),
    scope: z.string(),
    critical_hours: z.int(),
    high_hours: z.int(),
    medium_hours: z.int(),
    low_hours: z.int(),
    info_hours: z.int(),
    governs: z.string(),
  }),
  explanation: z.string(),
});

const policyDivergenceSchema = z.object({
  severity: z.string(),
  workflow_days: z.int().nullable(),
  workflow_hours: z.int().nullable(),
  sla_remediate_hours: z.int(),
  sla_retest_hours: z.int(),
  sla_escalate_at_pct: z.int(),
  sla_at_risk_hours: z.number(),
  diverges: z.boolean(),
  summary: z.string(),
});

const itemSchema = z.object({
  kind: z.enum(['finding', 'alert', 'case', 'chain']),
  id: z.guid(),
  rank: z.int(),
  segment: z.enum(['act_now', 'this_week', 'watching']),
  segment_reason: z.string().optional(),
  title: word,
  why: z.array(z.string()),
  severity: z.string(),
  status: z.string(),
  source: z.string().nullable(),
  repository: word.nullable(),
  workspace: word.nullable(),
  asset_key: word.nullable().optional(),
  repo: word.nullable().optional(),
  branch_or_pr: word.nullable().optional(),
  source_path: word.nullable().optional(),
  owner_account_id: z.guid().nullable(),
  owner_name: word.nullable(),
  owner_inactive: z.boolean(),
  mine: z.boolean(),
  due_at: z.iso.datetime().nullable(),
  overdue: z.boolean(),
  opened_at: z.iso.datetime(),
  dual_clocks: dualClocksSchema.optional(),
  path: z.array(pathStepSchema).nullable().default(null),
  chain_id: z.guid().nullable().default(null),
  exploited: z.boolean().default(false),
  exploit_available: z.boolean().default(false),
  exposed: z.boolean().default(false),
});
const pageSchema = z.object({
  items: z.array(itemSchema),
  next_cursor: z.string().nullable(),
  at: z.iso.datetime(),
  totals: z.object({
    open: z.int(),
    act_now: z.int(),
    this_week: z.int(),
    watching: z.int(),
    overdue: z.int(),
    unassigned: z.int(),
  }),
  coverage: z.object({ workspaces: z.int(), feeds: z.int(), feeds_fresh: z.int() }),
  can_triage: z.boolean().optional(),
  clock_policy: clockPolicySchema.optional(),
  policy_divergences: z.array(policyDivergenceSchema).optional(),
});
export type RundownItem = z.infer<typeof itemSchema>;
export type RundownPage = z.infer<typeof pageSchema>;
type Item = RundownItem;
type Page = RundownPage;

const ownerOptionSchema = z.object({
  id: z.guid(),
  name: word,
  role: z.string(),
});

/** What a finding's own record says about a review whose reply was lost. */
const reviewedSchema = z.object({
  status: z.string(),
  owner_account_id: z.guid().nullable(),
  comments: z.array(z.object({ body: word, created_at: z.iso.datetime() })),
});

const SEGMENTS = [
  ['act_now', 'Act now'],
  ['this_week', 'This week'],
  ['watching', 'Watching'],
] as const;

const BULK_STATUS_OPTIONS = [
  ['triaged', 'Mark triaged'],
  ['fixed', 'Mark fixed'],
  ['false_positive', 'Mark false positive'],
  ['open', 'Return to open'],
] as const;

const keyOf = (item: Item) => item.kind + ':' + item.id;
const num = (n: number) => n.toLocaleString();
const UTC = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  hour12: false,
  timeZone: 'UTC',
});

/** Formats an ISO timestamp as exact UTC YYYY-MM-DD so next-month deadlines are unmistakable. */
export function formatExactDueDate(iso: string | null | undefined): string | null {
  if (!iso || iso.length < 10) return null;
  return iso.slice(0, 10);
}

/** Determines whether write/triage controls (claim, bulk assign, bulk status) should be exposed. */
export function canShowRundownWriteControls(role: string, serverCanTriage?: boolean): boolean {
  if (role !== 'admin' && role !== 'member') return false;
  return serverCanTriage !== false;
}

/** Formats repo, branch/PR, workspace, and source path for distinguishable multi-workspace WHERE cells. */
export function formatRundownWhere(item: {
  kind: string;
  source: string | null;
  status: string;
  repo?: { text: string } | null | undefined;
  repository?: { text: string } | null | undefined;
  branch_or_pr?: { text: string } | null | undefined;
  workspace?: { text: string } | null | undefined;
  source_path?: { text: string } | null | undefined;
  asset_key?: { text: string } | null | undefined;
}): {
  primary: string;
  branchOrPr: string | null;
  location: string | null;
  fullText: string;
} {
  const repoText = item.repo?.text ?? item.repository?.text ?? null;
  const branchText = item.branch_or_pr?.text ?? null;
  const wsText = item.workspace?.text ?? null;
  const pathText = item.source_path?.text ?? null;
  const assetText = item.asset_key?.text ?? null;

  const primary = repoText ?? assetText ?? label(item.kind);
  const locParts: string[] = [];
  if (wsText && wsText !== '.') locParts.push(wsText);
  if (pathText) locParts.push(pathText);
  else if (wsText === '.') locParts.push('root');
  const location =
    locParts.length > 0
      ? locParts.join(' / ')
      : repoText
        ? label(item.source ?? item.status)
        : label(item.source ?? item.status);
  const fullParts = [primary, branchText, location].filter(Boolean);
  return {
    primary,
    branchOrPr: branchText,
    location,
    fullText: fullParts.join(' | '),
  };
}

/** Only a finding or a case can be owned. A suspended owner holds it until someone claims it. */
const unowned = (item: Item) =>
  (item.kind === 'finding' || item.kind === 'case') &&
  (item.owner_account_id === null || item.owner_inactive);
function ownerText(item: Item): ReactNode {
  if (item.kind === 'alert' || item.kind === 'chain') return null;
  if (item.owner_inactive) return inactiveOwnerLabel;
  if (item.mine) return 'You';
  return item.owner_name ? <Text value={item.owner_name} /> : 'Unassigned';
}
/** Where a record's own screen is, and what the link is called. */
function record(item: Item): {
  to: string;
  name: string;
  note: string;
  state?: Record<string, string>;
} {
  if (item.kind === 'finding')
    return {
      to: '/findings/' + item.id,
      name: 'Open finding',
      note: 'Triage, comments and exception requests are on the finding.',
    };
  if (item.kind === 'case')
    return {
      to: '/cases/' + item.id,
      name: 'Open case',
      note: 'Notes, the timeline and linked alerts are on the case.',
    };
  if (item.kind === 'chain')
    return {
      to: '/attack-paths',
      name: 'Open attack path',
      note: 'Steps, graph evidence and triage decisions are in Attack paths.',
      state: { chain: item.chain_id ?? item.id },
    };
  return {
    to: '/alerts',
    name: 'Open alerts',
    note: 'The alert, its events and any linked case are in Alerts.',
  };
}

/** The width of an element, kept current. Zero until it is first measured. */
function useWidth(target: RefObject<HTMLElement | null>): number {
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const element = target.current;
    if (!element) return;
    const watch = new ResizeObserver(() => setWidth(element.getBoundingClientRect().width));
    watch.observe(element);
    setWidth(element.getBoundingClientRect().width);
    return () => watch.disconnect();
  }, [target]);
  return width;
}

function Place({ item }: { item: Item }): ReactNode {
  const where = formatRundownWhere(item);
  return (
    <span title={where.fullText}>
      <span className="rundown-repo">{where.primary}</span>
      {where.branchOrPr ? <span className="rundown-branch">{where.branchOrPr}</span> : null}
      {where.location ? <span className="rundown-folder">{where.location}</span> : null}
    </span>
  );
}

function Due({ item }: { item: Item }): ReactNode {
  const clocks = item.dual_clocks;
  const earliestIso = clocks?.earliest_applicable_due_at ?? item.due_at;
  const earliestDay = formatExactDueDate(earliestIso);
  const wfDay = formatExactDueDate(item.due_at);
  const slaDay = formatExactDueDate(clocks?.framework_sla_clock.due_at);
  const retestDay = formatExactDueDate(clocks?.framework_sla_clock.retest_due_at);

  if (!earliestDay) return <span className="rundown-none">No deadline</span>;

  const governingLabel =
    clocks?.governing_clock === 'framework_sla'
      ? `SLA ${clocks.framework_sla_clock.remediate_within_hours}h`
      : clocks?.governing_clock === 'workflow_due'
        ? `Queue ${clocks.workflow_clock.window_days ?? ''}d`
        : null;

  return (
    <>
      {item.overdue || clocks?.framework_sla_clock.breached ? (
        <span className="rundown-late">{item.overdue ? 'Overdue' : 'SLA breached'}</span>
      ) : clocks?.framework_sla_clock.at_risk ? (
        <span className="rundown-due-warn">SLA at risk</span>
      ) : null}
      <time dateTime={earliestIso ?? undefined} className="rundown-date">
        Due {earliestDay}
      </time>
      {governingLabel ? (
        <span className="rundown-due-sub">
          {clocks?.policy_divergence_warning
            ? `${governingLabel} governs`
            : `Earliest: ${governingLabel}`}
        </span>
      ) : null}
      {clocks?.policy_divergence_warning && wfDay && slaDay && wfDay !== slaDay ? (
        <span className="rundown-due-sub">
          {clocks.governing_clock === 'framework_sla' ? `Queue ${wfDay}` : `SLA ${slaDay}`}
        </span>
      ) : null}
      {retestDay ? (
        <span className="rundown-due-warn">
          Retest {clocks?.framework_sla_clock.retest_within_hours}h ({retestDay})
        </span>
      ) : null}
    </>
  );
}

function ClockPolicyBanner({
  policy,
  divergences,
}: {
  policy: z.infer<typeof clockPolicySchema>;
  divergences: readonly z.infer<typeof policyDivergenceSchema>[];
}): ReactNode {
  const divergent = divergences.filter((d) => d.diverges);
  const critical = divergences.find((d) => d.severity === 'critical');
  return (
    <div className="rundown-clock-strip" aria-label="Deadline and compliance SLA clocks">
      <span>
        <strong>Work queue (workflow_policy):</strong> Critical{' '}
        {policy.work_queue_deadline.critical_days}d ({policy.work_queue_deadline.critical_hours}h),
        High {policy.work_queue_deadline.high_days}d
      </span>
      <span>
        <strong>Framework SLA (compliance_sla_rules):</strong> Critical{' '}
        {policy.framework_remediation_sla.critical_hours}h remediate
        {critical
          ? ` / ${critical.sla_retest_hours}h retest / ${critical.sla_escalate_at_pct}% (${critical.sla_at_risk_hours}h) escalation`
          : ''}
      </span>
      {divergent.length > 0 ? (
        <StatusPill tone="warn">
          Policy divergence ({divergent.map((d) => d.severity).join(', ')}) -- earliest deadline
          governs
        </StatusPill>
      ) : (
        <StatusPill tone="go">Clocks aligned</StatusPill>
      )}
    </div>
  );
}

function Details({
  item,
  assign,
  busy,
  feedback,
  heading,
}: {
  item: Item;
  /** Absent where the page header already offers the action beside the details or for read-only viewers. */
  assign?: (item: Item) => void;
  busy: boolean;
  feedback: ReactNode;
  heading: RefObject<HTMLHeadingElement | null>;
}): ReactNode {
  const link = record(item);
  const clocks = item.dual_clocks;
  const repoDisplay = item.repo ?? item.repository;
  return (
    <div className="insp-scroll">
      <div className="insp-meta">
        <span className="tag-type">Issue {num(item.rank)}</span>
        <Mark value={item.severity} />
        {item.rank === 1 ? <span className="next-tag">Next</span> : null}
        {item.exploited ? <StatusPill tone="stop">KEV</StatusPill> : null}
        {!item.exploited && item.exploit_available ? (
          <StatusPill tone="warn">Exploit</StatusPill>
        ) : null}
        {item.exposed ? <StatusPill tone="warn">Exposed</StatusPill> : null}
      </div>
      <h2 className="insp-title ph-no-capture" tabIndex={-1} ref={heading}>
        <Text value={item.title} />
      </h2>
      {item.path && item.path.length > 0 ? (
        <>
          <div className="insp-path-head">
            <h3 className="insp-h tag-type">Attack path</h3>
            {item.chain_id ? (
              <Link to="/attack-paths" state={{ chain: item.chain_id }} className="insp-path-open">
                Explore
                <ArrowSquareOut size={13} aria-hidden="true" />
              </Link>
            ) : null}
          </div>
          <SteppedAttackPath steps={item.path} />
        </>
      ) : null}
      <h3 className="insp-h tag-type">Why it is here</h3>
      {item.segment_reason ? (
        <p className="mb-2 text-xs font-medium text-ink">{item.segment_reason}</p>
      ) : null}
      <ul className="insp-why">
        {item.why.map((line) => (
          <li key={line}>
            <CaretRight size={14} aria-hidden="true" />
            {line}
          </li>
        ))}
      </ul>
      {clocks ? (
        <>
          <h3 className="insp-h tag-type">Deadlines &amp; SLA clocks</h3>
          {clocks.policy_divergence_warning && clocks.policy_divergence_explanation ? (
            <p className="mb-2 text-xs text-warn" role="status">
              {clocks.policy_divergence_explanation}
            </p>
          ) : null}
          <dl className="insp-facts">
            <div>
              <dt>Earliest due</dt>
              <dd className="font-mono">
                {clocks.earliest_applicable_due_at
                  ? `${formatExactDueDate(clocks.earliest_applicable_due_at)} (${clocks.governing_clock})`
                  : 'None'}
              </dd>
            </div>
            <div>
              <dt>Work queue</dt>
              <dd>
                {clocks.workflow_clock.included && clocks.workflow_clock.due_at
                  ? `Due ${formatExactDueDate(clocks.workflow_clock.due_at)} (${clocks.workflow_clock.window_days}d / ${clocks.workflow_clock.window_hours}h from ${formatExactDueDate(clocks.workflow_clock.start_at)})`
                  : (clocks.workflow_clock.exclusion_reason ?? 'Not included')}
              </dd>
            </div>
            <div>
              <dt>Framework SLA</dt>
              <dd>
                {clocks.framework_sla_clock.included && clocks.framework_sla_clock.due_at
                  ? `Due ${formatExactDueDate(clocks.framework_sla_clock.due_at)} (${clocks.framework_sla_clock.remediate_within_hours}h remediate / ${clocks.framework_sla_clock.retest_within_hours}h retest / ${clocks.framework_sla_clock.escalate_at_pct}% = ${clocks.framework_sla_clock.at_risk_after_hours}h escalation from ${formatExactDueDate(clocks.framework_sla_clock.start_at)})`
                  : (clocks.framework_sla_clock.exclusion_reason ?? 'Not included')}
              </dd>
            </div>
            {clocks.framework_sla_clock.retest_due_at ? (
              <div>
                <dt>Retest due</dt>
                <dd className="font-mono text-warn">
                  {formatExactDueDate(clocks.framework_sla_clock.retest_due_at)} (
                  {clocks.framework_sla_clock.retest_within_hours}h verification window)
                </dd>
              </div>
            ) : null}
          </dl>
          {clocks.lifecycle_note ? <p className="insp-note">{clocks.lifecycle_note}</p> : null}
        </>
      ) : null}
      <h3 className="insp-h tag-type">Record</h3>
      <dl className="insp-facts">
        <div>
          <dt>Kind</dt>
          <dd>{label(item.kind)}</dd>
        </div>
        <div>
          <dt>Status</dt>
          <dd>{label(item.status)}</dd>
        </div>
        {item.source ? (
          <div>
            <dt>Source</dt>
            <dd>{label(item.source)}</dd>
          </div>
        ) : null}
        {repoDisplay ? (
          <div>
            <dt>Repository</dt>
            <dd className="font-mono ph-no-capture">
              <Text value={repoDisplay} />
            </dd>
          </div>
        ) : null}
        {item.branch_or_pr ? (
          <div>
            <dt>Branch / PR</dt>
            <dd className="font-mono ph-no-capture">
              <Text value={item.branch_or_pr} />
            </dd>
          </div>
        ) : null}
        {item.workspace ? (
          <div>
            <dt>Workspace</dt>
            <dd className="font-mono ph-no-capture">
              <Text value={item.workspace} />
            </dd>
          </div>
        ) : null}
        {item.source_path ? (
          <div>
            <dt>Path</dt>
            <dd className="font-mono ph-no-capture">
              <Text value={item.source_path} />
            </dd>
          </div>
        ) : null}
        {item.asset_key ? (
          <div>
            <dt>Asset</dt>
            <dd className="font-mono ph-no-capture">
              <Text value={item.asset_key} />
            </dd>
          </div>
        ) : null}
        <div>
          <dt>Opened</dt>
          <dd>
            <time dateTime={item.opened_at}>{formatTime(item.opened_at)}</time>
          </dd>
        </div>
        <div>
          <dt>Due</dt>
          <dd className={item.overdue ? 'text-danger' : undefined}>
            {item.due_at ? (
              <>
                {item.overdue ? 'Overdue since ' : null}
                <time dateTime={item.due_at}>
                  {formatExactDueDate(item.due_at)} ({formatTime(item.due_at)})
                </time>
              </>
            ) : (
              'No deadline'
            )}
          </dd>
        </div>
        {item.kind === 'alert' || item.kind === 'chain' ? null : (
          <div>
            <dt>Owner</dt>
            <dd className="ph-no-capture">{ownerText(item)}</dd>
          </div>
        )}
      </dl>
      {assign && unowned(item) ? (
        <div className="insp-assign">
          <Button onClick={() => assign(item)} busy={busy}>
            <UserPlus size={16} aria-hidden="true" />
            Assign to me
          </Button>
        </div>
      ) : null}
      {feedback ? <div className="insp-answer">{feedback}</div> : null}
      <h3 className="insp-h tag-type">Evidence</h3>
      <p>
        <Link to={link.to} {...(link.state ? { state: link.state } : {})} className="insp-link">
          {link.name}
          <ArrowSquareOut size={14} aria-hidden="true" />
        </Link>
      </p>
      <p className="insp-note">{link.note}</p>
    </div>
  );
}

function Outline(): ReactNode {
  return (
    <div className="rundown-outline" role="status">
      <span className="sr-only">Loading the rundown...</span>
      {[0, 1, 2, 3, 4, 5].map((n) => (
        <span key={n} aria-hidden="true" />
      ))}
    </div>
  );
}

export function RundownScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const docked = useMedia(INSPECTOR_QUERY);
  const route = useListState();
  const isAdmin = account.role === 'admin';

  const ownerFilter = route.owner || 'all';
  const dueFilter = route.due || 'all';
  const repoFilter = route.repo || '';
  const [repoInput, setRepoInput] = useState(repoFilter);
  const repoInvalid = repoInput.trim() !== '' && !REPO_PATTERN.test(repoInput.trim());

  const queryParams = {
    ...(ownerFilter !== 'all' ? { owner: ownerFilter } : {}),
    ...(dueFilter !== 'all' ? { due: dueFilter } : {}),
    ...(repoFilter && REPO_PATTERN.test(repoFilter) ? { repo: repoFilter } : {}),
  };
  const filterKey = JSON.stringify(queryParams);
  const hasFilters = ownerFilter !== 'all' || dueFilter !== 'all' || repoFilter !== '';

  const first = useLoad(
    () => api.call('rundown.list', queryParams, pageSchema),
    account.id + ':' + account.role + ':' + filterKey,
    { keepPreviousData: true }
  );
  const repoOptions = useLoad(
    () =>
      api.call('assets.list', { kind: 'repo', limit: 200 }, pageOf(z.object({ key: z.string() }))),
    'rundown-repo-options'
  );
  const ownerDirectory = useLoad(
    () => api.call('services.owners', { limit: 100 }, pageOf(ownerOptionSchema)),
    'rundown-owners:' + account.role,
    { enabled: isAdmin }
  );

  // Later pages belong to the first page they continued. A fresh first page drops them.
  const [more, setMore] = useState<{ base: Page; items: Item[]; next: string | null } | null>(null);
  const base = first.data;
  const extra = more && more.base === base ? more : null;
  const items = base ? [...base.items, ...(extra?.items ?? [])] : [];
  const next = extra ? extra.next : (base?.next_cursor ?? null);
  const canTriage = canShowRundownWriteControls(account.role, base?.can_triage);

  // The selected row rides in this history entry, so Back from a record returns to it.
  const saved = route.row ?? null;
  const [picked, setPicked] = useState<string | null>(saved);
  function updateState(patch: Record<string, string | null>): void {
    const nextState: Record<string, string> = { ...route };
    for (const [k, v] of Object.entries(patch)) {
      if (
        v === null ||
        v === '' ||
        (k === 'owner' && v === 'all') ||
        (k === 'due' && v === 'all')
      ) {
        delete nextState[k];
      } else {
        nextState[k] = v;
      }
    }
    navigate(window.location.pathname, { replace: true, state: nextState });
  }
  function pick(key: string): void {
    setPicked(key);
    updateState({ row: key });
  }
  const selected = items.find((item) => keyOf(item) === picked) ?? items[0] ?? null;
  const [sheet, setSheet] = useState(false);
  const claim = useAction();
  const paging = useAction();
  const bulk = useAction();
  const [claiming, setClaiming] = useState<string | null>(null);
  const [checkedIds, setCheckedIds] = useState<string[]>([]);
  const [bulkAction, setBulkAction] = useState<string>('assign_me');
  const [bulkAssignee, setBulkAssignee] = useState<string>('');
  const [bulkReason, setBulkReason] = useState<string>('');
  const [bulkValidation, setBulkValidation] = useState<string>('');
  // What a bulk review that stopped part way saved, and what it left selected.
  const [bulkStopped, setBulkStopped] = useState<string>('');
  // Decisions whose reply was lost, by finding, with the time of the list they were made from.
  // They outlive the selection, so the same decision is never sent again without a look.
  const lostReplies = useRef(new Map<string, { decision: string; since: string }>());

  const body = useRef<HTMLTableElement>(null);
  // The table adapts to the room the document has, whatever the sidebar and inspector take.
  const doc = useRef<HTMLDivElement>(null);
  const width = useWidth(doc);
  const stacked = width > 0 && width < 560;
  const showWhere = width === 0 || width >= 960;
  const showSelect = canTriage && !stacked;
  const columns = 5 + (showSelect ? 1 : 0) + (showWhere ? 1 : 0) + (docked ? 0 : 1);
  const heading = useRef<HTMLHeadingElement>(null);
  const rowOf = (key: string) =>
    Array.from(body.current?.querySelectorAll<HTMLElement>('tr[data-key]') ?? []).find(
      (element) => element.dataset.key === key
    );

  const visibleFindings = items.filter((entry) => entry.kind === 'finding');
  const visibleFindingIds = new Set(visibleFindings.map((entry) => entry.id));
  const selectedFindingIds = checkedIds.filter((id) => visibleFindingIds.has(id));
  // The list loads again from its first page, so a selected finding can wait on a later one.
  // Once every page is loaded, a selected finding that is not there has left the list.
  const waitingIds = next === null ? [] : checkedIds.filter((id) => !visibleFindingIds.has(id));
  const allVisibleFindingsChecked =
    visibleFindings.length > 0 && selectedFindingIds.length === visibleFindings.length;

  function clearSelection(): void {
    setCheckedIds([]);
    setBulkStopped('');
  }
  function toggleFindingSelection(id: string): void {
    setBulkValidation('');
    setBulkStopped('');
    setCheckedIds((prev) =>
      prev.includes(id) ? prev.filter((existing) => existing !== id) : [...prev, id]
    );
  }
  function toggleAllVisibleFindings(): void {
    setBulkValidation('');
    setBulkStopped('');
    setCheckedIds(allVisibleFindingsChecked ? waitingIds : [...waitingIds, ...visibleFindingIds]);
  }

  /** Where the keyboard goes when the control that was pressed leaves the page. */
  function keep(key: string | null): void {
    if (sheet && !docked) heading.current?.focus();
    else if (key !== null) rowOf(key)?.focus();
  }
  function refresh(): void {
    claim.reset();
    paging.reset();
    bulk.reset();
    clearSelection();
    first.reload();
  }
  function assign(item: Item): void {
    if (!canTriage || claim.busy) return;
    setClaiming(keyOf(item));
    claim.run(async () => {
      await api.call(
        'workflow.claim',
        {
          kind: item.kind,
          id: item.id,
          ...(item.owner_inactive && item.owner_account_id
            ? { inactive_owner_id: item.owner_account_id }
            : {}),
        },
        ack
      );
      keep(keyOf(item));
      first.reload();
      return 'Assigned to you.';
    });
  }
  function applyBulkReview(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (!base || !canTriage || bulk.busy || selectedFindingIds.length === 0) return;
    const isStatusAction = BULK_STATUS_OPTIONS.some(([code]) => code === bulkAction);
    const trimmedReason = bulkReason.trim();
    if (isStatusAction && trimmedReason.length === 0) {
      setBulkValidation('Enter an explicit review reason before changing status.');
      return;
    }
    if (bulkAction === 'assign_other' && (!isAdmin || !bulkAssignee)) {
      setBulkValidation('Choose an active assignee before applying.');
      return;
    }
    setBulkValidation('');
    setBulkStopped('');
    const targets = visibleFindings.filter((entry) => selectedFindingIds.includes(entry.id));
    const owner =
      bulkAction === 'assign_me' ? account.id : bulkAction === 'assign_other' ? bulkAssignee : null;
    const save = (target: Item) =>
      isStatusAction
        ? api.call(
            'findings.triage',
            {
              id: target.id,
              status: bulkAction,
              reason: trimmedReason,
              expected_severity: target.severity,
            },
            z.object({ id: z.guid(), status: z.string() })
          )
        : api.call(
            'findings.assign',
            { id: target.id, owner_account_id: owner },
            z.object({ id: z.guid(), owner_account_id: z.guid().nullable() })
          );
    const decision = isStatusAction ? bulkAction + ' - ' + trimmedReason : 'owner ' + owner;
    const mayBeSaved = (target: Item) => lostReplies.current.get(target.id)?.decision === decision;
    // A note from the first try is older than a list read after it, so keep the first list's time.
    const sinceOf = (id: string) => {
      const earlier = lostReplies.current.get(id);
      return earlier?.decision === decision ? earlier.since : base.at;
    };
    const wasSaved = async (target: Item) => {
      const finding = await api.call('findings.get', { id: target.id }, reviewedSchema);
      return isStatusAction
        ? reviewRecorded(finding, bulkAction, trimmedReason, sinceOf(target.id))
        : finding.owner_account_id === owner;
    };
    bulk.run(async () => {
      const outcome = await applyInTurn(targets, save, wasSaved, mayBeSaved);
      const message = bulkMessage(outcome);
      const unsaved = new Set(outcome.remaining);
      const settled = new Set(targets.map((entry) => entry.id).filter((id) => !unsaved.has(id)));
      const lost = outcome.lost;
      if (lost !== null) lostReplies.current.set(lost, { decision, since: sinceOf(lost) });
      for (const id of settled) lostReplies.current.delete(id);
      setCheckedIds((prev) => prev.filter((id) => !settled.has(id)));
      first.reload();
      if (outcome.error === null) {
        if (waitingIds.length === 0) setBulkReason('');
        return message;
      }
      setBulkStopped(message);
      return undefined;
    });
  }
  function showMore(): void {
    if (!base || next === null) return;
    paging.run(async () => {
      const page = await api.call('rundown.list', { ...queryParams, cursor: next }, pageSchema);
      flushSync(() =>
        setMore({ base, items: [...(extra?.items ?? []), ...page.items], next: page.next_cursor })
      );
      const firstNew = page.items[0];
      if (!firstNew) return;
      pick(keyOf(firstNew));
      rowOf(keyOf(firstNew))?.focus();
    });
  }
  function open(item: Item): void {
    pick(keyOf(item));
    if (docked) heading.current?.focus();
    else setSheet(true);
  }
  function onRowKey(event: KeyboardEvent<HTMLTableRowElement>, item: Item): void {
    if (event.target !== event.currentTarget) return;
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      open(item);
      return;
    }
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    event.preventDefault();
    const at = items.findIndex((entry) => keyOf(entry) === keyOf(item));
    const target = items[at + (event.key === 'ArrowDown' ? 1 : -1)];
    if (!target) return;
    pick(keyOf(target));
    rowOf(keyOf(target))?.focus();
  }

  const feedback =
    claim.error === 'conflict' ? (
      <OwnerConflict
        refresh={() => {
          keep(selected ? keyOf(selected) : null);
          refresh();
        }}
      />
    ) : claim.error ? (
      <ErrorLine error={claim.error} />
    ) : (
      claim.feedback
    );
  const answer = selected !== null && claiming === keyOf(selected) ? feedback : null;
  const link = selected ? record(selected) : null;
  const busy = first.loading && base !== null;
  const shown = items.length;
  const hidden = base ? base.totals.open - shown : 0;
  const statusNeedsReason = BULK_STATUS_OPTIONS.some(([code]) => code === bulkAction);

  return (
    <section className="rundown" aria-busy={first.loading || undefined}>
      <div className="rundown-doc" ref={doc}>
        <div className="rundown-head">
          <PrintBriefingHeader
            title="Security rundown"
            subtitle={
              base
                ? `${num(base.totals.open)} open items (${num(base.totals.act_now)} act now, ${num(base.totals.overdue)} overdue)`
                : 'Ranked open security work'
            }
            generatedAt={base?.at ?? null}
          />
          <ScreenHeader
            title="Rundown"
            chips={
              base && base.totals.open > 0 ? (
                <>
                  {base.totals.overdue > 0 ? (
                    <li>
                      <span className="status-dot" data-tone="stop" aria-hidden="true" />
                      {num(base.totals.overdue)} overdue
                    </li>
                  ) : null}
                  <li>{num(base.totals.unassigned)} unassigned</li>
                </>
              ) : undefined
            }
          >
            <Button onClick={refresh} busy={busy} title="Refresh the rundown">
              <ArrowClockwise size={16} aria-hidden="true" />
              Refresh
            </Button>
            <Button
              onClick={() => printCurrentBriefing()}
              title="Print or save executive briefing as PDF"
            >
              <Printer size={16} aria-hidden="true" />
              <span className="max-sm:sr-only">Print briefing</span>
            </Button>
            {canTriage && selected && unowned(selected) ? (
              <Button
                variant="primary"
                onClick={() => assign(selected)}
                busy={claim.busy && claiming === keyOf(selected)}
              >
                <UserPlus size={16} aria-hidden="true" />
                Assign to me
              </Button>
            ) : selected && link ? (
              <Link
                to={link.to}
                {...(link.state ? { state: link.state } : {})}
                className="primary-action"
              >
                <ArrowSquareOut size={16} aria-hidden="true" />
                {link.name}
              </Link>
            ) : null}
          </ScreenHeader>
          {base?.clock_policy ? (
            <ClockPolicyBanner
              policy={base.clock_policy}
              divergences={base.policy_divergences ?? []}
            />
          ) : null}
          <form
            className="rundown-filters"
            aria-label="Filter rundown"
            onSubmit={(e) => {
              e.preventDefault();
              const trimmed = repoInput.trim();
              if (trimmed === '' || REPO_PATTERN.test(trimmed)) {
                clearSelection();
                updateState({ repo: trimmed || null });
              }
            }}
          >
            <Field label="Owner" htmlFor="rundown-filter-owner">
              <select
                id="rundown-filter-owner"
                className={INPUT}
                value={ownerFilter}
                onChange={(e) => {
                  clearSelection();
                  updateState({ owner: e.target.value });
                }}
              >
                <option value="all">All owners</option>
                <option value="mine">Assigned to me</option>
                <option value="unassigned">Unassigned</option>
                {(ownerDirectory.data?.items ?? []).map((person) => (
                  <option key={person.id} value={person.id}>
                    {person.name.text} ({person.role})
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Deadline" htmlFor="rundown-filter-due">
              <select
                id="rundown-filter-due"
                className={INPUT}
                value={dueFilter}
                onChange={(e) => {
                  clearSelection();
                  updateState({ due: e.target.value });
                }}
              >
                <option value="all">Any deadline</option>
                <option value="overdue">Overdue</option>
                <option value="week">Due within 7 days</option>
                <option value="future">Due later (&gt; 7 days)</option>
                <option value="none">No deadline</option>
              </select>
            </Field>
            <Field label="Repository" htmlFor="rundown-filter-repo">
              <input
                id="rundown-filter-repo"
                list="rundown-repo-list"
                className={INPUT}
                placeholder="Exact repo (e.g. northwind/api)"
                maxLength={295}
                value={repoInput}
                aria-invalid={repoInvalid || undefined}
                onChange={(e) => {
                  const raw = e.target.value;
                  setRepoInput(raw);
                  const trimmed = raw.trim();
                  if (trimmed === '' || REPO_PATTERN.test(trimmed)) {
                    clearSelection();
                    updateState({ repo: trimmed || null });
                  }
                }}
              />
              <datalist id="rundown-repo-list">
                {(repoOptions.data?.items ?? [])
                  .filter((a) => a.key.startsWith('repo:'))
                  .map((a) => (
                    <option key={a.key} value={a.key.slice(5)} />
                  ))}
              </datalist>
            </Field>
            <Button
              variant="quiet"
              disabled={!hasFilters && repoInput === ''}
              onClick={() => {
                setRepoInput('');
                clearSelection();
                updateState({ owner: null, due: null, repo: null });
              }}
            >
              Reset
            </Button>
          </form>
          {repoInvalid ? (
            <p className="text-xs text-danger" role="status">
              Repository names use letters, numbers, and / . _ - without spaces.
            </p>
          ) : null}
          {canTriage && selectedFindingIds.length > 0 ? (
            <form
              className="rundown-bulk-bar"
              aria-label="Bulk finding triage"
              onSubmit={applyBulkReview}
            >
              <span className="text-sm font-medium text-ink">
                {num(selectedFindingIds.length)} finding
                {selectedFindingIds.length === 1 ? '' : 's'} selected
              </span>
              <Field label="Action" htmlFor="rundown-bulk-action">
                <select
                  id="rundown-bulk-action"
                  className={INPUT}
                  disabled={bulk.busy}
                  value={bulkAction}
                  onChange={(e) => {
                    setBulkAction(e.target.value);
                    setBulkValidation('');
                  }}
                >
                  <option value="assign_me">Assign to me</option>
                  {isAdmin ? <option value="assign_other">Assign owner...</option> : null}
                  <option value="clear_owner">Clear owner</option>
                  {BULK_STATUS_OPTIONS.map(([code, caption]) => (
                    <option key={code} value={code}>
                      {caption}
                    </option>
                  ))}
                </select>
              </Field>
              {isAdmin && bulkAction === 'assign_other' ? (
                <Field label="Owner" htmlFor="rundown-bulk-assignee">
                  <select
                    id="rundown-bulk-assignee"
                    className={INPUT}
                    disabled={bulk.busy}
                    value={bulkAssignee}
                    onChange={(e) => {
                      setBulkAssignee(e.target.value);
                      setBulkValidation('');
                    }}
                  >
                    <option value="">Choose active owner</option>
                    {(ownerDirectory.data?.items ?? []).map((person) => (
                      <option key={person.id} value={person.id}>
                        {person.name.text} ({person.role})
                      </option>
                    ))}
                  </select>
                </Field>
              ) : null}
              {statusNeedsReason ? (
                <Field label="Review reason (required)" htmlFor="rundown-bulk-reason">
                  <input
                    id="rundown-bulk-reason"
                    className={INPUT}
                    placeholder="Verified remediation or triage rationale"
                    maxLength={2000}
                    disabled={bulk.busy}
                    value={bulkReason}
                    onChange={(e) => {
                      setBulkReason(e.target.value);
                      setBulkValidation('');
                    }}
                  />
                </Field>
              ) : null}
              <Button type="submit" variant="primary" busy={bulk.busy} busyLabel="Applying...">
                Apply to {num(selectedFindingIds.length)}
              </Button>
              <Button
                variant="quiet"
                disabled={bulk.busy}
                onClick={() => {
                  clearSelection();
                  setBulkValidation('');
                }}
              >
                Clear
              </Button>
              {bulkValidation ? (
                <p role="alert" className="w-full text-xs text-danger">
                  {bulkValidation}
                </p>
              ) : null}
            </form>
          ) : null}
          {bulkStopped ? (
            <p role="alert" className="text-sm text-danger">
              {bulkStopped}
            </p>
          ) : null}
          {bulk.feedback}
          {canTriage && waitingIds.length > 0 ? (
            <p role="status" className="text-sm text-ink">
              {num(waitingIds.length)}
              {selectedFindingIds.length > 0 ? ' more' : ''} selected{' '}
              {waitingIds.length === 1 ? 'finding is' : 'findings are'} not loaded. Choose Show more
              to see {waitingIds.length === 1 ? 'it' : 'them'}.
            </p>
          ) : null}
          {sheet || docked ? null : feedback}
        </div>
        {first.error ? (
          <div className="rundown-problem">
            <ErrorNotice
              code={first.error}
              surface="page"
              capability="rundown.list"
              analytics={analytics}
            />
            <Button
              onClick={() => {
                doc.current?.closest<HTMLElement>('main')?.focus();
                // The findings a stopped review left stay selected until the list is back.
                if (bulkStopped) first.reload();
                else refresh();
              }}
            >
              Retry
            </Button>
          </div>
        ) : base === null ? (
          <Outline />
        ) : base.totals.open === 0 ? (
          <div className="rundown-empty">
            <h2 className="display-type">{hasFilters ? 'No matching items' : 'No open work'}</h2>
            <p>
              {hasFilters
                ? 'No open findings, cases, alerts or chains match the active owner, deadline, or repository filters.'
                : 'Open findings, cases and alerts appear here in ranked order. Import a CI report to add findings.'}
            </p>
            {hasFilters ? (
              <Button
                onClick={() => {
                  setRepoInput('');
                  updateState({ owner: null, due: null, repo: null });
                }}
              >
                Reset filters
              </Button>
            ) : (
              <Link to="/intake" className="primary-action">
                <FileArrowUp size={16} aria-hidden="true" />
                Import report
              </Link>
            )}
          </div>
        ) : (
          <table
            className="rundown-table"
            ref={body}
            data-layout={stacked ? 'stacked' : 'table'}
            data-where={showWhere ? 'column' : 'inline'}
          >
            <caption className="sr-only">
              Security rundown. Open work ranked by risk in three segments: act now, this week and
              watching.
            </caption>
            <thead>
              <tr>
                {showSelect ? (
                  <th scope="col" className="c-select">
                    <input
                      type="checkbox"
                      aria-label="Select all visible findings for bulk review"
                      checked={allVisibleFindingsChecked}
                      disabled={visibleFindings.length === 0}
                      onChange={toggleAllVisibleFindings}
                    />
                  </th>
                ) : null}
                <th scope="col" className="c-rank">
                  <span className="sr-only">Rank</span>
                  <span aria-hidden="true">#</span>
                </th>
                <th scope="col" className="c-issue">
                  Issue
                </th>
                {showWhere ? (
                  <th scope="col" className="c-where">
                    Where
                  </th>
                ) : null}
                <th scope="col" className="c-owner">
                  Owner
                </th>
                <th scope="col" className="c-due">
                  Due / SLA
                </th>
                <th scope="col" className="c-sev">
                  Severity
                </th>
                {docked ? null : (
                  <th scope="col" className="c-open">
                    <span className="sr-only">Details</span>
                  </th>
                )}
              </tr>
            </thead>
            {SEGMENTS.map(([segment, name]) => {
              const rows = items.filter((item) => item.segment === segment);
              if (rows.length === 0) return null;
              return (
                <tbody key={segment}>
                  <tr className="rundown-seg">
                    <th colSpan={columns} scope="rowgroup">
                      {name} <span className="rundown-count">{num(base.totals[segment])}</span>
                    </th>
                  </tr>
                  {rows.map((item) => {
                    const key = keyOf(item);
                    const current = selected !== null && keyOf(selected) === key;
                    const where = formatRundownWhere(item);
                    const checked = item.kind === 'finding' && selectedFindingIds.includes(item.id);
                    return (
                      <tr
                        key={key}
                        data-key={key}
                        className="rundown-row"
                        data-next={item.rank === 1 || undefined}
                        aria-selected={current}
                        tabIndex={current ? 0 : -1}
                        onClick={(event) => {
                          if (
                            event.target instanceof Element &&
                            event.target.closest('button, input, label')
                          )
                            return;
                          pick(key);
                          if (!docked) setSheet(true);
                        }}
                        onKeyDown={(event) => onRowKey(event, item)}
                      >
                        {showSelect ? (
                          <td className="c-select">
                            {item.kind === 'finding' ? (
                              <input
                                type="checkbox"
                                aria-label={'Select finding: ' + item.title.text}
                                checked={checked}
                                onChange={() => toggleFindingSelection(item.id)}
                              />
                            ) : null}
                          </td>
                        ) : null}
                        <td className="c-rank">{num(item.rank)}</td>
                        <td className="c-issue">
                          <span className="rundown-line">
                            <span className="rundown-title ph-no-capture">
                              <Text value={item.title} />
                            </span>
                            {item.rank === 1 ? <span className="next-tag">Next</span> : null}
                            {item.exploited ? (
                              <span className="rundown-badge" data-tone="stop">
                                KEV
                              </span>
                            ) : item.exploit_available ? (
                              <span className="rundown-badge" data-tone="warn">
                                Exploit
                              </span>
                            ) : null}
                            {item.exposed ? (
                              <span className="rundown-badge" data-tone="warn">
                                Exposed
                              </span>
                            ) : null}
                          </span>
                          <span className="rundown-why">
                            {item.segment_reason ?? item.why.join('. ') + '.'}
                          </span>
                          <span className="rundown-where-inline ph-no-capture">
                            {where.fullText}
                          </span>
                          {item.path && item.path.length > 0 ? (
                            <PathChips steps={item.path} />
                          ) : null}
                        </td>
                        {showWhere ? (
                          <td className="c-where ph-no-capture">
                            <Place item={item} />
                          </td>
                        ) : null}
                        <td className="c-owner ph-no-capture">
                          <span className="rundown-owner" data-open={unowned(item) || undefined}>
                            {ownerText(item)}
                          </span>
                          {canTriage && docked && unowned(item) ? (
                            <button
                              type="button"
                              className="rundown-assign"
                              aria-label={'Assign to me: ' + item.title.text}
                              title="Assign to me"
                              tabIndex={current ? 0 : -1}
                              aria-busy={(claim.busy && claiming === key) || undefined}
                              onClick={() => {
                                pick(key);
                                assign(item);
                              }}
                            >
                              <UserPlus size={16} aria-hidden="true" />
                            </button>
                          ) : null}
                        </td>
                        <td className="c-due">
                          <Due item={item} />
                        </td>
                        <td className="c-sev">
                          <Mark value={item.severity} />
                        </td>
                        {docked ? null : (
                          <td className="c-open" aria-hidden="true">
                            <CaretRight size={16} />
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              );
            })}
            {hidden > 0 ? (
              <tfoot>
                <tr>
                  <td colSpan={columns}>
                    <div className="rundown-more">
                      <span>
                        {num(shown)} of {num(base.totals.open)} shown. {num(hidden)} more in rank
                        order.
                      </span>
                      {next !== null ? (
                        <Button onClick={showMore} busy={paging.busy}>
                          Show more
                        </Button>
                      ) : null}
                      {paging.error ? <ErrorLine error={paging.error} /> : null}
                    </div>
                  </td>
                </tr>
              </tfoot>
            ) : null}
          </table>
        )}
        {base ? (
          <footer className="rundown-strip" aria-label="Rundown totals">
            <dl>
              <div>
                <dt>Open</dt>
                <dd>{num(base.totals.open)}</dd>
              </div>
              <div>
                <dt>Act now</dt>
                <dd>{num(base.totals.act_now)}</dd>
              </div>
              <div>
                <dt>Overdue</dt>
                <dd>{num(base.totals.overdue)}</dd>
              </div>
              <div>
                <dt>
                  Workspaces<span className="rundown-wide"> reporting</span>
                </dt>
                <dd>{num(base.coverage.workspaces)}</dd>
              </div>
              {base.coverage.feeds > 0 ? (
                <div>
                  <dt>Feeds current</dt>
                  <dd>
                    {num(base.coverage.feeds_fresh)} of {num(base.coverage.feeds)}
                  </dd>
                </div>
              ) : null}
              <div>
                <dt>Updated</dt>
                <dd>
                  <time dateTime={base.at}>{UTC.format(new Date(base.at))} UTC</time>
                </dd>
              </div>
            </dl>
          </footer>
        ) : null}
      </div>
      {docked && selected ? (
        <div className="rundown-side">
          <aside
            className="inspector"
            aria-label={'Issue ' + num(selected.rank) + ' details'}
            onKeyDown={(event) => {
              if (event.key === 'Escape') rowOf(keyOf(selected))?.focus();
            }}
          >
            <div className="sheet-bar">
              <p className="tag-type">Selected issue</p>
            </div>
            <Details item={selected} busy={false} feedback={answer} heading={heading} />
          </aside>
        </div>
      ) : null}
      <Dialog
        title="Issue details"
        side="right"
        open={sheet && !docked && selected !== null}
        onClose={() => setSheet(false)}
        dismissOnBackdrop
      >
        <div className="sheet-bar">
          <p className="tag-type">Selected issue</p>
          <button
            type="button"
            className="mast-button"
            aria-label="Close details"
            onClick={() => setSheet(false)}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>
        {selected ? (
          <Details
            item={selected}
            {...(canTriage ? { assign } : {})}
            busy={claim.busy && claiming === keyOf(selected)}
            feedback={answer}
            heading={heading}
          />
        ) : null}
      </Dialog>
    </section>
  );
}
