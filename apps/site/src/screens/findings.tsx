import { useFilterReset } from './filter-reset.js';
import { CaretRight, MagnifyingGlass } from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useEffect, useRef, useState } from 'react';
import './work-list.css';
import { findingReachabilitySchema } from '@panoptes/core/reachability';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { FINDING_SOURCES, FINDING_STATUSES, SEVERITIES, label } from '../enums.js';
import { shortId } from '../format.js';
import { useLoad } from '../load.js';
import { navigate } from '../navigation.js';
import { Button, Dialog, Field, INPUT, Link, Mark, ScreenHeader, Text, useApp } from '../ui.js';
import { DEPLOYMENT_STATUSES, deploymentPill } from './desktop-feeds-api.js';
import { FindingStatusBadge } from './finding-status.js';
import { FindingDetail, decisions } from './findings-detail.js';
import {
  FindingsSavedViews,
  formatFindingsResultSummary,
  type FindingsFilterSnapshot,
} from './findings-saved-views.js';
import { StatusPill, type Tone } from './parity-ui.js';
import { ReachabilityBadge } from './reachability-badge.js';
import {
  Deadline,
  Select,
  TextArea,
  actionLink,
  card,
  check,
  column,
  field,
  form,
  hint,
  outside,
  rows,
  useAction,
  useListState,
  useRows,
} from './workflow-ui.js';

const common = {
  title: outside,
  severity: z.enum(SEVERITIES),
  rule_id: z.string(),
  source: z.enum(FINDING_SOURCES),
  asset_key: z.string(),
  due_at: z.string().nullable(),
};
const verificationSummary = z.object({
  relevant_engine: z.string(),
  closure_mode: z.enum(['auto_all_watched_branches', 'manual_review_only']),
  repository_state: z.enum([
    'open_on_production',
    'awaiting_promotion',
    'clean_all_watched',
    'stale_or_partial_coverage',
    'unwatched',
  ]),
  reopened_at: z.string().nullable(),
  verified_absent_at: z.string().nullable(),
  fresh_review_required: z.boolean(),
  fresh_review_reason: z.string().nullable(),
  shared_remediation_group_key: z.string(),
  shared_remediation_count: z.int(),
  path: outside.nullable(),
});

const finding = z.object({
  ...common,
  id: z.guid(),
  status: z.enum(FINDING_STATUSES),
  overdue: z.boolean(),
  deployment_status: z.enum(DEPLOYMENT_STATUSES).optional(),
  verification_summary: verificationSummary.optional(),
  reachability: findingReachabilitySchema.nullable().optional(),
});
type FindingRow = z.output<typeof finding>;

export const BULK_TRIAGE_MEMBER_STATUSES = ['triaged', 'false_positive', 'open'] as const;
export const BULK_TRIAGE_ADMIN_STATUSES = [
  'triaged',
  'false_positive',
  'accepted_risk',
  'open',
] as const;
export type BulkTriageStatus = (typeof BULK_TRIAGE_ADMIN_STATUSES)[number];
export const BULK_TRIAGE_REASON_MIN = 8;
export const BULK_TRIAGE_REASON_MAX = 500;
export const BULK_TRIAGE_MAX_ITEMS = 100;

export interface BulkTriageDraft {
  readonly finding_id: string;
  readonly title: string;
  readonly severity: FindingRow['severity'];
  readonly current_status: FindingRow['status'];
  readonly rule_id: string;
  readonly asset_key: string;
  readonly status: BulkTriageStatus;
  readonly reason: string;
  readonly review_reference?: string;
  readonly review_evidence?: string;
  readonly reviewer_note?: string;
}

const bulkTriageResultItemSchema = z.object({
  finding_id: z.guid(),
  current_status: z.enum(FINDING_STATUSES).nullable(),
  target_status: z.enum(BULK_TRIAGE_ADMIN_STATUSES),
  allowed: z.boolean(),
  warning: z.string().nullable(),
  admin_bypass_used: z.boolean().optional().default(false),
  exception_review_recorded: z.boolean().optional().default(false),
});
export const bulkTriageResponseSchema = z.object({
  dry_run: z.boolean(),
  total: z.int(),
  allowed_count: z.int(),
  blocked_count: z.int(),
  updated_count: z.int(),
  admin_bypass_used: z.boolean().optional().default(false),
  exception_review_recorded: z.boolean().optional().default(false),
  results: z.array(bulkTriageResultItemSchema),
});
export type BulkTriageResponse = z.output<typeof bulkTriageResponseSchema>;

/**
 * Fills blank draft reasons with a reviewer-entered base reason without overwriting
 * any row that already has an individually authored reason.
 */
export function applyBaseReasonToBlankRows(
  drafts: readonly BulkTriageDraft[],
  baseReason: string
): BulkTriageDraft[] {
  const trimmed = baseReason.trim();
  if (!trimmed) return [...drafts];
  return drafts.map((row) => (row.reason.trim().length === 0 ? { ...row, reason: trimmed } : row));
}

/**
 * Validates that every bulk-triage row has an explicit per-record reason of 8 to 500
 * non-space characters and no duplicate finding IDs.
 */
export function validateBulkTriageDrafts(drafts: readonly BulkTriageDraft[]): {
  valid: boolean;
  invalidIds: string[];
  error: string | null;
} {
  if (drafts.length === 0) {
    return { valid: false, invalidIds: [], error: 'Select at least one finding.' };
  }
  if (drafts.length > BULK_TRIAGE_MAX_ITEMS) {
    return {
      valid: false,
      invalidIds: [],
      error: `Bulk triage supports at most ${BULK_TRIAGE_MAX_ITEMS} findings per batch.`,
    };
  }
  const seen = new Set<string>();
  const invalidIds: string[] = [];
  for (const row of drafts) {
    const key = row.finding_id.toLowerCase();
    if (seen.has(key)) {
      return {
        valid: false,
        invalidIds: [row.finding_id],
        error: 'Duplicate finding ID detected in bulk triage selection.',
      };
    }
    seen.add(key);
    const trimmed = row.reason.trim();
    if (trimmed.length < BULK_TRIAGE_REASON_MIN || trimmed.length > BULK_TRIAGE_REASON_MAX) {
      invalidIds.push(row.finding_id);
    }
  }
  if (invalidIds.length > 0) {
    return {
      valid: false,
      invalidIds,
      error: `Enter an individual review reason (${BULK_TRIAGE_REASON_MIN} to ${BULK_TRIAGE_REASON_MAX} characters) for every selected finding.`,
    };
  }
  return { valid: true, invalidIds: [], error: null };
}
const group = z.object({
  ...common,
  key: z.string(),
  revision: z.string(),
  count: z.int(),
  overdue: z.int(),
  can_apply: z.boolean(),
});
type Group = z.output<typeof group>;
export const SCANNER_FAMILIES = [
  {
    id: 'agent-guard',
    label: 'Agent Guard',
    prefixes: ['agent-guard:', 'agent_guard:'],
    tone: 'signal' as Tone,
  },
  {
    id: 'intent-drift',
    label: 'Intent Drift',
    prefixes: ['intent-drift:', 'intent_drift:'],
    tone: 'warn' as Tone,
  },
  {
    id: 'auth-parity',
    label: 'Auth Parity',
    prefixes: ['auth-parity:', 'auth_parity:'],
    tone: 'stop' as Tone,
  },
  {
    id: 'attack-delta',
    label: 'Attack Delta',
    prefixes: ['attack-delta:', 'attack_delta:'],
    tone: 'signal' as Tone,
  },
  {
    id: 'hndl-pqc',
    label: 'HNDL-PQC',
    prefixes: ['hndl-pqc:', 'hndl:', 'pqc:'],
    tone: 'warn' as Tone,
  },
  {
    id: 'dogfood',
    label: 'Dogfood PTaaS',
    prefixes: ['pentest:panoptes-dogfood'],
    tone: 'neutral' as Tone,
  },
] as const;

export type ScannerFamilyId = (typeof SCANNER_FAMILIES)[number]['id'];

export function scannerFamilyOf(ruleId: string): (typeof SCANNER_FAMILIES)[number] | null {
  const lower = ruleId.toLowerCase();
  for (const family of SCANNER_FAMILIES) {
    if (family.prefixes.some((prefix) => lower.startsWith(prefix))) {
      return family;
    }
  }
  return null;
}

const groupTotals = {
  total_groups: z.int(),
  total_findings: z.int(),
};
const initial = {
  q: '',
  severity: '',
  source: '',
  family: '',
  repo: '',
  branch: '',
  workspace: '',
  status: '',
  overdue: false,
};
type Filters = typeof initial;
type ViewMode = 'groups' | 'all' | 'shared_remediation';
const active = ['open', 'triaged', 'awaiting_promotion'];
const REPO_PATTERN = /^[A-Za-z0-9._:/@+#~=-]{1,295}$/;

export function FindingsScreen({ findingId }: { findingId: string | null }): ReactNode {
  return findingId ? <FindingDetail key={findingId} id={findingId} /> : <List />;
}

function List(): ReactNode {
  const { api } = useApp();
  const route = useListState();
  const history = z
    .object({
      mode: z.enum(['all', 'groups', 'shared_remediation']).optional(),
      q: z.string().max(200).optional(),
      severity: z.enum(SEVERITIES).optional(),
      source: z.enum(FINDING_SOURCES).optional(),
      family: z
        .enum(['agent-guard', 'intent-drift', 'auth-parity', 'attack-delta', 'hndl-pqc', 'dogfood'])
        .optional(),
      status: z.enum(FINDING_STATUSES).optional(),
      repo: z.string().max(295).optional(),
      branch: z.string().max(256).optional(),
      workspace: z.string().max(300).optional(),
      overdue: z.literal('true').optional(),
    })
    .safeParse(route);
  const { mode, overdue, ...saved } = history.data ?? {};
  const viewMode: ViewMode = mode ?? (overdue || saved.workspace ? 'all' : 'groups');
  const all = viewMode !== 'groups';
  const groupShared = viewMode === 'shared_remediation';
  const filters: Filters = {
    q: saved.q ?? '',
    severity: saved.severity ?? '',
    source: saved.source ?? '',
    family: saved.family ?? '',
    repo: saved.repo ?? '',
    branch: saved.branch ?? '',
    workspace: saved.workspace ?? '',
    status: saved.status ?? '',
    overdue: overdue === 'true',
  };
  const [search, setSearch] = useState(filters.q);
  const [repoInput, setRepoInput] = useState(filters.repo);
  const repoInvalid = repoInput.trim() !== '' && !REPO_PATTERN.test(repoInput.trim());
  const draft = search.trim() !== filters.q;
  const write = useAction();
  const resetFocus = useFilterReset();
  const returnTo = useRef<string | null>(null);
  const groups = useRef<HTMLUListElement>(null);
  const result = useRef<HTMLParagraphElement>(null);
  const [selected, select] = useState<Group | null>(null);
  const [notice, setNotice] = useState('');
  const assets = useLoad(
    () =>
      api.call('assets.list', { kind: 'repo', limit: 200 }, pageOf(z.object({ key: z.string() }))),
    'repo-options'
  );
  function apply(patch: Partial<Filters>, nextMode: ViewMode = viewMode): void {
    const next = { ...filters, ...patch };
    const state: Record<string, string> = { mode: nextMode };
    for (const [key, value] of Object.entries(next)) if (value) state[key] = String(value);
    navigate('/findings', { state, replace: true });
    select(null);
    setNotice('');
  }
  const selectedFamily = SCANNER_FAMILIES.find((entry) => entry.id === filters.family) ?? null;
  const params = Object.fromEntries(
    Object.entries(filters).filter(([key, value]) => {
      if (value === '' || value === false) return false;
      if (key === 'family') return false;
      if (!all && key === 'status') return false;
      if (key === 'repo' && typeof value === 'string' && !REPO_PATTERN.test(value)) return false;
      return true;
    })
  );
  if (selectedFamily && !params.q) {
    params.q = selectedFamily.prefixes[0];
  }
  const grouped = useRows('findings.groups', all ? null : params, group, route, groupTotals);
  const individual = useRows('findings.search', all ? params : null, finding, route);
  const savedSnapshot: FindingsFilterSnapshot = {
    repo: repoInvalid ? filters.repo : repoInput.trim(),
    branch: filters.branch,
    workspace: filters.workspace,
    severity: filters.severity as FindingsFilterSnapshot['severity'],
    status: filters.status as FindingsFilterSnapshot['status'],
    source: filters.source as FindingsFilterSnapshot['source'],
    family: filters.family as FindingsFilterSnapshot['family'],
    q: search.trim(),
    overdue: filters.overdue,
    group_by: viewMode,
  };
  useEffect(() => {
    if (notice) result.current?.focus();
  }, [notice]);
  useEffect(() => {
    if (!returnTo.current || selected || grouped.busy) return;
    const button = Array.from(groups.current?.querySelectorAll('button') ?? []).find(
      (node) => node.value === returnTo.current
    );
    button?.focus();
    returnTo.current = null;
  }, [selected, grouped.busy]);
  return (
    <section className={column + ' findings-screen work-surface'} aria-label="Reported findings">
      <ScreenHeader title="Findings">
        <div role="group" aria-label="Finding view" className="option-track">
          <button
            type="button"
            disabled={write.busy}
            aria-pressed={!all}
            onClick={() => apply({}, 'groups')}
          >
            Active groups
          </button>
          <button
            type="button"
            disabled={write.busy}
            aria-pressed={all}
            onClick={() => apply({}, 'all')}
          >
            All findings
          </button>
        </div>
      </ScreenHeader>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (draft) {
            apply({ q: search.trim() });
          } else {
            select(null);
            setNotice('');
            (all ? individual : grouped).reload();
          }
        }}
        aria-label="Filter findings"
      >
        <fieldset className="finding-filters" disabled={write.busy}>
          <div className="finding-tools">
            <div className="finding-search queue-filters">
              <Field label="Title or rule" htmlFor="finding-query">
                <div className="relative">
                  <MagnifyingGlass
                    size={16}
                    aria-hidden="true"
                    className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-muted"
                  />
                  <input
                    id="finding-query"
                    ref={resetFocus.field}
                    type="search"
                    placeholder="Name or rule ID"
                    maxLength={200}
                    className={INPUT}
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                </div>
              </Field>
              <Button type="submit" variant={selected ? 'secondary' : 'primary'}>
                Search
              </Button>
            </div>
            <label className={check + ' overdue-toggle'}>
              <input
                type="checkbox"
                checked={filters.overdue}
                onChange={(e) => apply({ overdue: e.target.checked })}
              />
              Overdue only
            </label>
            <Button
              variant="quiet"
              onClick={resetFocus.clear(() => {
                apply(initial);
                setSearch('');
                setRepoInput('');
              })}
            >
              Reset
            </Button>
          </div>
          <div className="finding-fields queue-filters">
            <Select
              title="Severity"
              name="severity"
              choices={SEVERITIES.toReversed()}
              first="Any severity"
              value={filters.severity}
              set={(severity) => apply({ severity })}
            />
            <Select
              title="Source"
              name="source"
              choices={FINDING_SOURCES}
              first="Any source"
              value={filters.source}
              set={(source) => apply({ source })}
            />
            <Field label="Scanner family" htmlFor="finding-family">
              <select
                id="finding-family"
                className={INPUT}
                value={filters.family}
                onChange={(event) => apply({ family: event.target.value })}
              >
                <option value="">All scanners</option>
                {SCANNER_FAMILIES.map((fam) => (
                  <option key={fam.id} value={fam.id}>
                    {fam.label}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Repository" htmlFor="finding-repo">
              <input
                id="finding-repo"
                list="finding-options"
                className={INPUT}
                placeholder="Any repo"
                maxLength={295}
                pattern="[A-Za-z0-9._:\/@+#~=\-]+"
                value={repoInput}
                onChange={(e) => {
                  const raw = e.target.value;
                  setRepoInput(raw);
                  const trimmed = raw.trim();
                  if (trimmed === '' || REPO_PATTERN.test(trimmed)) {
                    apply({ repo: trimmed });
                  }
                }}
              />
              <datalist id="finding-options">
                {assets.data?.items
                  .filter((a) => a.key.startsWith('repo:'))
                  .map((a) => (
                    <option value={a.key.slice(5)} key={a.key} />
                  ))}
              </datalist>
            </Field>
            <Field label="Branch" htmlFor="finding-branch">
              <input
                id="finding-branch"
                className={INPUT}
                placeholder="Any branch"
                maxLength={256}
                value={filters.branch}
                onChange={(event) => apply({ branch: event.target.value.trim() })}
              />
            </Field>
            <Field label="Workspace" htmlFor="finding-workspace">
              <input
                id="finding-workspace"
                className={INPUT}
                placeholder="Any path"
                maxLength={300}
                value={filters.workspace}
                onChange={(event) => apply({ workspace: event.target.value })}
              />
            </Field>
            {all ? (
              <Select
                title="Status"
                name="status"
                choices={FINDING_STATUSES}
                first="Any status"
                value={filters.status}
                set={(status) => apply({ status })}
              />
            ) : null}
          </div>
          <FindingsSavedViews
            current={savedSnapshot}
            disabled={write.busy}
            onApply={(def) => {
              setSearch(def.q);
              setRepoInput(def.repo);
              apply(
                {
                  repo: def.repo,
                  branch: def.branch,
                  workspace: def.workspace,
                  severity: def.severity,
                  status: def.status,
                  source: def.source,
                  family: def.family,
                  q: def.q,
                  overdue: def.overdue,
                },
                def.group_by
              );
            }}
          />
          {repoInvalid ? (
            <p className={hint} role="status">
              Repository names use letters, numbers, and / . _ - without spaces.
            </p>
          ) : null}
          {draft ? (
            <p className={hint} role="status">
              Choose Search to apply the edited text. Results still use the last search.
            </p>
          ) : null}
          {assets.error ? (
            <p className={hint}>Suggestions unavailable. Enter a repository name to filter.</p>
          ) : null}
        </fieldset>
      </form>
      {notice ? (
        <p role="status" ref={result} tabIndex={-1} className="text-sm text-success">
          {notice}
        </p>
      ) : null}
      {all ? (
        <FindingRows
          page={individual}
          filtered={Object.keys(params).length > 0}
          onBulkCommitted={(message) => {
            setNotice(message);
            individual.reload();
          }}
          groupShared={groupShared}
          onToggleGroupShared={(checked) => apply({}, checked ? 'shared_remediation' : 'all')}
        />
      ) : selected ? (
        <Selected
          key={selected.key + selected.revision}
          item={selected}
          draft={draft}
          write={write}
          filters={params}
          close={() => {
            returnTo.current = selected.key;
            select(null);
          }}
          changed={(message) => {
            setNotice(message);
            select(null);
            grouped.reload();
          }}
        />
      ) : (
        <>
          {grouped.state ??
            (grouped.empty ? (
              <Empty filtered={!!Object.keys(params).length} />
            ) : (
              <>
                <ResultLine
                  size={grouped.items.length}
                  pageIndex={grouped.pageIndex}
                  pageSize={grouped.pageSize}
                  totalGroups={grouped.data?.total_groups}
                  totalFindings={grouped.data?.total_findings}
                  grouped
                />
                <ul
                  className={rows + ' work-list'}
                  ref={(node) => {
                    groups.current = node;
                    grouped.pageStart(node);
                  }}
                  aria-label="Active groups"
                >
                  {grouped.items.map((item) => (
                    <li key={item.key}>
                      <button
                        type="button"
                        value={item.key}
                        onClick={() => {
                          write.reset();
                          setNotice('');
                          select(item);
                        }}
                        className="finding-entry finding-group"
                      >
                        <Mark value={item.severity} />
                        <span className="work-title">
                          <span className="work-name">
                            <Text value={item.title} />
                          </span>
                          <span className="work-meta">
                            {(() => {
                              const fam = scannerFamilyOf(item.rule_id);
                              return fam ? (
                                <StatusPill tone={fam.tone}>{fam.label}</StatusPill>
                              ) : null;
                            })()}
                            <span className="finding-source">{label(item.source)}</span>
                            <code className="finding-asset">{item.asset_key}</code>
                            <code className="finding-rule">{item.rule_id}</code>
                          </span>
                        </span>
                        <span className="finding-count">
                          <span>{item.count} active</span>
                          {item.overdue ? (
                            <span className="text-danger">{item.overdue} overdue</span>
                          ) : null}
                        </span>
                        <Deadline date={item.due_at} late={item.overdue > 0} />
                        <CaretRight size={16} aria-hidden="true" />
                      </button>
                    </li>
                  ))}
                </ul>
              </>
            ))}
          {grouped.pager}
        </>
      )}
    </section>
  );
}

function ResultLine({
  size,
  pageIndex = 0,
  pageSize = 20,
  totalGroups,
  totalFindings,
  grouped = false,
}: {
  size: number;
  pageIndex?: number;
  pageSize?: number;
  totalGroups?: number | undefined;
  totalFindings?: number | undefined;
  grouped?: boolean;
}) {
  const summary = formatFindingsResultSummary({
    pageCount: size,
    pageIndex,
    pageSize,
    totalGroups,
    totalFindings,
    grouped,
  });
  return (
    <div className="finding-result">
      <span>
        <strong>{summary}</strong>
      </span>
      <span>Highest severity first</span>
    </div>
  );
}

function Empty({ filtered }: { filtered: boolean }): ReactNode {
  return (
    <div className={card + ' flex flex-col gap-2 text-sm text-muted'}>
      <p>
        {filtered
          ? 'No findings match the selected filters.'
          : 'No matching reports yet. Run panoptes scan --engines agent-guard,intent-drift,auth-parity,attack-delta,hndl-pqc or panoptes dogfood to generate SARIF reports.'}
      </p>
      <div className="flex flex-wrap gap-3">
        <Link to="/intake" className={actionLink}>
          Open report intake
        </Link>
        <Link to="/repositories" className={actionLink}>
          View scanner engines
        </Link>
      </div>
    </div>
  );
}
function FindingRowItem({
  item,
  returnState,
  selectable = false,
  selected = false,
  onToggleSelect,
}: {
  item: FindingRow;
  returnState: Record<string, string>;
  selectable?: boolean;
  selected?: boolean;
  onToggleSelect?: (item: FindingRow) => void;
}): ReactNode {
  const deploy = deploymentPill(item.deployment_status);
  const summary = item.verification_summary;
  const fam = scannerFamilyOf(item.rule_id);
  return (
    <li className="finding-entry">
      <div className="work-level">
        {selectable && onToggleSelect ? (
          <input
            type="checkbox"
            checked={selected}
            aria-label={`Select finding ${item.title.text}`}
            onChange={() => onToggleSelect(item)}
          />
        ) : null}
        <Mark value={item.severity} />
        <FindingStatusBadge status={item.status} />
      </div>
      <div className="work-title">
        <Link
          to={`/findings/${item.id}`}
          state={{ ...returnState, origin: 'findings' }}
          className="work-name"
        >
          <Text value={item.title} />
        </Link>
        <div className="work-meta">
          {deploy ? (
            <span title={deploy.title}>
              <StatusPill tone={deploy.tone} dot>
                {deploy.label}
              </StatusPill>
            </span>
          ) : null}
          {summary?.fresh_review_required ? (
            <span title={summary.fresh_review_reason ?? 'False positive requires fresh review'}>
              <StatusPill tone="warn">Fresh review</StatusPill>
            </span>
          ) : null}
          {summary?.reopened_at ? <StatusPill tone="stop">Reopened</StatusPill> : null}
          {summary && summary.shared_remediation_count > 1 ? (
            <StatusPill tone="signal">{summary.shared_remediation_count} shared paths</StatusPill>
          ) : null}
          <ReachabilityBadge reachability={item.reachability} />
          {fam ? <StatusPill tone={fam.tone}>{fam.label}</StatusPill> : null}
          <span className="finding-source">{label(item.source)}</span>
          <code className="finding-asset">{item.asset_key}</code>
          <code className="finding-rule">{item.rule_id}</code>
          {summary?.path ? (
            <code className="finding-path">
              <Text value={summary.path} />
            </code>
          ) : null}
          <code title={item.id}>ID {shortId(item.id)}</code>
        </div>
      </div>
      <Deadline date={item.due_at} late={item.overdue} />
    </li>
  );
}

export function BulkTriageDialog({
  open,
  drafts,
  onChangeDrafts,
  onClose,
  onCommitted,
}: {
  open: boolean;
  drafts: readonly BulkTriageDraft[];
  onChangeDrafts: (next: BulkTriageDraft[]) => void;
  onClose: () => void;
  onCommitted: (message: string) => void;
}): ReactNode {
  const { api, account } = useApp();
  const isAdmin = account.role === 'admin';
  const allowedStatuses: readonly BulkTriageStatus[] = isAdmin
    ? BULK_TRIAGE_ADMIN_STATUSES
    : BULK_TRIAGE_MEMBER_STATUSES;
  const [defaultStatus, setDefaultStatus] = useState<BulkTriageStatus>('triaged');
  const [baseReason, setBaseReason] = useState('');
  const [preview, setPreview] = useState<BulkTriageResponse | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const previewAction = useAction();
  const submitAction = useAction();
  const busy = previewAction.busy || submitAction.busy;

  const checkResult = validateBulkTriageDrafts(drafts);
  const invalidSet = new Set(checkResult.invalidIds);
  const previewById = new Map(
    (preview?.results ?? []).map((entry) => [entry.finding_id.toLowerCase(), entry])
  );

  function updateDrafts(next: BulkTriageDraft[]): void {
    setPreview(null);
    setValidationError(null);
    previewAction.reset();
    submitAction.reset();
    onChangeDrafts(next);
  }

  function applyStatusToAll(): void {
    updateDrafts(drafts.map((row) => ({ ...row, status: defaultStatus })));
  }

  function applyBaseToBlanks(): void {
    if (!baseReason.trim()) {
      setValidationError('Enter a base reason before applying to blank rows.');
      return;
    }
    updateDrafts(applyBaseReasonToBlankRows(drafts, baseReason));
  }

  function buildPayload(dryRun: boolean) {
    return {
      dry_run: dryRun,
      items: drafts.map((row) => ({
        finding_id: row.finding_id,
        status: row.status,
        reason: row.reason.trim(),
        ...(row.review_reference?.trim() ? { review_reference: row.review_reference.trim() } : {}),
        ...(row.review_evidence?.trim() ? { review_evidence: row.review_evidence.trim() } : {}),
        ...(row.reviewer_note?.trim() ? { reviewer_note: row.reviewer_note.trim() } : {}),
      })),
    };
  }

  function runPreview(): void {
    const check = validateBulkTriageDrafts(drafts);
    if (!check.valid) {
      setValidationError(check.error);
      return;
    }
    setValidationError(null);
    submitAction.reset();
    previewAction.run(async () => {
      const response = await api.call(
        'findings.bulk_triage',
        buildPayload(true),
        bulkTriageResponseSchema
      );
      setPreview(response);
      return response.blocked_count > 0
        ? `Preview complete: ${response.allowed_count} allowed, ${response.blocked_count} blocked.`
        : `Preview ready: ${response.allowed_count} of ${response.total} findings can be updated.`;
    });
  }

  function submitBulk(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    const check = validateBulkTriageDrafts(drafts);
    if (!check.valid) {
      setValidationError(check.error);
      return;
    }
    if (preview && preview.blocked_count > 0) {
      setValidationError(
        'Resolve or remove blocked rows from the preview before committing bulk triage.'
      );
      return;
    }
    setValidationError(null);
    submitAction.run(async () => {
      const response = await api.call(
        'findings.bulk_triage',
        buildPayload(false),
        bulkTriageResponseSchema
      );
      setPreview(null);
      setBaseReason('');
      onCommitted(
        `Updated ${response.updated_count} ${response.updated_count === 1 ? 'finding' : 'findings'} with individual review reasons.`
      );
    });
  }

  return (
    <Dialog
      open={open}
      title={`Reviewed bulk triage (${drafts.length})`}
      onClose={() => {
        if (!busy) {
          setPreview(null);
          setValidationError(null);
          onClose();
        }
      }}
    >
      <form className="ph-no-capture flex flex-col gap-4" onSubmit={submitBulk}>
        <p className="text-xs leading-5 text-muted">
          Review and confirm an explicit per-record reason ({BULK_TRIAGE_REASON_MIN} to{' '}
          {BULK_TRIAGE_REASON_MAX} characters) for each finding.{' '}
          {isAdmin
            ? 'Administrators may record triaged, false positive, accepted risk (when dual-review is off), or open.'
            : 'Members may bulk-triage triaged, false positive, or open; risk acceptance requires an administrator.'}
        </p>

        <div className="grid gap-3 rounded-[var(--radius-control)] border border-line bg-page p-3 sm:grid-cols-2">
          <div className="flex flex-col gap-2">
            <Field label="Default target status" htmlFor="bulk-default-status">
              <select
                id="bulk-default-status"
                className={INPUT}
                disabled={busy}
                value={defaultStatus}
                onChange={(e) => setDefaultStatus(e.target.value as BulkTriageStatus)}
              >
                {allowedStatuses.map((statusValue) => (
                  <option key={statusValue} value={statusValue}>
                    {label(statusValue)}
                  </option>
                ))}
              </select>
            </Field>
            <Button type="button" disabled={busy || drafts.length === 0} onClick={applyStatusToAll}>
              Apply status to all
            </Button>
          </div>
          <div className="flex flex-col gap-2">
            <Field label="Base reason for blank rows" htmlFor="bulk-base-reason">
              <input
                id="bulk-base-reason"
                className={INPUT}
                disabled={busy}
                maxLength={BULK_TRIAGE_REASON_MAX}
                placeholder="Optional starting note for blank rows only"
                value={baseReason}
                onChange={(e) => setBaseReason(e.target.value)}
              />
            </Field>
            <Button
              type="button"
              disabled={busy || drafts.length === 0 || !baseReason.trim()}
              onClick={applyBaseToBlanks}
            >
              Apply base reason to blank rows
            </Button>
          </div>
        </div>

        <ul
          className="flex max-h-96 flex-col gap-3 overflow-y-auto pr-1"
          aria-label="Selected findings for bulk triage"
        >
          {drafts.map((row) => {
            const previewRow = previewById.get(row.finding_id.toLowerCase());
            const invalidReason = invalidSet.has(row.finding_id);
            const reasonLen = row.reason.trim().length;
            return (
              <li
                key={row.finding_id}
                className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-line bg-surface p-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <Mark value={row.severity} />
                    <FindingStatusBadge status={row.current_status} />
                    <span className="font-semibold text-ink">
                      <Text value={{ untrusted: true, text: row.title }} />
                    </span>
                    <code className="text-muted" title={row.finding_id}>
                      {shortId(row.finding_id)}
                    </code>
                    <code className="text-muted">{row.rule_id}</code>
                  </div>
                  <Button
                    type="button"
                    variant="quiet"
                    disabled={busy}
                    onClick={() =>
                      updateDrafts(drafts.filter((item) => item.finding_id !== row.finding_id))
                    }
                  >
                    Remove
                  </Button>
                </div>

                <div className="grid gap-2 sm:grid-cols-[minmax(0,11rem)_minmax(0,1fr)]">
                  <Field label="Target status" htmlFor={`bulk-status-${row.finding_id}`}>
                    <select
                      id={`bulk-status-${row.finding_id}`}
                      className={INPUT}
                      disabled={busy}
                      value={row.status}
                      onChange={(e) => {
                        const nextStatus = e.target.value as BulkTriageStatus;
                        updateDrafts(
                          drafts.map((item) =>
                            item.finding_id === row.finding_id
                              ? { ...item, status: nextStatus }
                              : item
                          )
                        );
                      }}
                    >
                      {allowedStatuses.map((statusValue) => (
                        <option key={statusValue} value={statusValue}>
                          {label(statusValue)}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label="Per-record review reason" htmlFor={`bulk-reason-${row.finding_id}`}>
                    <textarea
                      id={`bulk-reason-${row.finding_id}`}
                      className={INPUT + ' py-1.5'}
                      rows={2}
                      disabled={busy}
                      maxLength={BULK_TRIAGE_REASON_MAX}
                      aria-invalid={invalidReason}
                      placeholder="Explain why this specific finding receives this decision (min 8 chars)"
                      value={row.reason}
                      onChange={(e) => {
                        const nextReason = e.target.value;
                        updateDrafts(
                          drafts.map((item) =>
                            item.finding_id === row.finding_id
                              ? { ...item, reason: nextReason }
                              : item
                          )
                        );
                      }}
                    />
                    <span className={invalidReason ? 'text-danger' : 'text-muted'}>
                      {reasonLen} / {BULK_TRIAGE_REASON_MAX} characters
                      {reasonLen < BULK_TRIAGE_REASON_MIN
                        ? ` (${BULK_TRIAGE_REASON_MIN} minimum required)`
                        : ''}
                    </span>
                  </Field>
                </div>

                {isAdmin && row.status === 'accepted_risk' ? (
                  <div className="grid gap-2 rounded-[var(--radius-control)] border border-line bg-page p-2 sm:grid-cols-2">
                    <Field
                      label="Exception-review reference (optional for admin bypass)"
                      htmlFor={`bulk-ref-${row.finding_id}`}
                    >
                      <input
                        id={`bulk-ref-${row.finding_id}`}
                        className={INPUT}
                        disabled={busy}
                        maxLength={120}
                        placeholder="e.g. EXC-2026-014"
                        value={row.review_reference ?? ''}
                        onChange={(e) => {
                          const nextRef = e.target.value;
                          updateDrafts(
                            drafts.map((item) =>
                              item.finding_id === row.finding_id
                                ? { ...item, review_reference: nextRef }
                                : item
                            )
                          );
                        }}
                      />
                    </Field>
                    <Field
                      label="Exception-review evidence / note (optional)"
                      htmlFor={`bulk-evidence-${row.finding_id}`}
                    >
                      <input
                        id={`bulk-evidence-${row.finding_id}`}
                        className={INPUT}
                        disabled={busy}
                        maxLength={500}
                        placeholder="Compensating control or ticket summary (blank still allowed)"
                        value={row.review_evidence ?? ''}
                        onChange={(e) => {
                          const nextEv = e.target.value;
                          updateDrafts(
                            drafts.map((item) =>
                              item.finding_id === row.finding_id
                                ? { ...item, review_evidence: nextEv }
                                : item
                            )
                          );
                        }}
                      />
                    </Field>
                  </div>
                ) : null}

                {previewRow ? (
                  <div className="flex flex-wrap items-center gap-2 border-t border-line pt-2">
                    <StatusPill tone={previewRow.allowed ? 'go' : 'stop'} dot>
                      {previewRow.allowed ? 'Allowed' : 'Blocked'}
                    </StatusPill>
                    {previewRow.admin_bypass_used ? (
                      <StatusPill tone={previewRow.exception_review_recorded ? 'go' : 'warn'}>
                        {previewRow.exception_review_recorded
                          ? 'Admin bypass + review evidence'
                          : 'Admin bypass (no extra review ref)'}
                      </StatusPill>
                    ) : null}
                    <span className="font-mono text-muted">
                      {previewRow.current_status ?? 'missing'} -&gt; {previewRow.target_status}
                    </span>
                    {previewRow.warning ? (
                      <span className={previewRow.allowed ? 'text-accent' : 'text-danger'}>
                        {previewRow.warning}
                      </span>
                    ) : null}
                  </div>
                ) : null}
              </li>
            );
          })}
        </ul>

        {validationError ? (
          <p role="alert" className="text-sm text-danger">
            {validationError}
          </p>
        ) : null}
        {previewAction.feedback}
        {submitAction.feedback}

        <div className="flex flex-wrap justify-end gap-2 border-t border-line pt-3">
          <Button type="button" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="button"
            disabled={busy || drafts.length === 0}
            busy={previewAction.busy}
            busyLabel="Previewing..."
            onClick={runPreview}
          >
            Preview changes
          </Button>
          <Button
            type="submit"
            variant="primary"
            busy={submitAction.busy}
            busyLabel="Applying..."
            disabled={busy || !checkResult.valid || (preview !== null && preview.blocked_count > 0)}
          >
            Confirm &amp; apply ({drafts.length})
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function FindingRows({
  page,
  filtered,
  onBulkCommitted,
  groupShared: controlledShared,
  onToggleGroupShared,
}: {
  page: ReturnType<typeof useRows<typeof finding>>;
  filtered: boolean;
  onBulkCommitted?: (message: string) => void;
  groupShared?: boolean;
  onToggleGroupShared?: (next: boolean) => void;
}): ReactNode {
  const returnState = useListState();
  const [localShared, setLocalShared] = useState(false);
  const groupShared = controlledShared ?? localShared;
  const setGroupShared = onToggleGroupShared ?? setLocalShared;
  const [selectedDrafts, setSelectedDrafts] = useState<BulkTriageDraft[]>([]);
  const [bulkOpen, setBulkOpen] = useState(false);
  const allowBulk = onBulkCommitted !== undefined;
  const selectedIds = new Set(selectedDrafts.map((item) => item.finding_id));

  function toggleRow(item: FindingRow): void {
    setSelectedDrafts((current) => {
      if (current.some((entry) => entry.finding_id === item.id)) {
        return current.filter((entry) => entry.finding_id !== item.id);
      }
      if (current.length >= BULK_TRIAGE_MAX_ITEMS) return current;
      return [
        ...current,
        {
          finding_id: item.id,
          title: item.title.text,
          severity: item.severity,
          current_status: item.status,
          rule_id: item.rule_id,
          asset_key: item.asset_key,
          status: 'triaged',
          reason: '',
        },
      ];
    });
  }

  function selectAllOnPage(): void {
    setSelectedDrafts((current) => {
      const existing = new Set(current.map((entry) => entry.finding_id));
      const additions: BulkTriageDraft[] = [];
      for (const item of page.items) {
        if (existing.has(item.id)) continue;
        if (current.length + additions.length >= BULK_TRIAGE_MAX_ITEMS) break;
        additions.push({
          finding_id: item.id,
          title: item.title.text,
          severity: item.severity,
          current_status: item.status,
          rule_id: item.rule_id,
          asset_key: item.asset_key,
          status: 'triaged',
          reason: '',
        });
      }
      return [...current, ...additions];
    });
  }

  const sharedBuckets = (() => {
    if (!groupShared) return [];
    const byKey = new Map<string, { key: string; totalCount: number; items: FindingRow[] }>();
    for (const item of page.items) {
      const key =
        item.verification_summary?.shared_remediation_group_key ??
        `${item.asset_key}|${item.rule_id}`;
      const existing = byKey.get(key);
      const total = item.verification_summary?.shared_remediation_count ?? 1;
      if (existing) {
        existing.items.push(item);
        existing.totalCount = Math.max(existing.totalCount, total, existing.items.length);
      } else {
        byKey.set(key, { key, totalCount: Math.max(1, total), items: [item] });
      }
    }
    return [...byKey.values()];
  })();

  return (
    <>
      {page.state ??
        (page.empty ? (
          <Empty filtered={filtered} />
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <ResultLine size={page.items.length} />
              <div className="flex flex-wrap items-center gap-2">
                {allowBulk ? (
                  <>
                    <Button type="button" variant="quiet" onClick={selectAllOnPage}>
                      Select page
                    </Button>
                    {selectedDrafts.length > 0 ? (
                      <Button type="button" variant="quiet" onClick={() => setSelectedDrafts([])}>
                        Clear ({selectedDrafts.length})
                      </Button>
                    ) : null}
                    <Button
                      type="button"
                      variant="primary"
                      disabled={selectedDrafts.length === 0}
                      onClick={() => setBulkOpen(true)}
                    >
                      Reviewed bulk triage ({selectedDrafts.length})
                    </Button>
                  </>
                ) : null}
                <label className={check}>
                  <input
                    type="checkbox"
                    checked={groupShared}
                    onChange={(e) => setGroupShared(e.target.checked)}
                  />
                  Group by shared remediation
                </label>
              </div>
            </div>
            {groupShared ? (
              <ul
                ref={page.pageStart}
                className={column + ' list-none p-0'}
                aria-label="Shared remediation groups"
              >
                {sharedBuckets.map((bucket) => (
                  <li key={bucket.key}>
                    <section className={card + ' text-sm'}>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <code className="font-semibold">{bucket.key}</code>
                          <StatusPill tone="signal">
                            {bucket.totalCount} {bucket.totalCount === 1 ? 'path' : 'paths'} total
                          </StatusPill>
                          {bucket.totalCount > bucket.items.length ? (
                            <span className="text-xs text-muted">
                              ({bucket.items.length} on this page)
                            </span>
                          ) : null}
                        </div>
                      </div>
                      <ul className={rows + ' work-list'} aria-label={`Paths for ${bucket.key}`}>
                        {bucket.items.map((item) => (
                          <FindingRowItem
                            key={item.id}
                            item={item}
                            returnState={returnState}
                            selectable={allowBulk}
                            selected={selectedIds.has(item.id)}
                            onToggleSelect={toggleRow}
                          />
                        ))}
                      </ul>
                    </section>
                  </li>
                ))}
              </ul>
            ) : (
              <ul ref={page.pageStart} className={rows + ' work-list'} aria-label="Findings">
                {page.items.map((item) => (
                  <FindingRowItem
                    key={item.id}
                    item={item}
                    returnState={returnState}
                    selectable={allowBulk}
                    selected={selectedIds.has(item.id)}
                    onToggleSelect={toggleRow}
                  />
                ))}
              </ul>
            )}
          </>
        ))}
      {page.pager}
      {allowBulk ? (
        <BulkTriageDialog
          open={bulkOpen}
          drafts={selectedDrafts}
          onChangeDrafts={setSelectedDrafts}
          onClose={() => setBulkOpen(false)}
          onCommitted={(message) => {
            setBulkOpen(false);
            setSelectedDrafts([]);
            onBulkCommitted(message);
          }}
        />
      ) : null}
    </>
  );
}

function Selected({
  item,
  draft,
  write,
  filters,
  close,
  changed,
}: {
  item: Group;
  draft: boolean;
  write: ReturnType<typeof useAction>;
  filters: object;
  close: () => void;
  changed: (message: string) => void;
}): ReactNode {
  const { api } = useApp();
  const members = useRows(
    'findings.search',
    { ...filters, group: item.key, status: active },
    finding
  );
  const stale = write.error === 'conflict';
  const ready = !draft && !members.state && !members.empty && !stale;
  const [action, setAction] = useState('assign');
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
  }, []);
  const [problem, setProblem] = useState('');
  function submit(e: FormEvent<HTMLFormElement>): void {
    const data = form(e);
    if (!ready) return;
    const body = field(data, 'body');
    if ((action === 'comment' || action === 'status') && !body) {
      setProblem('Enter a note before saving.');
      e.currentTarget.querySelector('textarea')?.focus();
      return;
    }
    const change =
      action === 'status'
        ? { action, status: field(data, 'status'), reason: body }
        : action === 'comment'
          ? { action, body }
          : { action };
    void write.run(async () => {
      const { count } = await api.call(
        'findings.group_action',
        { filters, key: item.key, revision: item.revision, change },
        z.object({ count: z.int() })
      );
      changed(`Updated ${count} matching ${count === 1 ? 'finding' : 'findings'}.`);
    });
  }
  return (
    <div className={column}>
      <div className="finding-selection">
        <h2 ref={heading} tabIndex={-1}>
          {item.rule_id}
        </h2>
        <Button onClick={close} disabled={write.busy}>
          Back to groups
        </Button>
      </div>
      <div className="finding-selection-grid">
        <div className={column}>
          <FindingRows page={members} filtered />
        </div>
        {item.can_apply ? (
          <form
            className={card + ' work-group-action'}
            onSubmit={submit}
            onChange={() => {
              setProblem('');
              if (!stale) write.reset();
            }}
          >
            <h3 className="font-semibold">
              Change {item.count} matching {item.count === 1 ? 'finding' : 'findings'}
            </h3>
            <p className={hint}>This changes matching findings on every page.</p>
            <fieldset disabled={write.busy} className={column}>
              <Field label="Group action" htmlFor="group-action">
                <select
                  id="group-action"
                  className={INPUT}
                  value={action}
                  onChange={(e) => setAction(e.target.value)}
                >
                  <option value="assign">Assign to me</option>
                  <option value="clear">Clear owner</option>
                  <option value="status">Change status</option>
                  <option value="comment">Add comment</option>
                </select>
              </Field>
              {action === 'status' ? (
                <Select title="Group status" name="status" choices={decisions} />
              ) : null}
              {action === 'status' || action === 'comment' ? (
                <TextArea
                  problem={problem}
                  title={action === 'status' ? 'Reason' : 'Comment'}
                  name="body"
                />
              ) : null}
            </fieldset>
            {write.feedback}
            {draft ? (
              <p className={hint}>
                Apply the edited search or restore the previous text before changing this group.
              </p>
            ) : null}
            {stale || members.empty ? (
              <Button
                className="self-start"
                onClick={() => changed('Group refreshed. Review its members before trying again.')}
              >
                Refresh group
              </Button>
            ) : null}
            <Button
              className="self-start"
              type="submit"
              variant="primary"
              busy={write.busy}
              disabled={!ready}
              busyLabel="Applying..."
            >
              Apply to matching findings
            </Button>
          </form>
        ) : (
          <p className={hint}>Narrow the filters to 500 or fewer to change a group.</p>
        )}
      </div>
    </div>
  );
}
