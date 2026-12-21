import { useFilterReset } from './filter-reset.js';
import { CaretRight, MagnifyingGlass } from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useEffect, useRef, useState } from 'react';
import './work-list.css';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { FINDING_SOURCES, FINDING_STATUSES, SEVERITIES, label } from '../enums.js';
import { shortId } from '../format.js';
import { useLoad } from '../load.js';
import { navigate } from '../navigation.js';
import { Button, Field, INPUT, Link, Mark, ScreenHeader, Text, useApp } from '../ui.js';
import { DEPLOYMENT_STATUSES, deploymentPill } from './desktop-feeds-api.js';
import { FindingStatusBadge } from './finding-status.js';
import { FindingDetail, decisions } from './findings-detail.js';
import { StatusPill, type Tone } from './parity-ui.js';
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
});
type FindingRow = z.output<typeof finding>;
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

const initial = {
  q: '',
  severity: '',
  source: '',
  family: '',
  repo: '',
  workspace: '',
  status: '',
  overdue: false,
};
type Filters = typeof initial;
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
      mode: z.enum(['all', 'groups']).optional(),
      q: z.string().max(200).optional(),
      severity: z.enum(SEVERITIES).optional(),
      source: z.enum(FINDING_SOURCES).optional(),
      family: z
        .enum(['agent-guard', 'intent-drift', 'auth-parity', 'attack-delta', 'hndl-pqc', 'dogfood'])
        .optional(),
      status: z.enum(FINDING_STATUSES).optional(),
      repo: z.string().max(295).optional(),
      workspace: z.string().max(300).optional(),
      overdue: z.literal('true').optional(),
    })
    .safeParse(route);
  const { mode, overdue, ...saved } = history.data ?? {};
  const all = mode ? mode === 'all' : !!(overdue || saved.workspace);
  const filters: Filters = {
    q: saved.q ?? '',
    severity: saved.severity ?? '',
    source: saved.source ?? '',
    family: saved.family ?? '',
    repo: saved.repo ?? '',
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
  function apply(patch: Partial<Filters>, showAll = all): void {
    const next = { ...filters, ...patch };
    const state: Record<string, string> = { mode: showAll ? 'all' : 'groups' };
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
  const grouped = useRows('findings.groups', all ? null : params, group, route);
  const individual = useRows('findings.search', all ? params : null, finding, route);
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
            onClick={() => apply({}, false)}
          >
            Active groups
          </button>
          <button
            type="button"
            disabled={write.busy}
            aria-pressed={all}
            onClick={() => apply({}, true)}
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
        <FindingRows page={individual} filtered={Object.keys(params).length > 0} />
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
                <ResultLine size={grouped.items.length} grouped />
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

function ResultLine({ size, grouped = false }: { size: number; grouped?: boolean }) {
  const name = grouped ? 'group' : 'finding';
  return (
    <div className="finding-result">
      <span>
        <strong>{size.toLocaleString()}</strong> {name}
        {size === 1 ? '' : 's'} on this page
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
}: {
  item: FindingRow;
  returnState: Record<string, string>;
}): ReactNode {
  const deploy = deploymentPill(item.deployment_status);
  const summary = item.verification_summary;
  const fam = scannerFamilyOf(item.rule_id);
  return (
    <li className="finding-entry">
      <div className="work-level">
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

function FindingRows({
  page,
  filtered,
}: {
  page: ReturnType<typeof useRows<typeof finding>>;
  filtered: boolean;
}): ReactNode {
  const returnState = useListState();
  const [groupShared, setGroupShared] = useState(false);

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
              <label className={check}>
                <input
                  type="checkbox"
                  checked={groupShared}
                  onChange={(e) => setGroupShared(e.target.checked)}
                />
                Group by shared remediation
              </label>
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
                          <FindingRowItem key={item.id} item={item} returnState={returnState} />
                        ))}
                      </ul>
                    </section>
                  </li>
                ))}
              </ul>
            ) : (
              <ul ref={page.pageStart} className={rows + ' work-list'} aria-label="Findings">
                {page.items.map((item) => (
                  <FindingRowItem key={item.id} item={item} returnState={returnState} />
                ))}
              </ul>
            )}
          </>
        ))}
      {page.pager}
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
