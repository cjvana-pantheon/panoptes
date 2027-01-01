// Deep audit workbench (deep_audit.plan, deep_audit.launch, deep_audit.runs, deep_audit.findings).
// Dry-run deterministic unit planning, admin budgeted launches, run ledger with spend vs budget,
// and finding verdict triage (confirmed / primitive / refuted / not_security / unclear) with model provenance.
import { ArrowClockwise, ArrowSquareOut, Play, ShieldCheck } from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useEffect, useId, useState } from 'react';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { SEVERITIES, label } from '../enums.js';
import { formatTime, shortCommit, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { useHistoryState } from '../navigation.js';
import {
  Button,
  DataCell,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  Pager,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { outside, useAction } from './workflow-ui.js';
import { isRepoName, isValidBranchName } from './form-validation.js';
import {
  KpiStrip,
  StatusPill,
  formatMicros,
  kpi,
  loadAllRepos,
  onSelectableRowKeyDown,
} from './parity-ui.js';
import { refreshSpendMeter } from './spend-meter.js';
import { CiPoliciesPanel } from './ci-policies.js';
import './parity.css';

const VERDICTS = ['confirmed', 'primitive', 'refuted', 'not_security', 'unclear'] as const;

const planSchema = z.object({
  repo: z.string(),
  branch: z.string(),
  skill_commit: z.string(),
  skill_version: z.string(),
  source: z.string(),
  budget_micros: z.int(),
  total_units: z.int(),
  stale_units: z.int(),
  unchanged_units: z.int(),
  selected_units: z.int(),
  skipped_budget_units: z.int(),
  reserved_verify_sessions: z.int(),
  estimated_review_micros: z.int(),
  estimated_verify_micros: z.int(),
  estimated_total_micros: z.int(),
  units: z.array(
    z.object({
      unit_id: z.string(),
      files: outside,
      file_count: z.int(),
      bytes: z.int(),
      blob_hash: z.string(),
      stale: z.boolean(),
      risk_score: z.int(),
      risk_reasons: outside,
      decision: z.enum(['selected', 'skipped_unchanged', 'skipped_budget']),
    })
  ),
});

const runSchema = z.object({
  id: z.guid(),
  repo: z.string(),
  branch: z.string(),
  commit: z.string().nullable(),
  mode: z.enum(['unit', 'diff']),
  pr_number: z.int().nullable(),
  budget_micros: z.int(),
  spent_micros: z.int(),
  units_planned: z.int(),
  units_reviewed: z.int(),
  state: z.string(),
  model_profile: z.string(),
  skill_commit: z.string(),
  skill_version: z.string(),
  created_at: z.string(),
  finished_at: z.string().nullable(),
  units_unchanged: z.int(),
  units_skipped_budget: z.int(),
  units_failed: z.int(),
  findings_confirmed: z.int(),
  findings_primitive: z.int(),
  findings_refuted: z.int(),
  findings_not_security: z.int(),
  findings_unclear: z.int(),
});

const auditFindingSchema = z.object({
  id: z.guid(),
  run_id: z.guid(),
  unit_id: z.string(),
  finding_id: z.guid().nullable(),
  verdict: z.enum(VERDICTS),
  severity: z.enum(SEVERITIES),
  confidence: z.enum(['high', 'medium', 'low']),
  title: outside,
  file_path: outside,
  evidence: outside,
  model_call_id: z.guid(),
  verify_call_id: z.guid().nullable(),
  created_at: z.string(),
  repo: z.string(),
  branch: z.string(),
  mode: z.enum(['unit', 'diff']),
  pr_number: z.int().nullable(),
});

const repoBriefSchema = z.object({ name: z.string(), branches: z.array(z.string()) });

type Plan = z.infer<typeof planSchema>;

function verdictTone(verdict: string): 'stop' | 'warn' | 'go' | 'neutral' {
  if (verdict === 'confirmed') return 'stop';
  if (verdict === 'primitive') return 'warn';
  if (verdict === 'refuted' || verdict === 'not_security') return 'go';
  return 'neutral';
}

type DeepAuditView = 'findings' | 'runs' | 'plan' | 'ci-policies';

const deepAuditNavStateSchema = z.object({
  view: z.enum(['findings', 'runs', 'plan', 'ci-policies']).optional(),
  repo: z.string().max(100).optional(),
});

function parseDeepAuditNavState(raw: string): { view?: DeepAuditView; repo?: string } {
  try {
    const parsed = deepAuditNavStateSchema.safeParse(JSON.parse(raw));
    if (!parsed.success) return {};
    return {
      ...(parsed.data.view !== undefined ? { view: parsed.data.view } : {}),
      ...(parsed.data.repo !== undefined ? { repo: parsed.data.repo } : {}),
    };
  } catch {
    return {};
  }
}

export function DeepAuditScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const historyState = useHistoryState();
  const initialNav = parseDeepAuditNavState(historyState);
  const [view, setView] = useState<DeepAuditView>(initialNav.view ?? 'findings');
  const [policyInitialRepo, setPolicyInitialRepo] = useState<string | null>(
    initialNav.repo ?? null
  );
  const [policyRefreshTick, setPolicyRefreshTick] = useState(0);

  useEffect(() => {
    const nextNav = parseDeepAuditNavState(historyState);
    if (nextNav.view !== undefined) setView(nextNav.view);
    if (nextNav.repo !== undefined) setPolicyInitialRepo(nextNav.repo);
  }, [historyState]);

  // Plan & launch inputs
  const [auditMode, setAuditMode] = useState<'unit' | 'diff'>('unit');
  const [repo, setRepo] = useState('');
  const [branch, setBranch] = useState('main');
  const [baseBranch, setBaseBranch] = useState('main');
  const [prNumber, setPrNumber] = useState('');
  const [budgetDollars, setBudgetDollars] = useState('5');
  const [staleOnly, setStaleOnly] = useState(true);
  const [planResult, setPlanResult] = useState<Plan | null>(null);
  const [formError, setFormError] = useState('');

  // Findings filters
  const [verdict, setVerdict] = useState('');
  const [severity, setSeverity] = useState('');
  const [runFilter, setRunFilter] = useState('');
  const [findingCursors, setFindingCursors] = useState<string[]>([]);

  // Runs filters
  const [runState, setRunState] = useState('');
  const [runCursors, setRunCursors] = useState<string[]>([]);

  const modeId = useId();
  const repoId = useId();
  const branchId = useId();
  const baseBranchId = useId();
  const prNumberId = useId();
  const budgetId = useId();
  const verdictId = useId();
  const sevId = useId();
  const runStateId = useId();

  const planAction = useAction();
  const launchAction = useAction();

  const repos = useLoad(() => loadAllRepos(api, repoBriefSchema), account.id, {
    enabled: view === 'plan',
  });

  const runCursor = runCursors.at(-1);
  const runsQuery = {
    ...(runState ? { state: runState } : {}),
    ...(runCursor ? { cursor: runCursor } : {}),
    limit: 20,
  };
  const runs = useLoad(
    () => api.call('deep_audit.runs', runsQuery, pageOf(runSchema)),
    JSON.stringify(runsQuery)
  );

  const findingCursor = findingCursors.at(-1);
  const findingsQuery = {
    ...(verdict ? { verdict } : {}),
    ...(severity ? { severity } : {}),
    ...(runFilter ? { run_id: runFilter } : {}),
    ...(findingCursor ? { cursor: findingCursor } : {}),
    limit: 25,
  };
  const findings = useLoad(
    () => api.call('deep_audit.findings', findingsQuery, pageOf(auditFindingSchema)),
    JSON.stringify(findingsQuery)
  );

  const runItems = runs.data?.items ?? [];
  const runCount = kpi(runs.data !== null, runItems.length);
  const findingItems = findings.data?.items ?? [];
  const totalConfirmed = runItems.reduce((sum, r) => sum + r.findings_confirmed, 0);
  const totalPrimitive = runItems.reduce((sum, r) => sum + r.findings_primitive, 0);
  const totalSpent = runItems.reduce((sum, r) => sum + r.spent_micros, 0);

  function parsedBudgetMicros(): number | null {
    const num = Number(budgetDollars);
    if (!Number.isFinite(num) || num <= 0 || num > 100) return null;
    return Math.round(num * 1_000_000);
  }

  function parsedPrNumber(): number | null | 'invalid' {
    const trimmed = prNumber.trim();
    if (!trimmed) return null;
    const num = Number(trimmed);
    if (!Number.isInteger(num) || num < 1) return 'invalid';
    return num;
  }

  const prParsed = parsedPrNumber();
  const diffReady =
    auditMode === 'unit' || (baseBranch.trim().length > 0 && prParsed !== 'invalid');

  function validateAuditFields(): {
    targetRepo: string;
    targetBranch: string;
    targetBaseBranch: string;
    budgetMicros: number;
    parsedPr: number | null;
  } | null {
    const targetRepo = repo.trim();
    const targetBranch = branch.trim();
    const targetBaseBranch = baseBranch.trim();
    const budgetMicros = parsedBudgetMicros();
    const parsedPr = parsedPrNumber();
    if (!targetRepo || !isRepoName(targetRepo)) {
      setFormError('Enter a valid repository name such as demo/shop.');
      return null;
    }
    if (targetBranch && !isValidBranchName(targetBranch)) {
      setFormError('Enter a valid branch name such as main (no spaces, .., or trailing slash).');
      return null;
    }
    if (auditMode === 'diff') {
      if (!targetBaseBranch || !isValidBranchName(targetBaseBranch)) {
        setFormError('Enter a valid base branch name such as main.');
        return null;
      }
      if (parsedPr === 'invalid') {
        setFormError('Pull request number must be a positive whole number.');
        return null;
      }
    }
    if (budgetMicros === null) {
      setFormError('Enter a budget cap greater than $0.00 and at most $100.00.');
      return null;
    }
    setFormError('');
    return {
      targetRepo,
      targetBranch,
      targetBaseBranch,
      budgetMicros,
      parsedPr: parsedPr === 'invalid' ? null : parsedPr,
    };
  }

  function previewPlan(event: FormEvent): void {
    event.preventDefault();
    if (auditMode === 'diff') {
      if (isAdmin) launchAudit();
      return;
    }
    const checked = validateAuditFields();
    if (!checked) return;
    planAction.run(async () => {
      const res = await api.call(
        'deep_audit.plan',
        {
          repo: checked.targetRepo,
          ...(checked.targetBranch ? { branch: checked.targetBranch } : {}),
          budget_micros: checked.budgetMicros,
          stale_only: staleOnly,
        },
        planSchema
      );
      setPlanResult(res);
      return `Planned ${res.selected_units} of ${res.total_units} units (${formatMicros(res.estimated_total_micros)} estimated).`;
    });
  }

  function launchAudit(): void {
    const checked = validateAuditFields();
    if (!checked) return;
    launchAction.run(async () => {
      const res = await api.call(
        'deep_audit.launch',
        {
          repo: checked.targetRepo,
          ...(checked.targetBranch ? { branch: checked.targetBranch } : {}),
          mode: auditMode,
          ...(auditMode === 'diff'
            ? {
                base_branch: checked.targetBaseBranch,
                ...(typeof checked.parsedPr === 'number' ? { pr_number: checked.parsedPr } : {}),
              }
            : { stale_only: staleOnly }),
          budget_micros: checked.budgetMicros,
        },
        z.object({
          run: z.object({ id: z.guid(), state: z.string() }),
          job: z.object({ id: z.guid(), deduplicated: z.boolean() }),
        })
      );
      runs.reload();
      refreshSpendMeter();
      return `Queued deep audit ${auditMode} run ${shortId(res.run.id)}.`;
    });
  }

  return (
    <div className="parity-page">
      <ScreenHeader title="Deep audit">
        <Button
          onClick={() => {
            runs.reload();
            findings.reload();
            if (view === 'ci-policies') setPolicyRefreshTick((tick) => tick + 1);
          }}
          busy={runs.loading || findings.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
        <Button
          variant={view === 'findings' || view === 'runs' ? 'primary' : 'secondary'}
          onClick={() => setView('plan')}
        >
          <ShieldCheck size={16} aria-hidden="true" />
          Plan &amp; launch
        </Button>
      </ScreenHeader>

      <KpiStrip
        label="Deep audit summary"
        items={[
          { term: 'Runs shown', ...runCount },
          {
            term: 'Confirmed',
            ...kpi(runs.data !== null, totalConfirmed, totalConfirmed > 0 ? 'stop' : 'go'),
          },
          {
            term: 'Primitive',
            ...kpi(runs.data !== null, totalPrimitive, totalPrimitive > 0 ? 'warn' : 'neutral'),
          },
          { term: 'Spent on runs', ...kpi(runs.data !== null, formatMicros(totalSpent)) },
        ]}
      />

      <div className="parity-segments" role="group" aria-label="Deep audit views">
        <button
          type="button"
          aria-pressed={view === 'findings'}
          onClick={() => setView('findings')}
        >
          Findings &amp; provenance
        </button>
        <button type="button" aria-pressed={view === 'runs'} onClick={() => setView('runs')}>
          Audit runs ({runCount.value})
        </button>
        <button type="button" aria-pressed={view === 'plan'} onClick={() => setView('plan')}>
          Dry-run planner &amp; launch
        </button>
        <button
          type="button"
          aria-pressed={view === 'ci-policies'}
          onClick={() => setView('ci-policies')}
        >
          CI &amp; PR policies
        </button>
      </div>

      {view === 'findings' ? (
        <section className="parity-panel" aria-label="Deep audit findings">
          <div className="parity-filters">
            <div className="parity-field">
              <Field label="Verdict" htmlFor={verdictId}>
                <select
                  id={verdictId}
                  className={INPUT}
                  value={verdict}
                  onChange={(e) => {
                    setVerdict(e.target.value);
                    setFindingCursors([]);
                  }}
                >
                  <option value="">All verdicts</option>
                  {VERDICTS.map((v) => (
                    <option key={v} value={v}>
                      {label(v)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Severity" htmlFor={sevId}>
                <select
                  id={sevId}
                  className={INPUT}
                  value={severity}
                  onChange={(e) => {
                    setSeverity(e.target.value);
                    setFindingCursors([]);
                  }}
                >
                  <option value="">All severities</option>
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {label(s)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            {runFilter ? (
              <Button
                onClick={() => {
                  setRunFilter('');
                  setFindingCursors([]);
                }}
              >
                Clear run {shortId(runFilter)}
              </Button>
            ) : null}
          </div>

          <TableFrame label="Deep audit findings">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Finding &amp; file
                </th>
                <th scope="col" className={TH}>
                  Verdict
                </th>
                <th scope="col" className={TH}>
                  Severity
                </th>
                <th scope="col" className={TH}>
                  Model provenance
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={4}
                loading={findings.loading && findings.data === null}
                error={
                  findings.error ? (
                    <ErrorNotice
                      code={findings.error}
                      surface="page"
                      capability="deep_audit.findings"
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!findings.loading && findingItems.length === 0}
                emptyText="No deep audit findings match these filters. Run a dry-run plan or budgeted audit to review high-risk units."
              />
              {findingItems.map((f) => (
                <tr key={f.id}>
                  <DataCell label="Finding" className={TD}>
                    <div className="font-medium text-ink">
                      {f.finding_id ? (
                        <Link
                          to={'/findings/' + f.finding_id}
                          className="inline-flex items-center gap-1 text-accent hover:underline"
                        >
                          <Text value={f.title} />
                          <ArrowSquareOut size={13} aria-hidden="true" />
                        </Link>
                      ) : (
                        <Text value={f.title} />
                      )}
                    </div>
                    <div className="font-mono text-xs text-muted">
                      {f.repo}@{f.branch} &middot; <Text value={f.file_path} />
                    </div>
                    <details className="mt-1 text-xs text-muted">
                      <summary>Evidence</summary>
                      <pre className="parity-pre mt-1">
                        <Text value={f.evidence} />
                      </pre>
                    </details>
                  </DataCell>
                  <DataCell label="Verdict" className={TD}>
                    <StatusPill tone={verdictTone(f.verdict)} dot>
                      {label(f.verdict)}
                    </StatusPill>
                    <div className="mt-0.5 text-xs text-muted">
                      {label(f.confidence)} confidence
                    </div>
                  </DataCell>
                  <DataCell label="Severity" className={TD}>
                    <Mark value={f.severity} />
                  </DataCell>
                  <DataCell
                    label="Model provenance"
                    className={TD + ' font-mono text-xs text-muted'}
                  >
                    <div>review {shortId(f.model_call_id)}</div>
                    {f.verify_call_id ? <div>verify {shortId(f.verify_call_id)}</div> : null}
                    <div>unit {f.unit_id}</div>
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>

          <Pager
            canPrevious={findingCursors.length > 0}
            canNext={
              findings.data?.next_cursor !== null && findings.data?.next_cursor !== undefined
            }
            busy={findings.loading}
            onPrevious={() => setFindingCursors((prev) => prev.slice(0, -1))}
            onNext={() => {
              const next = findings.data?.next_cursor;
              if (next) setFindingCursors((prev) => [...prev, next]);
            }}
          />
        </section>
      ) : null}

      {view === 'runs' ? (
        <section className="parity-panel" aria-label="Deep audit runs">
          <div className="parity-filters">
            <div className="parity-field" style={{ maxWidth: 200 }}>
              <Field label="Run state" htmlFor={runStateId}>
                <select
                  id={runStateId}
                  className={INPUT}
                  value={runState}
                  onChange={(e) => {
                    setRunState(e.target.value);
                    setRunCursors([]);
                  }}
                >
                  <option value="">All states</option>
                  {['queued', 'running', 'done', 'budget_capped', 'failed'].map((s) => (
                    <option key={s} value={s}>
                      {label(s)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
          </div>

          <TableFrame label="Deep audit runs">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Repository &amp; commit
                </th>
                <th scope="col" className={TH}>
                  State
                </th>
                <th scope="col" className={TH}>
                  Units
                </th>
                <th scope="col" className={TH}>
                  Verdicts
                </th>
                <th scope="col" className={TH}>
                  Spend / cap
                </th>
                <th scope="col" className={TH}>
                  Created
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={6}
                loading={runs.loading && runs.data === null}
                error={
                  runs.error ? (
                    <ErrorNotice
                      code={runs.error}
                      surface="page"
                      capability="deep_audit.runs"
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!runs.loading && runItems.length === 0}
                emptyText="No deep audit runs recorded yet."
              />
              {runItems.map((r) => {
                const openRun = () => {
                  setRunFilter(r.id);
                  setFindingCursors([]);
                  setView('findings');
                };
                return (
                  <tr
                    key={r.id}
                    className="parity-row-clickable"
                    tabIndex={0}
                    aria-selected={runFilter === r.id}
                    onClick={openRun}
                    onKeyDown={(e) => onSelectableRowKeyDown(e, openRun)}
                  >
                    <DataCell label="Repository" className={TD}>
                      <div className="font-mono text-xs font-medium text-ink">
                        {r.repo}@{r.branch}
                      </div>
                      <div className="font-mono text-xs text-muted">
                        {label(r.mode)}
                        {r.pr_number ? ` #${r.pr_number}` : ''}
                        {r.commit ? ' / ' + shortCommit(r.commit) : ''} &middot; skill{' '}
                        {shortId(r.skill_version)}
                      </div>
                    </DataCell>
                    <DataCell label="State" className={TD}>
                      <StatusPill
                        tone={
                          r.state === 'done'
                            ? 'go'
                            : r.state === 'failed'
                              ? 'stop'
                              : r.state === 'budget_capped'
                                ? 'warn'
                                : 'signal'
                        }
                        dot
                      >
                        {label(r.state)}
                      </StatusPill>
                    </DataCell>
                    <DataCell label="Units" className={TD + ' font-mono text-xs'}>
                      {r.units_reviewed} / {r.units_planned}
                    </DataCell>
                    <DataCell label="Verdicts" className={TD + ' font-mono text-xs'}>
                      {r.findings_confirmed} conf &middot; {r.findings_primitive} prim &middot;{' '}
                      {r.findings_refuted} ref
                    </DataCell>
                    <DataCell label="Spend" className={TD + ' font-mono text-xs'}>
                      {formatMicros(r.spent_micros)} / {formatMicros(r.budget_micros)}
                    </DataCell>
                    <DataCell label="Created" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(r.created_at)}
                    </DataCell>
                  </tr>
                );
              })}
            </tbody>
          </TableFrame>

          <Pager
            canPrevious={runCursors.length > 0}
            canNext={runs.data?.next_cursor !== null && runs.data?.next_cursor !== undefined}
            busy={runs.loading}
            onPrevious={() => setRunCursors((prev) => prev.slice(0, -1))}
            onNext={() => {
              const next = runs.data?.next_cursor;
              if (next) setRunCursors((prev) => [...prev, next]);
            }}
          />
        </section>
      ) : null}

      {view === 'plan' ? (
        <div className="flex flex-col gap-4">
          <section className="parity-panel" aria-label="Deep audit dry-run planner">
            <h2>Deterministic unit plan &amp; budgeted launch</h2>
            <p className="text-sm text-muted">
              Ranks reviewable units by risk signals and estimates review plus verification cost
              before spending a cent. Verification sessions are reserved before new review units.
            </p>
            <form className="parity-filters" onSubmit={previewPlan}>
              <div className="parity-field" style={{ maxWidth: 180 }}>
                <Field label="Audit mode" htmlFor={modeId}>
                  <select
                    id={modeId}
                    className={INPUT}
                    value={auditMode}
                    onChange={(e) => {
                      setAuditMode(e.target.value as 'unit' | 'diff');
                      planAction.reset();
                      launchAction.reset();
                    }}
                  >
                    <option value="unit">Unit review</option>
                    <option value="diff">PR / branch diff</option>
                  </select>
                </Field>
              </div>
              <div className="parity-field-wide">
                <Field label="Repository" htmlFor={repoId}>
                  <input
                    id={repoId}
                    className={INPUT + ' ph-no-capture'}
                    list="audit-repo-list"
                    required
                    placeholder="e.g. acme/app"
                    value={repo}
                    onChange={(e) => {
                      setRepo(e.target.value);
                      const found = repos.data?.find((r) => r.name === e.target.value);
                      if (found?.branches[0]) setBranch(found.branches[0]);
                    }}
                  />
                  <datalist id="audit-repo-list">
                    {(repos.data ?? []).map((r) => (
                      <option key={r.name} value={r.name} />
                    ))}
                  </datalist>
                </Field>
              </div>
              <div className="parity-field">
                <Field label={auditMode === 'diff' ? 'Head branch' : 'Branch'} htmlFor={branchId}>
                  <input
                    id={branchId}
                    className={INPUT + ' ph-no-capture'}
                    value={branch}
                    onChange={(e) => setBranch(e.target.value)}
                  />
                </Field>
              </div>
              {auditMode === 'diff' ? (
                <>
                  <div className="parity-field">
                    <Field label="Base branch" htmlFor={baseBranchId}>
                      <input
                        id={baseBranchId}
                        className={INPUT + ' ph-no-capture'}
                        required
                        value={baseBranch}
                        onChange={(e) => setBaseBranch(e.target.value)}
                      />
                    </Field>
                  </div>
                  <div className="parity-field" style={{ maxWidth: 140 }}>
                    <Field label="PR # (optional)" htmlFor={prNumberId}>
                      <input
                        id={prNumberId}
                        className={INPUT}
                        type="number"
                        min="1"
                        step="1"
                        placeholder="e.g. 42"
                        value={prNumber}
                        onChange={(e) => setPrNumber(e.target.value)}
                      />
                    </Field>
                  </div>
                </>
              ) : null}
              <div className="parity-field">
                <Field label="Budget cap (USD, max $100)" htmlFor={budgetId}>
                  <input
                    id={budgetId}
                    className={INPUT}
                    type="number"
                    min="0.5"
                    max="100"
                    step="0.5"
                    value={budgetDollars}
                    onChange={(e) => setBudgetDollars(e.target.value)}
                  />
                </Field>
              </div>
              {auditMode === 'unit' ? (
                <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={staleOnly}
                    onChange={(e) => setStaleOnly(e.target.checked)}
                  />
                  <span>Stale units only</span>
                </label>
              ) : null}
              {auditMode === 'unit' ? (
                <Button
                  type="submit"
                  variant="primary"
                  busy={planAction.busy}
                  busyLabel="Planning..."
                  disabled={!repo.trim() || parsedBudgetMicros() === null}
                >
                  Preview dry-run plan
                </Button>
              ) : null}
              {isAdmin ? (
                <Button
                  type={auditMode === 'diff' ? 'submit' : 'button'}
                  variant={auditMode === 'diff' ? 'primary' : 'secondary'}
                  busy={launchAction.busy}
                  busyLabel="Launching..."
                  disabled={!repo.trim() || parsedBudgetMicros() === null || !diffReady}
                  onClick={auditMode === 'unit' ? launchAudit : undefined}
                >
                  <Play size={15} aria-hidden="true" />
                  {auditMode === 'diff' ? 'Launch diff audit' : 'Launch budgeted run'}
                </Button>
              ) : auditMode === 'diff' ? (
                <p className="text-xs text-muted">
                  Only workspace administrators can launch budgeted diff audits.
                </p>
              ) : null}
            </form>
            {formError ? (
              <p role="alert" className="text-sm text-danger">
                {formError}
              </p>
            ) : null}
            {planAction.feedback}
            {launchAction.error === 'conflict' ? (
              <p role="alert" className="text-sm text-danger">
                Cannot launch deep audit. Check that server AI models are enabled in{' '}
                <Link to="/models" className="underline">
                  Models &amp; budget
                </Link>{' '}
                and that this repository is active (not paused).
              </p>
            ) : (
              launchAction.feedback
            )}
          </section>

          {planResult ? (
            <section className="parity-panel" aria-label="Ranked unit plan preview">
              <div className="parity-panel-head">
                <h2>
                  Plan preview: {planResult.repo}@{planResult.branch}
                </h2>
                <span className="font-mono text-xs text-muted">
                  skill {shortId(planResult.skill_version)} &middot; source{' '}
                  {label(planResult.source)}
                </span>
              </div>
              <KpiStrip
                label="Dry-run plan metrics"
                items={[
                  {
                    term: 'Selected units',
                    value: `${planResult.selected_units} / ${planResult.total_units}`,
                  },
                  {
                    term: 'Stale / unchanged',
                    value: `${planResult.stale_units} / ${planResult.unchanged_units}`,
                  },
                  { term: 'Verify reserved', value: planResult.reserved_verify_sessions },
                  { term: 'Est. total', value: formatMicros(planResult.estimated_total_micros) },
                ]}
              />
              <TableFrame label="Planned audit units">
                <thead>
                  <tr>
                    <th scope="col" className={TH}>
                      Unit
                    </th>
                    <th scope="col" className={TH}>
                      Risk
                    </th>
                    <th scope="col" className={TH}>
                      Decision
                    </th>
                    <th scope="col" className={TH}>
                      Files &amp; reasons
                    </th>
                  </tr>
                </thead>
                <tbody className="ph-no-capture">
                  <TableState
                    columns={4}
                    loading={false}
                    error={null}
                    empty={planResult.units.length === 0}
                    emptyText="No auditable units were found in the repository inventory."
                  />
                  {planResult.units.map((u) => (
                    <tr key={u.unit_id}>
                      <DataCell label="Unit" className={TD + ' font-mono text-xs'}>
                        <div>{u.unit_id}</div>
                        <div className="text-muted">{u.file_count} files</div>
                      </DataCell>
                      <DataCell label="Risk" className={TD + ' font-mono text-xs'}>
                        {u.risk_score}
                      </DataCell>
                      <DataCell label="Decision" className={TD}>
                        <StatusPill
                          tone={
                            u.decision === 'selected'
                              ? 'go'
                              : u.decision === 'skipped_budget'
                                ? 'warn'
                                : 'neutral'
                          }
                        >
                          {label(u.decision)}
                        </StatusPill>
                      </DataCell>
                      <DataCell label="Files" className={TD + ' font-mono text-xs text-muted'}>
                        <div>
                          <Text value={u.files} />
                        </div>
                        <div className="mt-0.5">
                          <Text value={u.risk_reasons} />
                        </div>
                      </DataCell>
                    </tr>
                  ))}
                </tbody>
              </TableFrame>
            </section>
          ) : null}
        </div>
      ) : null}

      {view === 'ci-policies' ? (
        <CiPoliciesPanel initialRepo={policyInitialRepo} refreshTick={policyRefreshTick} />
      ) : null}
    </div>
  );
}
