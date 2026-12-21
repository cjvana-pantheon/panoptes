import { useFilterReset } from './filter-reset.js';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { z } from 'zod';
import { navigate, useHistoryState } from '../navigation.js';
import {
  REPORT_BYTES,
  reportInput,
  readReportContainer,
  type ReportInput,
} from '@panoptes/core/intake';
import { errorCodeOf } from '../api.js';
import { formatTime, shortCommit } from '../format.js';
import { useLoad } from '../load.js';
import { Button, ErrorNotice, Field, INPUT, ScreenHeader, Text, useApp } from '../ui.js';
import {
  type Preview,
  type Saved,
  confirmation,
  describe,
  formats,
  historyPage,
  projection,
} from './intake-model.js';
import {
  ArrowClockwise,
  ArrowRight,
  CheckCircle,
  Files,
  FileArrowUp,
  GitBranch,
  GitCommit,
  MagnifyingGlass,
  Tray,
} from '@phosphor-icons/react';
import { ReportPicker } from './report-picker.js';
import './intake.css';
import { ExampleReports } from './intake-examples.js';
import { ReceiptDialog, ReportItems, ReportSource, useReportPages } from './intake-receipt.js';
import { VexPanel } from './vex-panel.js';

const sourceFields = [
  { key: 'repository', label: 'Repository', placeholder: 'demo/shop' },
  { key: 'workspace', label: 'Workspace folder', placeholder: 'apps/checkout', initial: '.' },
  { key: 'branch', label: 'Branch', placeholder: 'release/web', initial: 'main' },
  { key: 'channel', label: 'Report channel (optional)', placeholder: 'Defaults to tool name' },
  { key: 'commit_sha', label: 'Full commit SHA', placeholder: '40 or 64 hex digits' },
];

type Review = { source: ReportInput; preview: Preview };

const workspaceLink = z.object({
  repo: z.string().min(1).max(100),
  workspace: z.string().min(1).max(300),
});
type Scope = z.infer<typeof workspaceLink> | null;
function ImportForm({
  open,
  refresh,
  scope,
}: {
  open: (id: string) => void;
  refresh: () => void;
  scope: Scope;
}) {
  const { api, analytics } = useApp();
  const fileRef = useRef<HTMLInputElement>(null);
  const result = useRef<HTMLParagraphElement>(null);
  const [chosen, setChosen] = useState<File | null>(null);
  const [review, setReview] = useState<Review | null>(null);
  const [saved, setSaved] = useState<Saved | null>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setIssue] = useState<{ message: string; field: string } | null>(null);
  const [failed, setFailed] = useState<string | null>(null);

  // Reuse the validator's field path without interpreting report data as a selector.
  function setProblem(message: string | null, field: unknown = 'report') {
    setIssue(
      message
        ? { message, field: sourceFields.find((f) => f.key === field)?.key ?? 'report' }
        : null
    );
  }

  // Keep the operator's place if they have moved on to the history or a dialog.
  useEffect(() => {
    const form = fileRef.current?.form;
    if (
      busy ||
      !form ||
      (document.activeElement !== document.body && !form.contains(document.activeElement))
    )
      return;
    if (problem) {
      form.querySelector<HTMLInputElement>('[aria-invalid="true"]')?.focus();
    } else if (failed) {
      form.querySelector('.intake-failure')?.scrollIntoView({ block: 'nearest' });
    } else {
      result.current?.focus();
      if (review) result.current?.closest('.intake-review')?.scrollIntoView({ block: 'start' });
    }
  }, [busy, problem, failed, review, saved]);

  function clear() {
    setReview(null);
    setSaved(null);
    setProblem(null);
    setFailed(null);
  }

  async function preview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || saved || review) return;
    clear();
    const data = new FormData(event.currentTarget);
    const file = fileRef.current?.files?.[0];
    if (!file || file.size === 0 || file.size > REPORT_BYTES) {
      setProblem('Choose a non-empty report of at most 448 KiB.');
      return;
    }
    const field = (key: string) => {
      const value = data.get(key);
      return typeof value === 'string' ? value.trim() : '';
    };
    let rejection = 'Check the source fields and JSON file.';
    setBusy(true);
    try {
      let report: string;
      try {
        report = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
      } catch {
        setProblem('Cannot read the file. Choose UTF-8 JSON.');
        return;
      }
      const checked = reportInput.safeParse({
        repository: field('repository'),
        workspace: field('workspace'),
        branch: field('branch'),
        commit_sha: field('commit_sha'),
        channel: field('channel') || undefined,
        report,
      });
      if (!checked.success) {
        setProblem(checked.error.issues[0]?.message ?? rejection, checked.error.issues[0]?.path[0]);
        return;
      }
      const source = checked.data;
      const container = readReportContainer(report);
      if ('error' in container) {
        setProblem(container.error);
        return;
      }
      if (container.format === 'opengrep') source.report = JSON.stringify(container.data);
      rejection = {
        opengrep:
          'Use up to 500 OpenGrep results with workspace-relative paths and no errors or skipped rules.',
        sarif:
          'Use SARIF 2.1.0 with successful runs, rule IDs and relative physical file locations. Limit each report to 500 results.',
        issues:
          'Use Issues v1 with a tool name and up to 500 issues. Each needs a rule, severity, relative path and positive line.',
        cyclonedx:
          'Use CycloneDX 1.4 to 1.7 with no more than 4,000 components. Check each type, package name and version.',
      }[container.format];
      const preview = await api.call('intake.preview', source, projection);
      setReview({ source, preview });
    } catch (error) {
      const code = errorCodeOf(error);
      if (code === 'invalid_input') setProblem(rejection);
      else setFailed(code);
    } finally {
      setBusy(false);
    }
  }

  async function apply() {
    if (busy || !review) return;
    setBusy(true);
    setProblem(null);
    setFailed(null);
    try {
      const reply = await api.call(
        'intake.apply',
        { ...review.source, digest: review.preview.digest },
        confirmation
      );
      setReview(null);
      setSaved(reply);
      if (fileRef.current) fileRef.current.value = '';
      setChosen(null);
      refresh();
    } catch (error) {
      const code = errorCodeOf(error);
      if (code === 'conflict') {
        setReview(null);
        setProblem(
          'The source or its assets changed. Check the repository and preview again.',
          'repository'
        );
      } else setFailed(code);
    } finally {
      setBusy(false);
    }
  }

  const currentStep = saved ? 2 : review ? 1 : 0;
  return (
    <form
      className="intake-import"
      aria-label="Import a report"
      onChange={clear}
      onSubmit={(e) => void preview(e)}
    >
      <div className="intake-section-title">
        <h2>
          <FileArrowUp size={20} aria-hidden="true" />
          Import a report
        </h2>
        <ol className="intake-steps" aria-label="Import progress">
          {['Source', 'Preview', 'Receipt'].map((step, index) => {
            return (
              <li key={step} aria-current={index === currentStep ? 'step' : undefined}>
                {index > 0 && <ArrowRight size={12} aria-hidden="true" />}
                <span>{step}</span>
              </li>
            );
          })}
        </ol>
      </div>
      <fieldset disabled={busy} className="ph-no-capture intake-fields">
        {sourceFields.map((f) => {
          const invalid = problem?.field === f.key;
          const hint = f.key === 'workspace' || f.key === 'channel' ? 'source-help' : undefined;
          return (
            <div key={f.key} className={f.key === 'commit_sha' ? 'intake-full' : ''}>
              <Field label={f.label} htmlFor={'source-' + f.key}>
                <input
                  className={f.key === 'commit_sha' ? INPUT + ' intake-hash' : INPUT}
                  id={'source-' + f.key}
                  name={f.key}
                  required={f.key !== 'channel'}
                  placeholder={f.placeholder}
                  aria-invalid={invalid || undefined}
                  aria-describedby={invalid ? 'source-problem' : hint}
                  defaultValue={
                    scope && f.key === 'repository'
                      ? scope.repo
                      : scope && f.key === 'workspace'
                        ? scope.workspace
                        : f.initial
                  }
                  autoComplete="off"
                  spellCheck={false}
                />
                {invalid && (
                  <p className="intake-issue" role="alert" id="source-problem">
                    {problem.message}
                  </p>
                )}
              </Field>
            </div>
          );
        })}
        <p className="intake-hint intake-full" id="source-help">
          Paths start at the workspace folder. Enter a period (<code>.</code>) for the repository
          root. Use a channel to separate CI jobs.
        </p>
        <ReportPicker
          control={fileRef}
          selected={chosen}
          busy={busy}
          problem={problem?.field === 'report' ? problem.message : null}
          select={(value, message) => {
            clear();
            setChosen(value);
            if (message) setProblem(message);
          }}
        />
      </fieldset>
      {!review && !saved && (
        <div className="intake-actions">
          <p className="intake-hint">
            Remove sensitive data first. Preview sends results to this server without saving the
            file.
          </p>
          <Button type="submit" variant="primary" busy={busy} busyLabel="Reading report...">
            Preview report
            <ArrowRight size={16} aria-hidden="true" />
          </Button>
        </div>
      )}
      {review && (
        <section aria-label="Preview" className="ph-no-capture intake-review">
          <h3>
            Preview <span>{formats[review.preview.format]}</span>
          </h3>
          <p className="intake-result" ref={result} role="status" tabIndex={-1}>
            {describe(review.preview)}
          </p>
          <ReportSource source={review.source} channel={review.preview.channel} />
          {review.preview.sample.length < review.preview.count && (
            <p className="intake-hint">Sample of {review.preview.sample.length} entries</p>
          )}
          <ReportItems items={review.preview.sample} />
          <div className="intake-actions">
            <p className="intake-hint">
              {!review.preview.count
                ? 'Only a receipt will be saved. An empty file cannot confirm full coverage. Existing findings stay unchanged.'
                : review.preview.format === 'cyclonedx'
                  ? 'Import adds these components to the asset inventory and saves a receipt.'
                  : 'Import adds these issues to Findings and can reopen fixed issues. Omitted issues stay unchanged.'}
            </p>
            <Button
              busy={busy}
              busyLabel="Importing..."
              onClick={() => void apply()}
              variant="primary"
            >
              Import report
            </Button>
          </div>
        </section>
      )}
      {saved && (
        <div className="intake-saved">
          <div className="intake-actions">
            <p ref={result} tabIndex={-1} role="status" className="intake-result">
              <strong>
                <CheckCircle size={18} aria-hidden="true" />
                {saved.reused ? 'Already imported. No changes made.' : 'Report imported.'}
              </strong>
              {describe(saved)}
            </p>
            <Button variant="primary" onClick={() => open(saved.id)}>
              View saved receipt
            </Button>
          </div>
          <p className="intake-hint">Choose a file to import another report.</p>
        </div>
      )}
      {failed && (
        <div className="intake-failure">
          <ErrorNotice
            code={failed}
            surface="form"
            capability={review ? 'intake.apply' : 'intake.preview'}
            analytics={analytics}
          />
          {review && failed === 'internal' && (
            <p className="intake-hint">
              Import is unconfirmed. Check Import history or retry the same report to reuse its
              receipt.
            </p>
          )}
        </div>
      )}
    </form>
  );
}

const noFilter = { query: '', format: '' };

export function IntakeScreen() {
  const navigation = useHistoryState();
  const linked = workspaceLink.safeParse(JSON.parse(navigation));
  return <Reports key={navigation} scope={linked.success ? linked.data : null} />;
}

function Reports({ scope }: { scope: Scope }) {
  const { api, analytics } = useApp();
  const resetFocus = useFilterReset();
  const [activeView, setActiveView] = useState<'reports' | 'vex'>('reports');
  const [draft, setDraft] = useState(noFilter);
  const [filter, setFilter] = useState(noFilter);
  const [selected, setSelected] = useState<string | null>(null);
  const page = useReportPages();
  const history = useLoad(
    () =>
      api.call(
        'intake.history',
        {
          repository: scope?.repo,
          workspace: scope?.workspace,
          query: filter.query || undefined,
          format: filter.format || undefined,
          limit: 8,
          cursor: page.cursor,
        },
        historyPage
      ),
    JSON.stringify([scope, filter, page.cursor])
  );
  const filtered = !!(filter.format || filter.query);

  function search(values: typeof noFilter) {
    setDraft(values);
    setFilter(values);
    page.first();
    history.reload();
  }
  const receipts = history.data;
  return (
    <div className="report-screen">
      <header className="intake-heading">
        <ScreenHeader title="CI reports">
          <ExampleReports />
        </ScreenHeader>
        <p>Verify the workspace and commit before saving findings or package inventory.</p>
        <div className="option-track justify-self-start" role="group" aria-label="Intake view">
          <button
            type="button"
            aria-pressed={activeView === 'reports'}
            onClick={() => setActiveView('reports')}
          >
            CI reports
          </button>
          <button
            type="button"
            aria-pressed={activeView === 'vex'}
            onClick={() => setActiveView('vex')}
          >
            VEX statements
          </button>
        </div>
      </header>
      {activeView === 'vex' ? (
        <VexPanel />
      ) : (
        <div className="intake-layout">
          <ImportForm scope={scope} open={setSelected} refresh={() => search(noFilter)} />
          <section aria-labelledby="report-history" className="intake-history">
            <div className="intake-section-title">
              <h2 id="report-history">
                <Tray size={20} aria-hidden="true" />
                Import history
              </h2>
              <Button
                variant="quiet"
                onClick={() => search(filter)}
                busy={history.loading}
                busyLabel="Refreshing..."
              >
                <ArrowClockwise size={16} aria-hidden="true" />
                Refresh
              </Button>
            </div>
            {scope && (
              <div className="ph-no-capture intake-scope">
                <p>
                  <Text value={{ untrusted: true, text: scope.repo }} /> /{' '}
                  <Text value={{ untrusted: true, text: scope.workspace }} />
                </p>
                <Button onClick={() => navigate('/intake', { state: {} })}>All workspaces</Button>
              </div>
            )}
            <form
              aria-label="Filter history"
              className="ph-no-capture intake-filter"
              onSubmit={(e) => {
                e.preventDefault();
                search({ ...draft, query: draft.query.trim() });
              }}
            >
              <Field label="Search reports" htmlFor="report-query">
                <input
                  className={INPUT}
                  id="report-query"
                  ref={resetFocus.field}
                  placeholder="Repository, path or commit"
                  type="search"
                  maxLength={120}
                  value={draft.query}
                  onChange={(e) => setDraft({ ...draft, query: e.target.value })}
                />
              </Field>
              <Field label="Format" htmlFor="format-filter">
                <select
                  className={INPUT}
                  id="format-filter"
                  value={draft.format}
                  onChange={(e) => setDraft({ ...draft, format: e.target.value })}
                >
                  <option value="">All formats</option>
                  {Object.entries(formats).map(([key, name]) => (
                    <option value={key} key={key}>
                      {name}
                    </option>
                  ))}
                </select>
              </Field>
              <Button type="submit" busy={history.loading}>
                Filter history
              </Button>
              {(filtered || draft.query || draft.format) && (
                <Button
                  variant="quiet"
                  className="intake-clear"
                  onClick={resetFocus.clear(() => search(noFilter))}
                >
                  Clear filters
                </Button>
              )}
            </form>
            {history.error ? (
              <div className="intake-failure">
                <ErrorNotice
                  code={history.error}
                  surface="page"
                  capability="intake.history"
                  analytics={analytics}
                />
              </div>
            ) : !receipts || (history.loading && !receipts.items.length) ? (
              <p role="status" className="intake-hint">
                Loading reports...
              </p>
            ) : receipts.items.length === 0 ? (
              <div className="intake-empty" role="status">
                {filtered ? (
                  <MagnifyingGlass size={32} aria-hidden="true" />
                ) : (
                  <Files size={36} weight="duotone" aria-hidden="true" />
                )}
                <p>{filtered ? 'No reports match these filters.' : 'No receipts yet.'}</p>
                <span>
                  {filtered
                    ? 'Try a different search or clear the filters.'
                    : scope
                      ? 'Import a report for this workspace or choose All workspaces to see other receipts.'
                      : 'After you import a file, open its receipt here to review results or compare reports.'}
                </span>
              </div>
            ) : (
              <ul className="intake-receipts" aria-busy={history.loading}>
                {receipts.items.map((r) => (
                  <li key={r.id} className="receipt-row ph-no-capture">
                    <div id={'origin-' + r.id}>
                      <p className="receipt-title">
                        <Text value={r.repository} /> / <Text value={r.workspace} />
                      </p>
                      <p className="receipt-meta">
                        <strong>{formats[r.format]}</strong>
                        {r.channel.text !== formats[r.format] ? (
                          <span>
                            <Text value={r.channel} />
                          </span>
                        ) : null}
                      </p>
                      <p>{describe(r)}</p>
                      <p className="receipt-meta receipt-origin">
                        <span>
                          <GitBranch size={14} aria-hidden="true" />
                          <span className="sr-only">Branch </span>
                          <Text value={r.branch} />
                        </span>
                        <span>
                          <GitCommit size={14} aria-hidden="true" />
                          <span className="sr-only">Commit </span>
                          <code>{shortCommit(r.commit_sha.text)}</code>
                        </span>
                        <time dateTime={r.created_at}>
                          <span className="sr-only">Imported </span>
                          {formatTime(r.created_at)}
                        </time>
                      </p>
                    </div>
                    <Button
                      variant="quiet"
                      aria-describedby={'origin-' + r.id}
                      onClick={() => setSelected(r.id)}
                    >
                      View receipt <ArrowRight size={14} aria-hidden="true" />
                    </Button>
                  </li>
                ))}
              </ul>
            )}
            {page.controls(receipts?.next_cursor ?? null, history.loading)}
          </section>
        </div>
      )}
      <ReceiptDialog id={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
