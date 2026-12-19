// Plain-language security search (search.ask, search.get, search.list).
// Users ask plain-language questions over findings, cases, assets and events. Clearly indicates
// whether answered by AI (Auto / Pinned) or deterministic Fallback, shows the structured filter
// plan, and provides grounded links to real records.
import {
  ArrowClockwise,
  ArrowSquareOut,
  ClockCounterClockwise,
  MagnifyingGlass,
} from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf, pageOf } from '../api.js';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { useHistoryState } from '../navigation.js';
import {
  Button,
  ErrorNotice,
  INPUT,
  Link,
  Mark,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  Text,
  useApp,
} from '../ui.js';
import { ErrorLine, outside } from './workflow-ui.js';
import { StatusPill, formatMicros } from './parity-ui.js';
import { refreshSpendMeter } from './spend-meter.js';
import './parity.css';

const TARGETS = ['findings', 'cases', 'assets', 'events'] as const;
type Target = (typeof TARGETS)[number];

const findingMatchSchema = z.object({
  id: z.guid(),
  title: outside,
  source: z.string(),
  rule_id: z.string(),
  status: z.string(),
  severity: z.string(),
  asset_key: z.string(),
  overdue: z.boolean(),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
});

const caseMatchSchema = z.object({
  id: z.guid(),
  title: outside,
  status: z.string(),
  severity: z.string(),
  verdict: z.string(),
  alerts: z.int(),
  opened_at: z.string(),
  last_alert_at: z.string(),
});

const assetMatchSchema = z.object({
  id: z.guid(),
  key: z.string(),
  kind: z.string(),
  name: outside,
  first_seen_at: z.string(),
  last_seen_at: z.string(),
});

const eventMatchSchema = z.object({
  id: z.string(),
  at: z.string(),
  source: z.string(),
  action: z.string(),
  outcome: z.string(),
  actor_kind: z.string(),
  actor_id: outside.nullable(),
  target_kind: z.string().nullable(),
  target_id: outside.nullable(),
  country: z.string().nullable(),
});

const planSchema = z.object({
  targets: z.array(z.enum(TARGETS)),
  findings: z.record(z.string(), z.unknown()).nullable(),
  cases: z.record(z.string(), z.unknown()).nullable(),
  assets: z.record(z.string(), z.unknown()).nullable(),
  events: z.record(z.string(), z.unknown()).nullable(),
  limit_per_target: z.int(),
});

const provenanceSchema = z.object({
  model_call_id: z.guid(),
  profile: z.string(),
  router: z.enum(['auto', 'pinned']),
  model_used: z.string().nullable(),
  state: z.string(),
  cost_micros: z.int().nullable(),
  cost_source: z.string().nullable(),
  tokens_in: z.int().nullable(),
  tokens_out: z.int().nullable(),
  error_class: z.string().nullable(),
});

const searchDetailSchema = z.object({
  id: z.guid(),
  state: z.enum(['queued', 'running', 'done']),
  mode: z.enum(['model', 'fallback']).nullable(),
  fallback_reason: z.string().nullable(),
  question: outside,
  plan: planSchema.nullable(),
  explanation: outside.nullable(),
  provenance: provenanceSchema.nullable(),
  results: z
    .object({
      findings: z.object({ items: z.array(findingMatchSchema), truncated: z.boolean() }).nullable(),
      cases: z.object({ items: z.array(caseMatchSchema), truncated: z.boolean() }).nullable(),
      assets: z.object({ items: z.array(assetMatchSchema), truncated: z.boolean() }).nullable(),
      events: z.object({ items: z.array(eventMatchSchema), truncated: z.boolean() }).nullable(),
    })
    .nullable(),
  created_at: z.string(),
  finished_at: z.string().nullable(),
});

const searchSummarySchema = z.object({
  id: z.guid(),
  state: z.enum(['queued', 'running', 'done']),
  mode: z.enum(['model', 'fallback']).nullable(),
  fallback_reason: z.string().nullable(),
  question: outside,
  explanation: outside.nullable(),
  model_call_id: z.guid().nullable(),
  created_at: z.string(),
  finished_at: z.string().nullable(),
});

type SearchDetail = z.infer<typeof searchDetailSchema>;

const EXAMPLES = [
  'Critical overdue open findings',
  'Open high severity cases',
  'Failed sign-in events',
  'Domain and edge function assets',
];

function modeBadge(detail: Pick<SearchDetail, 'state' | 'mode' | 'provenance'>): {
  text: string;
  tone: 'go' | 'warn' | 'neutral' | 'signal';
} {
  if (detail.state !== 'done') return { text: label(detail.state), tone: 'signal' };
  if (detail.mode === 'model') {
    const route = detail.provenance?.router === 'pinned' ? 'Pinned' : 'Auto';
    return { text: `AI (${route})`, tone: 'go' };
  }
  return { text: 'Fallback', tone: 'warn' };
}

function formatPlanValue(v: unknown): string {
  if (Array.isArray(v)) return v.map((item) => formatPlanValue(item)).join(', ');
  if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return String(v);
  return JSON.stringify(v);
}

function planEntries(section: Record<string, unknown> | null): [string, string][] {
  if (!section) return [];
  const out: [string, string][] = [];
  for (const [k, v] of Object.entries(section)) {
    if (v === null || v === undefined || v === '') continue;
    out.push([k, formatPlanValue(v)]);
  }
  return out;
}

export function SearchScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const historyState = useHistoryState();
  const initialQuery = z.object({ q: z.string() }).safeParse(JSON.parse(historyState)).data?.q;
  const inputId = useId();
  const [question, setQuestion] = useState(initialQuery ?? '');
  const [targets, setTargets] = useState<Target[]>([...TARGETS]);
  const [active, setActive] = useState<SearchDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const [askError, setAskError] = useState<string | null>(null);
  const [pollError, setPollError] = useState<string | null>(null);
  const [pollAttempt, setPollAttempt] = useState(0);
  const pollTimer = useRef<number | null>(null);

  const history = useLoad(
    () => api.call('search.list', { limit: 15 }, pageOf(searchSummarySchema)),
    account.id
  );
  const reloadHistory = history.reload;

  // Sync query when Cmd+K or Back/Forward updates history.state.q while mounted.
  useEffect(() => {
    if (initialQuery !== undefined) setQuestion(initialQuery);
  }, [initialQuery, historyState]);

  // Poll search.get when an AI-backed search is queued or running.
  // Depend on stable reloadHistory (not `history`) so typing never resets the timer.
  useEffect(() => {
    if (!active || active.state === 'done' || pollError !== null) return;
    const id = active.id;
    let cancelled = false;
    const delay = pollAttempt > 0 ? 0 : 1500;
    pollTimer.current = window.setTimeout(() => {
      void api
        .call('search.get', { id }, searchDetailSchema)
        .then((next) => {
          if (cancelled) return;
          setPollError(null);
          setPollAttempt(0);
          setActive(next);
          if (next.state === 'done') {
            reloadHistory();
            refreshSpendMeter();
          }
        })
        .catch((caught: unknown) => {
          if (!cancelled) setPollError(errorCodeOf(caught));
        });
    }, delay);
    return () => {
      cancelled = true;
      if (pollTimer.current !== null) window.clearTimeout(pollTimer.current);
    };
  }, [active, api, reloadHistory, pollError, pollAttempt]);

  const toggleTarget = (target: Target) => {
    setTargets((prev) =>
      prev.includes(target)
        ? prev.length > 1
          ? prev.filter((t) => t !== target)
          : prev
        : [...prev, target]
    );
  };

  async function runQuestion(text: string): Promise<void> {
    const trimmed = text.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    setAskError(null);
    setPollError(null);
    setPollAttempt(0);
    try {
      const result = await api.call(
        'search.ask',
        { question: trimmed, targets, limit: 20 },
        searchDetailSchema
      );
      setActive(result);
      reloadHistory();
      refreshSpendMeter();
    } catch (caught) {
      setAskError(errorCodeOf(caught));
    } finally {
      setBusy(false);
    }
  }

  async function openHistory(id: string): Promise<void> {
    setAskError(null);
    setPollError(null);
    setPollAttempt(0);
    setBusy(true);
    try {
      const detail = await api.call('search.get', { id }, searchDetailSchema);
      setActive(detail);
      setQuestion(detail.question.text);
    } catch (caught) {
      setAskError(errorCodeOf(caught));
    } finally {
      setBusy(false);
    }
  }

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    void runQuestion(question);
  };

  const badge = active ? modeBadge(active) : null;
  const totalMatches = active?.results
    ? (active.results.findings?.items.length ?? 0) +
      (active.results.cases?.items.length ?? 0) +
      (active.results.assets?.items.length ?? 0) +
      (active.results.events?.items.length ?? 0)
    : 0;

  return (
    <div className="parity-page">
      <ScreenHeader title="Search">
        <Button onClick={history.reload} busy={history.loading}>
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh history
        </Button>
      </ScreenHeader>

      <section className="parity-panel" aria-label="Ask a security question">
        <form className="search-ask-form" onSubmit={onSubmit}>
          <label htmlFor={inputId} className="tag-type text-muted">
            Ask in plain language
          </label>
          <div className="search-ask-row">
            <input
              id={inputId}
              className={INPUT + ' ph-no-capture'}
              placeholder="Ask about findings, cases, assets or events (e.g. overdue critical findings)"
              maxLength={400}
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
            />
            <Button
              type="submit"
              variant="primary"
              busy={busy}
              busyLabel="Searching..."
              disabled={!question.trim()}
            >
              <MagnifyingGlass size={16} aria-hidden="true" />
              Search
            </Button>
          </div>
          <fieldset className="flex flex-wrap items-center gap-4 text-sm">
            <legend className="sr-only">Record types to search</legend>
            {TARGETS.map((target) => (
              <label key={target} className="inline-flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  checked={targets.includes(target)}
                  onChange={() => toggleTarget(target)}
                />
                <span>{label(target)}</span>
              </label>
            ))}
          </fieldset>
          <div className="search-prompts" aria-label="Suggested questions">
            {EXAMPLES.map((prompt) => (
              <button
                key={prompt}
                type="button"
                className="search-prompt-chip"
                onClick={() => {
                  setQuestion(prompt);
                  void runQuestion(prompt);
                }}
              >
                {prompt}
              </button>
            ))}
          </div>
          {askError ? <ErrorLine error={askError} /> : null}
        </form>
      </section>

      <div className="parity-split">
        <div className="flex min-w-0 flex-col gap-4">
          {active ? (
            <>
              <section className="parity-panel" aria-label="Search answer and plan">
                <div className="parity-panel-head">
                  <h2 className="ph-no-capture">
                    <Text value={active.question} />
                  </h2>
                  <div className="flex flex-wrap items-center gap-2">
                    {badge ? (
                      <StatusPill tone={badge.tone} dot>
                        {badge.text}
                      </StatusPill>
                    ) : null}
                    {active.fallback_reason ? (
                      <StatusPill tone="neutral">{label(active.fallback_reason)}</StatusPill>
                    ) : null}
                    {active.provenance?.model_used ? (
                      <span className="font-mono text-xs text-muted">
                        {active.provenance.model_used}
                        {active.provenance.cost_micros !== null
                          ? ' / ' + formatMicros(active.provenance.cost_micros)
                          : ''}
                      </span>
                    ) : null}
                  </div>
                </div>
                {active.explanation ? (
                  <p className="ph-no-capture text-sm text-muted">
                    <Text value={active.explanation} />
                  </p>
                ) : null}
                {active.state !== 'done' ? (
                  pollError !== null ? (
                    <ErrorLine
                      error={pollError}
                      retry={() => {
                        setPollError(null);
                        setPollAttempt((n) => n + 1);
                      }}
                    />
                  ) : (
                    <p role="status" className="text-sm text-muted">
                      Translating question and running grounded queries...
                    </p>
                  )
                ) : null}
                {active.plan ? (
                  <div className="flex flex-col gap-2">
                    <p className="tag-type text-muted">Structured filter plan</p>
                    <div className="flex flex-wrap gap-2">
                      {active.plan.targets.map((target) => {
                        const entries = planEntries(active.plan?.[target] ?? null);
                        return (
                          <span
                            key={target}
                            className="parity-pill parity-pill-wrap"
                            data-tone="neutral"
                          >
                            {target}
                            {entries.length > 0
                              ? ': ' + entries.map(([k, v]) => `${k}=${v}`).join(' ')
                              : ': all'}
                          </span>
                        );
                      })}
                    </div>
                  </div>
                ) : null}
              </section>

              {active.state === 'done' && active.results ? (
                <>
                  {totalMatches === 0 ? (
                    <section className="parity-panel">
                      <p className="text-sm text-muted">
                        No records matched this structured filter plan. Try broader terms or select
                        additional record types.
                      </p>
                    </section>
                  ) : null}

                  {active.results.findings && active.results.findings.items.length > 0 ? (
                    <section className="parity-panel" aria-label="Matching findings">
                      <div className="parity-panel-head">
                        <h2>Findings ({active.results.findings.items.length})</h2>
                        {active.results.findings.truncated ? (
                          <span className="tag-type text-muted">Truncated</span>
                        ) : null}
                      </div>
                      <TableFrame label="Search findings">
                        <thead>
                          <tr>
                            <th scope="col" className={TH}>
                              Finding
                            </th>
                            <th scope="col" className={TH}>
                              Severity
                            </th>
                            <th scope="col" className={TH}>
                              Status
                            </th>
                            <th scope="col" className={TH}>
                              Asset
                            </th>
                          </tr>
                        </thead>
                        <tbody className="ph-no-capture">
                          {active.results.findings.items.map((f) => (
                            <tr key={f.id}>
                              <td className={TD}>
                                <Link
                                  to={'/findings/' + f.id}
                                  className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
                                >
                                  <Text value={f.title} />
                                  <ArrowSquareOut size={14} aria-hidden="true" />
                                </Link>
                                <div className="font-mono text-xs text-muted">{f.rule_id}</div>
                              </td>
                              <td className={TD}>
                                <Mark value={f.severity} />
                              </td>
                              <td className={TD}>
                                {label(f.status)}
                                {f.overdue ? <> &middot; Overdue</> : null}
                              </td>
                              <td className={TD + ' font-mono text-xs'}>{f.asset_key}</td>
                            </tr>
                          ))}
                        </tbody>
                      </TableFrame>
                    </section>
                  ) : null}

                  {active.results.cases && active.results.cases.items.length > 0 ? (
                    <section className="parity-panel" aria-label="Matching cases">
                      <div className="parity-panel-head">
                        <h2>Cases ({active.results.cases.items.length})</h2>
                      </div>
                      <TableFrame label="Search cases">
                        <thead>
                          <tr>
                            <th scope="col" className={TH}>
                              Case
                            </th>
                            <th scope="col" className={TH}>
                              Severity
                            </th>
                            <th scope="col" className={TH}>
                              Status
                            </th>
                            <th scope="col" className={TH}>
                              Opened
                            </th>
                          </tr>
                        </thead>
                        <tbody className="ph-no-capture">
                          {active.results.cases.items.map((c) => (
                            <tr key={c.id}>
                              <td className={TD}>
                                <Link
                                  to={'/cases/' + c.id}
                                  className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
                                >
                                  <Text value={c.title} />
                                  <ArrowSquareOut size={14} aria-hidden="true" />
                                </Link>
                              </td>
                              <td className={TD}>
                                <Mark value={c.severity} />
                              </td>
                              <td className={TD}>{label(c.status)}</td>
                              <td className={TD + ' whitespace-nowrap'}>
                                {formatTime(c.opened_at)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </TableFrame>
                    </section>
                  ) : null}

                  {active.results.assets && active.results.assets.items.length > 0 ? (
                    <section className="parity-panel" aria-label="Matching assets">
                      <div className="parity-panel-head">
                        <h2>Assets ({active.results.assets.items.length})</h2>
                        <Link to="/assets" className="text-xs text-accent hover:underline">
                          Open Assets
                        </Link>
                      </div>
                      <TableFrame label="Search assets">
                        <thead>
                          <tr>
                            <th scope="col" className={TH}>
                              Name
                            </th>
                            <th scope="col" className={TH}>
                              Kind
                            </th>
                            <th scope="col" className={TH}>
                              Key
                            </th>
                          </tr>
                        </thead>
                        <tbody className="ph-no-capture">
                          {active.results.assets.items.map((a) => (
                            <tr key={a.id}>
                              <td className={TD}>
                                <Text value={a.name} />
                              </td>
                              <td className={TD}>{label(a.kind)}</td>
                              <td className={TD + ' font-mono text-xs'}>{a.key}</td>
                            </tr>
                          ))}
                        </tbody>
                      </TableFrame>
                    </section>
                  ) : null}

                  {active.results.events && active.results.events.items.length > 0 ? (
                    <section className="parity-panel" aria-label="Matching events">
                      <div className="parity-panel-head">
                        <h2>Events ({active.results.events.items.length})</h2>
                        <Link to="/events" className="text-xs text-accent hover:underline">
                          Open Events
                        </Link>
                      </div>
                      <TableFrame label="Search events">
                        <thead>
                          <tr>
                            <th scope="col" className={TH}>
                              Time
                            </th>
                            <th scope="col" className={TH}>
                              Action
                            </th>
                            <th scope="col" className={TH}>
                              Outcome
                            </th>
                            <th scope="col" className={TH}>
                              Source
                            </th>
                          </tr>
                        </thead>
                        <tbody className="ph-no-capture">
                          {active.results.events.items.map((ev) => (
                            <tr key={ev.id}>
                              <td className={TD + ' whitespace-nowrap'}>{formatTime(ev.at)}</td>
                              <td className={TD + ' font-mono text-xs'}>{ev.action}</td>
                              <td className={TD}>{label(ev.outcome)}</td>
                              <td className={TD + ' font-mono text-xs'}>{ev.source}</td>
                            </tr>
                          ))}
                        </tbody>
                      </TableFrame>
                    </section>
                  ) : null}
                </>
              ) : null}
            </>
          ) : (
            <section className="parity-panel">
              <h2>Ask across the desk</h2>
              <p className="text-sm text-muted">
                Every query translates into a validated filter plan over findings, cases, assets and
                events. When server AI is off, held or over budget, search runs deterministically in
                Fallback mode without leaving this installation.
              </p>
            </section>
          )}
        </div>

        <aside className="parity-panel" aria-label="Recent searches">
          <div className="parity-panel-head">
            <h2 className="inline-flex items-center gap-2">
              <ClockCounterClockwise size={17} aria-hidden="true" />
              Recent searches
            </h2>
          </div>
          {history.error ? (
            <ErrorNotice
              code={history.error}
              surface="page"
              capability="search.list"
              analytics={analytics}
            />
          ) : history.loading && !history.data ? (
            <p className="text-sm text-muted" role="status">
              Loading history...
            </p>
          ) : !history.data || history.data.items.length === 0 ? (
            <p className="text-sm text-muted">Your recent searches appear here.</p>
          ) : (
            <ul className="ph-no-capture divide-y divide-line text-sm">
              {history.data.items.map((item) => (
                <li key={item.id} className="py-2 first:pt-0 last:pb-0">
                  <button
                    type="button"
                    className="flex w-full flex-col items-start gap-1 rounded-[var(--radius-control)] p-1.5 text-left hover:bg-sunken"
                    onClick={() => void openHistory(item.id)}
                  >
                    <span className="font-medium text-ink">
                      <Text value={item.question} />
                    </span>
                    <span className="flex flex-wrap items-center gap-2 text-xs text-muted">
                      <span>{item.mode === 'model' ? 'AI' : label(item.mode ?? item.state)}</span>
                      <span>{formatTime(item.created_at)}</span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </aside>
      </div>
    </div>
  );
}
