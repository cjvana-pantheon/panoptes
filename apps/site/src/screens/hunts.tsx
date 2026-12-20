// Hunts: run a saved rule, or a draft written as JSON, over past events, and read what it found.
// A hunt never raises an alert or opens a case by itself; opening a case from a match is a
// person's own act. Each hunt states the bounds it hit (the row cap, the statement timeout) and,
// for a rule that reads addresses, how many events had no address data, so a quiet hunt is not
// read as "nothing happened". A rule's title and a match's identity, summary and evidence are
// what a person, a file or an event wrote: React renders them as text.

import { type ReactNode, useEffect, useRef, useState } from 'react';
import {
  type Retrohunt,
  type RetrohuntListItem,
  type RetrohuntMatch,
  caseOpenedSchema,
  detectionListSchema,
  errorCodeOf,
  retrohuntListSchema,
  retrohuntSchema,
  retrohuntStartedSchema,
} from '../api.js';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { type Loaded, useLoad } from '../load.js';
import { navigate } from '../navigation.js';
import {
  Button,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  Pager,
  ScreenHeader,
  Text,
  useApp,
} from '../ui.js';

const DAY_MS = 86_400_000;
const POLL_MS = 2_000;
const DRAFT = 'draft';
type RuleOption = { key: string; value: string; title: string };

export function HuntsScreen({ huntId }: { huntId: string | null }): ReactNode {
  return huntId === null ? <HuntList /> : <HuntDetail huntId={huntId} />;
}

function rangeText(hunt: { since: string; until: string }): string {
  return `${formatTime(hunt.since)} to ${formatTime(hunt.until)}`;
}

function ruleText(hunt: { detection_key: string | null; rule_version: number | null }): string {
  if (hunt.detection_key === null) return 'Draft';
  return `${hunt.detection_key}${hunt.rule_version === null ? '' : `, version ${hunt.rule_version}`}`;
}

/** Hunts on one page of the list. */
const HUNTS_PAGE = 25;

function HuntList(): ReactNode {
  const { api, analytics } = useApp();
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const cursor = cursors[cursors.length - 1] ?? null;
  const input = { limit: HUNTS_PAGE, ...(cursor === null ? {} : { cursor }) };
  const list = useLoad(
    () => api.call('hunts.list', input, retrohuntListSchema),
    `hunts ${JSON.stringify(input)}`
  );
  const rules = useLoad(async () => {
    const result = await api.call('detections.list', {}, detectionListSchema);
    return result.items
      .filter((item) => item.kind === 'rule')
      .map(({ key, title }) => ({
        key,
        // A saved rule may itself be named draft. Its value must not open the JSON editor.
        value: key === DRAFT ? 'saved:draft' : key,
        title: title.text,
      }));
  }, 'hunt-rules');
  const items = list.data?.items ?? [];
  const nextCursor = list.data?.next_cursor ?? null;
  return (
    <div className="flex flex-col gap-5">
      <ScreenHeader title="Hunts">
        <Button
          onClick={() => {
            list.reload();
            rules.reload();
          }}
          busy={list.loading || rules.loading}
          busyLabel="Refreshing..."
        >
          Refresh
        </Button>
      </ScreenHeader>
      <p className="max-w-[65ch] text-sm text-muted">
        A hunt runs a rule over events already stored, up to 92 days back, and keeps what matched
        for 90 days. It raises no alert and opens no case; you open a case from a match.
      </p>
      <StartHunt rules={rules} />
      <section aria-labelledby="hunts-recent-title" className="flex flex-col gap-3">
        <h2 id="hunts-recent-title" className="text-base font-semibold">
          Recent hunts
        </h2>
        {list.error !== null ? (
          <ErrorNotice
            code={list.error}
            surface="page"
            capability="hunts.list"
            analytics={analytics}
          />
        ) : list.loading && list.data === null ? (
          <p className="text-sm text-muted">Loading...</p>
        ) : items.length === 0 ? (
          <p className="text-sm text-muted">No hunt has been run.</p>
        ) : (
          <ul
            aria-label="Hunts"
            className="flex flex-col divide-y divide-line border-y border-line"
          >
            {items.map((hunt) => (
              <HuntRow key={hunt.id} hunt={hunt} />
            ))}
          </ul>
        )}
        <Pager
          canPrevious={cursors.length > 1}
          canNext={nextCursor !== null}
          busy={list.loading}
          onPrevious={() => setCursors((stack) => stack.slice(0, -1))}
          onNext={() => {
            if (nextCursor !== null) setCursors((stack) => [...stack, nextCursor]);
          }}
        />
      </section>
    </div>
  );
}

function HuntRow({ hunt }: { hunt: RetrohuntListItem }): ReactNode {
  return (
    <li
      data-testid="hunt"
      className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 py-2.5 text-sm"
    >
      <span className="ph-no-capture flex min-w-0 flex-col gap-0.5">
        <Link
          to={`/hunts/${hunt.id}`}
          className="font-semibold text-accent underline-offset-2 hover:underline"
        >
          <Text value={hunt.title} />
        </Link>
        <span className="font-mono text-xs text-muted">{ruleText(hunt)}</span>
      </span>
      <span className="text-muted">
        {rangeText(hunt)}, {label(hunt.state)}
        {hunt.state === 'done'
          ? `, ${hunt.matches} ${hunt.matches === 1 ? 'match' : 'matches'}`
          : ''}
      </span>
    </li>
  );
}

function StartHunt({ rules }: { rules: Loaded<RuleOption[]> }): ReactNode {
  const { api, analytics } = useApp();
  const picker = useRef<HTMLSelectElement>(null);
  const [rule, setRule] = useState('');
  const [days, setDays] = useState('30');
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Remember even the initial choice. A refresh may reorder or remove saved rules.
  const available = rules.loading ? [] : (rules.data ?? []);
  const first = available[0]?.value;
  useEffect(() => {
    if (first) setRule((previous) => previous || first);
  }, [first]);
  const choice = rule || first || '';
  const saved = available.find((item) => item.value === choice);
  const chosen = saved?.value ?? (choice === DRAFT ? DRAFT : '');
  const status = rules.loading
    ? 'Loading saved rules...'
    : rules.error
      ? 'Saved rules are unavailable.'
      : available.length === 0
        ? 'No saved rules are available. You can use a draft.'
        : !chosen
          ? 'The selected rule is no longer available. Choose another rule or a draft.'
          : null;

  const start = async (): Promise<void> => {
    if (busy || !chosen) return;
    setProblem(null);
    setError(null);
    const span = Number(days);
    if (!Number.isInteger(span) || span < 1 || span > 92) {
      setProblem('Give a whole number of days from 1 to 92.');
      return;
    }
    let document: unknown = undefined;
    if (chosen === DRAFT) {
      try {
        document = JSON.parse(draft) as unknown;
      } catch {
        setProblem('The draft is not JSON. Write the rule document as a JSON object.');
        return;
      }
      if (typeof document !== 'object' || document === null || Array.isArray(document)) {
        setProblem('The draft must be a JSON object.');
        return;
      }
    }
    const until = new Date();
    const since = new Date(until.getTime() - span * DAY_MS);
    setBusy(true);
    try {
      const started = await api.call(
        'hunts.start',
        {
          ...(saved ? { key: saved.key } : { document }),
          since: since.toISOString(),
          until: until.toISOString(),
        },
        retrohuntStartedSchema
      );
      navigate(`/hunts/${started.id}`);
    } catch (caught) {
      const code = errorCodeOf(caught);
      if (code === 'invalid_input' && chosen === DRAFT) {
        setProblem(
          'The draft is not a valid rule. The detection language guide says what each part holds.'
        );
      } else setError(code);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      aria-labelledby="hunt-start-title"
      className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-line bg-surface p-4"
    >
      <h2 id="hunt-start-title" className="text-base font-semibold">
        Start a hunt
      </h2>
      <div className="grid gap-3 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <Field label="Rule" htmlFor="hunt-rule">
          <select
            id="hunt-rule"
            ref={picker}
            className={`${INPUT} ph-no-capture`}
            value={chosen}
            aria-describedby={status ? 'hunt-rule-status' : undefined}
            onChange={(event) => {
              setRule(event.target.value);
              setProblem(null);
              setError(null);
            }}
          >
            {!chosen && (
              <option value="" disabled>
                Choose a rule
              </option>
            )}
            {available.map((item) => (
              <option key={item.key} value={item.value}>
                {item.title}
              </option>
            ))}
            <option value={DRAFT}>A draft rule, written as JSON</option>
          </select>
          {status && (
            <p id="hunt-rule-status" role="status" className="text-sm text-muted">
              {status}
            </p>
          )}
          {rules.error && (
            <div className="flex flex-wrap items-center gap-2">
              <ErrorNotice
                code={rules.error}
                surface="form"
                capability="detections.list"
                analytics={analytics}
              />
              <Button
                onClick={() => {
                  picker.current?.focus();
                  rules.reload();
                }}
              >
                Retry rules
              </Button>
            </div>
          )}
        </Field>
        <Field label="Days back" htmlFor="hunt-days" hint="From 1 to 92.">
          <input
            id="hunt-days"
            className={INPUT}
            inputMode="numeric"
            value={days}
            onChange={(event) => setDays(event.target.value)}
          />
        </Field>
      </div>
      {chosen === DRAFT ? (
        <Field
          label="Draft rule"
          htmlFor="hunt-draft"
          hint="A rule document as a JSON object; it is not saved."
        >
          <textarea
            id="hunt-draft"
            className={`${INPUT} ph-no-capture min-h-40 py-2 font-mono text-xs`}
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            spellCheck={false}
          />
        </Field>
      ) : null}
      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          onClick={() => void start()}
          busy={busy}
          busyLabel="Starting..."
          disabled={!chosen}
        >
          Start hunt
        </Button>
        {problem === null ? null : (
          <p role="alert" className="text-sm text-danger">
            {problem}
          </p>
        )}
      </div>
      {error === null ? null : (
        <ErrorNotice code={error} surface="form" capability="hunts.start" analytics={analytics} />
      )}
    </section>
  );
}

function boundsText(hunt: Retrohunt): string[] {
  const result = hunt.result ?? {};
  const lines: string[] = [];
  if (typeof result.events_read === 'number') {
    lines.push(`Read ${result.events_read.toLocaleString()} events.`);
  }
  if (result.row_cap_hit === true) {
    lines.push(
      `Stopped at the row cap of ${hunt.bounds.row_cap.toLocaleString()} events. The hunt did not read later events in the range.`
    );
  }
  if (result.timed_out === true) {
    lines.push(
      `The query reached its ${hunt.bounds.statement_timeout_ms / 1000} second limit. Try a shorter time range.`
    );
  }
  if (result.matches_capped === true) lines.push('Only the first 500 matches were kept.');
  if (typeof result.events_without_address_data === 'number') {
    lines.push(
      result.events_without_address_data === 0
        ? 'Every event this rule reads had address data.'
        : `${result.events_without_address_data.toLocaleString()} events this rule reads had no address data (stored before the address sources, or with no address), so it could not match them.`
    );
  }
  if (result.error === 'not_compilable')
    lines.push('The rule no longer compiles, so nothing was read.');
  return lines;
}

function emptyHuntText(hunt: Retrohunt): string {
  if (hunt.state === 'failed') {
    return hunt.result?.timed_out === true
      ? 'The hunt stopped before it could save results.'
      : 'This hunt failed. Check the rule and try again from All hunts.';
  }
  if (hunt.result?.row_cap_hit === true) return 'No matches in the events checked.';
  return hunt.retention_warning === null
    ? 'Nothing in the range matched.'
    : 'No retained events matched.';
}

function HuntDetail({ huntId }: { huntId: string }): ReactNode {
  const { api, analytics } = useApp();
  const page = useLoad(
    () => api.call('hunts.get', { id: huntId }, retrohuntSchema),
    `hunt-${huntId}`
  );
  const hunt = page.data;
  const { reload } = page;
  const running = hunt !== null && (hunt.state === 'queued' || hunt.state === 'running');

  useEffect(() => {
    if (!running) return;
    const timer = setInterval(reload, POLL_MS);
    return () => clearInterval(timer);
  }, [running, reload]);

  return (
    <div className="flex flex-col gap-5">
      <ScreenHeader title="Hunt">
        <Link to="/hunts" className="text-sm text-accent underline-offset-2 hover:underline">
          All hunts
        </Link>
      </ScreenHeader>
      {page.error !== null ? (
        <ErrorNotice
          code={page.error}
          surface="page"
          capability="hunts.get"
          analytics={analytics}
        />
      ) : hunt === null ? (
        <p className="text-sm text-muted">Loading...</p>
      ) : (
        <>
          <div className="flex flex-col gap-1">
            <h2 className="ph-no-capture text-base font-semibold">
              <Text value={hunt.title} />
            </h2>
            <p className="ph-no-capture font-mono text-xs text-muted">{ruleText(hunt)}</p>
            <p className="text-sm text-muted">{rangeText(hunt)}</p>
          </div>
          {hunt.retention_warning === null ? null : (
            <p role="status" className="text-sm font-medium">
              {hunt.retention_warning}
            </p>
          )}
          <p role="status" className="text-sm" data-testid="hunt-state">
            {running
              ? 'Running. This page updates by itself.'
              : `${label(hunt.state)}${hunt.finished_at === null ? '' : `, ${formatTime(hunt.finished_at)}`}.`}
          </p>
          {running ? null : (
            <ul aria-label="What this hunt read" className="flex flex-col gap-1 text-sm text-muted">
              {boundsText(hunt).map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          )}
          {running ? null : hunt.matches.length === 0 ? (
            <p className="text-sm text-muted">{emptyHuntText(hunt)}</p>
          ) : (
            <ul aria-label="Matches" className="flex flex-col gap-3">
              {hunt.matches.map((match) => (
                <MatchCard key={match.id} hunt={hunt} match={match} reload={reload} />
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}

function subjectOf(match: RetrohuntMatch): ReactNode {
  if (match.identity !== null && match.network !== null) {
    return (
      <>
        <Text value={match.identity} /> from {match.network}
      </>
    );
  }
  if (match.identity !== null) return <Text value={match.identity} />;
  return match.network ?? 'No subject';
}

function MatchCard({
  hunt,
  match,
  reload,
}: {
  hunt: Retrohunt;
  match: RetrohuntMatch;
  reload: () => void;
}): ReactNode {
  const { api, analytics } = useApp();
  const [samples, setSamples] = useState<Retrohunt['samples'] | null>(null);
  const [busy, setBusy] = useState<'samples' | 'case' | null>(null);
  const [error, setError] = useState<{ code: string; capability: string } | null>(null);
  const titleId = `match-${match.id}`;

  const showSamples = async (): Promise<void> => {
    if (busy !== null) return;
    setBusy('samples');
    setError(null);
    try {
      const read = await api.call(
        'hunts.get',
        { id: hunt.id, match_id: match.id },
        retrohuntSchema
      );
      setSamples(read.samples);
    } catch (caught) {
      setError({ code: errorCodeOf(caught), capability: 'hunts.get' });
    } finally {
      setBusy(null);
    }
  };

  const openCase = async (): Promise<void> => {
    if (busy !== null) return;
    setBusy('case');
    setError(null);
    try {
      const opened = await api.call(
        'hunts.open_case',
        { hunt_id: hunt.id, match_id: match.id },
        caseOpenedSchema
      );
      reload();
      navigate(`/cases/${opened.case_id}`);
    } catch (caught) {
      setError({ code: errorCodeOf(caught), capability: 'hunts.open_case' });
    } finally {
      setBusy(null);
    }
  };

  return (
    <li
      aria-labelledby={titleId}
      data-testid="hunt-match"
      className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-line bg-surface p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1">
          <h3 id={titleId} className="ph-no-capture text-sm font-semibold [overflow-wrap:anywhere]">
            {subjectOf(match)}
          </h3>
          {match.summary === null ? null : (
            <p className="ph-no-capture max-w-[70ch] text-sm text-muted">
              <Text value={match.summary} />
            </p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            onClick={() => void showSamples()}
            busy={busy === 'samples'}
            busyLabel="Opening..."
          >
            Show sample events
          </Button>
          {match.case_id === null ? (
            <Button
              variant="primary"
              onClick={() => void openCase()}
              busy={busy === 'case'}
              busyLabel="Opening a case..."
            >
              Open a case
            </Button>
          ) : (
            <Link
              to={`/cases/${match.case_id}`}
              className="self-center text-sm text-accent underline-offset-2 hover:underline"
            >
              Its case
            </Link>
          )}
        </div>
      </div>
      <dl className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
        <div className="flex flex-col gap-0.5">
          <dt className="text-xs font-semibold text-muted">Severity</dt>
          <dd>
            <Mark value={match.severity} />
          </dd>
        </div>
        <div className="flex flex-col gap-0.5">
          <dt className="text-xs font-semibold text-muted">Events</dt>
          <dd className="tabular-nums">{match.events.toLocaleString()}</dd>
        </div>
        <div className="flex flex-col gap-0.5">
          <dt className="text-xs font-semibold text-muted">First</dt>
          <dd>{formatTime(match.first_at)}</dd>
        </div>
        <div className="flex flex-col gap-0.5">
          <dt className="text-xs font-semibold text-muted">Last</dt>
          <dd>{formatTime(match.last_at)}</dd>
        </div>
      </dl>
      {error === null ? null : (
        <ErrorNotice
          code={error.code}
          surface="form"
          capability={error.capability}
          analytics={analytics}
        />
      )}
      {samples === null ? null : (
        <div className="overflow-x-auto">
          <table aria-label="Sample events" className="ph-no-capture w-full text-left text-sm">
            <thead>
              <tr className="text-xs text-muted">
                <th scope="col" className="px-2 py-1.5 font-semibold">
                  Time
                </th>
                <th scope="col" className="px-2 py-1.5 font-semibold">
                  Action
                </th>
                <th scope="col" className="px-2 py-1.5 font-semibold">
                  Outcome
                </th>
                <th scope="col" className="px-2 py-1.5 font-semibold">
                  Actor
                </th>
                <th scope="col" className="px-2 py-1.5 font-semibold">
                  Target
                </th>
                <th scope="col" className="px-2 py-1.5 font-semibold">
                  Address
                </th>
              </tr>
            </thead>
            <tbody>
              {samples.map((event) => (
                <tr key={event.id} data-testid="hunt-sample" className="border-t border-line">
                  <td className="px-2 py-1.5 whitespace-nowrap">{formatTime(event.at)}</td>
                  <td className="px-2 py-1.5">{label(event.action)}</td>
                  <td className="px-2 py-1.5">{label(event.outcome)}</td>
                  <td className="px-2 py-1.5">
                    {label(event.actor_kind)}
                    {event.actor_id === null ? null : (
                      <>
                        {' '}
                        <Text value={event.actor_id} />
                      </>
                    )}
                  </td>
                  <td className="px-2 py-1.5">
                    {event.target_id === null ? '' : <Text value={event.target_id} />}
                  </td>
                  <td className="px-2 py-1.5 font-mono text-xs">{event.ip ?? ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </li>
  );
}
