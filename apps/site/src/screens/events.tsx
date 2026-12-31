// Events: a search of the activity events (by identity, action, time, source and address), and a
// hunt: a structured count over events (events.hunt) whose exact query, SQL and parameters, is
// shown above its rows. Every actor id, target, address and grouped value is outside text.

import type { EventFilterKey } from '@panoptes/analytics';
import type { EventAction, EventActorKind, EventOutcome } from '@panoptes/core';
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from 'react';
import {
  type ActivityEvent,
  type Hunt,
  activityEventSchema,
  errorCodeOf,
  huntSchema,
  pageOf,
} from '../api.js';
import {
  EVENT_ACTIONS,
  EVENT_ACTOR_KINDS,
  EVENT_OUTCOMES,
  HUNT_BUCKETS,
  HUNT_GROUPS,
  type HuntGroup,
  label,
} from '../enums.js';
import { formatTime, isoFromLocal, localInputValue } from '../format.js';
import { isAddressOrBlock, isValidSource } from './form-validation.js';
import { useLoad } from '../load.js';
import {
  Button,
  ErrorNotice,
  Field,
  INPUT,
  Pager,
  ScreenHeader,
  TD,
  TH,
  DataCell,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { SavedViews } from './views.js';
import { draftFromQuestion } from './event-question.js';
import { EventTable } from './cases.js';
import { z } from 'zod';
import { ChartBar, Database, Rows, MagnifyingGlass } from '@phosphor-icons/react';
import { EventVolume } from './event-volume.js';
import { SiemWorkspace } from './siem-workspace.js';
import './events.css';
import { navigate, useHistoryState } from '../navigation.js';
import { providerSourceFromHistory } from './providers-schema.js';

const PAGE_SIZE = 25;
const HUNT_GROUPS_MAX = 4;
const HUNT_LIMIT_MAX = 500;
const DAY_MS = 86_400_000;

function pick<T extends string>(options: readonly T[], value: string): T | '' {
  return options.find((option) => option === value) ?? '';
}

export function EventsScreen(): ReactNode {
  const entry = useHistoryState();
  const prior = z
    .object({ activity: z.enum(['log', 'hunt', 'siem']), source: z.string().max(512) })
    .safeParse(JSON.parse(entry)).data;
  const original = prior?.source ?? entry;
  const source = providerSourceFromHistory(original);
  const activity = prior?.activity ?? 'log';
  const log = activity === 'log';
  const hunt = activity === 'hunt';
  const siem = activity === 'siem';
  const [opened, setOpened] = useState(log);
  const [siemOpened, setSiemOpened] = useState(siem);
  function show(next: 'log' | 'hunt' | 'siem') {
    if (next === 'log') setOpened(true);
    if (next === 'siem') setSiemOpened(true);
    navigate('/events', {
      replace: true,
      state: { activity: next, source: source ? original : 'null' },
    });
  }
  return (
    <div className="event-page">
      <ScreenHeader title="Events">
        <div className="event-views" role="group" aria-label="Event view">
          <Button aria-pressed={log} onClick={() => show('log')}>
            <Rows aria-hidden size={16} />
            Event log
          </Button>
          <Button aria-pressed={hunt} onClick={() => show('hunt')}>
            <ChartBar aria-hidden size={16} />
            Hunt
          </Button>
          <Button aria-pressed={siem} onClick={() => show('siem')}>
            <Database aria-hidden size={16} />
            SIEM
          </Button>
        </div>
      </ScreenHeader>
      <div hidden={!log}>{opened || log ? <EventSearch key={source} source={source} /> : null}</div>
      <div hidden={!hunt} className="event-hunt">
        <HuntForm />
      </div>
      <div hidden={!siem}>{siemOpened || siem ? <SiemWorkspace /> : null}</div>
    </div>
  );
}

interface Search {
  actorKind: EventActorKind | '';
  actorId: string;
  action: EventAction | '';
  since: string;
  until: string;
  source: string;
  address: string;
}

const NO_SEARCH: Search = {
  actorKind: '',
  actorId: '',
  action: '',
  since: '',
  until: '',
  source: '',
  address: '',
};

function searchKeys(search: Search): EventFilterKey[] {
  const keys: EventFilterKey[] = [];
  if (search.actorKind !== '' || search.actorId.trim() !== '') keys.push('identity');
  if (search.action !== '') keys.push('action');
  if (search.since !== '') keys.push('since');
  if (search.until !== '') keys.push('until');
  if (search.source.trim() !== '') keys.push('source');
  if (search.address.trim() !== '') keys.push('address');
  return keys;
}

function searchCriteria(search: Search): Record<string, unknown> {
  const since = isoFromLocal(search.since);
  const until = isoFromLocal(search.until);
  const actorId = search.actorId.trim();
  const source = search.source.trim();
  const address = search.address.trim();
  return {
    ...(search.actorKind === '' ? {} : { actor_kind: search.actorKind }),
    ...(actorId === '' ? {} : { actor_id: actorId }),
    ...(search.action === '' ? {} : { action: [search.action] }),
    ...(since === null ? {} : { since }),
    ...(until === null ? {} : { until }),
    ...(source === '' ? {} : { source }),
    ...(address === '' ? {} : { address }),
  };
}

function EventSearch({ source }: { source: string }): ReactNode {
  const { api, analytics } = useApp();
  const id = useId();
  const [draft, setDraft] = useState<Search>({ ...NO_SEARCH, source });
  const [recent, setRecent] = useState<Search | null>(null);
  const [search, setSearch] = useState<Search>({ ...NO_SEARCH, source });
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const cursor = cursors[cursors.length - 1] ?? null;
  const [version, setVersion] = useState(0);
  const results = useRef<HTMLElement>(null);
  const searched = useRef(false);
  const criteria = searchCriteria(search);
  const input = { ...criteria, limit: PAGE_SIZE, ...(cursor ? { cursor } : {}) };
  const page = useLoad(
    () => api.call('events.search', input, pageOf(activityEventSchema)),
    JSON.stringify([version, input])
  );
  const items: ActivityEvent[] = page.data?.items ?? [];
  const nextCursor = page.data?.next_cursor ?? null;

  useEffect(() => {
    if (!searched.current || page.loading || !page.data) return;
    searched.current = false;
    analytics.track('events_searched', {
      filter_keys: searchKeys(search),
      result_count: page.data.items.length,
    });
  }, [analytics, page.data, page.loading, search]);

  const [previous, setPrevious] = useState<Pick<Search, 'since' | 'until'> | null>(null);
  const since = isoFromLocal(draft.since);
  const until = isoFromLocal(draft.until);
  const invalidDates = !!(
    (draft.since && (!since || localInputValue(new Date(since)) !== draft.since.slice(0, 16))) ||
    (draft.until && (!until || localInputValue(new Date(until)) !== draft.until.slice(0, 16))) ||
    (since && until && Date.parse(since) >= Date.parse(until))
  );
  const invalidSource = draft.source.trim() !== '' && !isValidSource(draft.source);
  const invalidAddress = draft.address.trim() !== '' && !isAddressOrBlock(draft.address);
  const invalid = invalidDates || invalidSource || invalidAddress;
  const dirty = Object.keys(NO_SEARCH).some(
    (k) => draft[k as keyof Search] !== search[k as keyof Search]
  );
  function apply(next: Search, undo: typeof previous = null) {
    searched.current = true;
    setRecent(next);
    setPrevious(undo);
    setVersion((v) => v + 1);
    setDraft(next);
    setSearch(next);
    setCursors([null]);
  }
  function changeDates(next: Pick<Search, 'since' | 'until'>, restore = false) {
    // The initiating button disappears while reloading the volume.
    results.current?.focus({ preventScroll: true });
    apply({ ...search, ...next }, restore ? null : { since: search.since, until: search.until });
  }
  // An edited query can supersede an in-flight read. useLoad discards the older result.
  const searching = page.loading && !dirty;
  const submit = (event: FormEvent): void => {
    event.preventDefault();
    if (!invalid && !searching) apply(draft);
  };
  const set = (change: Partial<Search>): void => setDraft((value) => ({ ...value, ...change }));

  return (
    <section
      ref={results}
      tabIndex={-1}
      aria-labelledby={`${id}-title`}
      className="flex flex-col gap-4"
    >
      <EventVolume
        key={version}
        input={criteria}
        disabled={dirty || page.loading}
        change={changeDates}
        undo={previous ? () => changeDates(previous, true) : null}
      />
      <div className="event-toolbar">
        <h2 id={`${id}-title`} className="text-base font-semibold">
          Search events
        </h2>
        <SavedViews
          kind="search"
          draft={draft}
          recent={recent}
          apply={setDraft}
          disabled={page.loading}
        />
      </div>
      <form onSubmit={submit} className="event-query">
        <Field label="Actor kind" htmlFor={`${id}-kind`}>
          <select
            id={`${id}-kind`}
            className={INPUT}
            value={draft.actorKind}
            onChange={(event) => set({ actorKind: pick(EVENT_ACTOR_KINDS, event.target.value) })}
          >
            <option value="">Any actor</option>
            {EVENT_ACTOR_KINDS.map((value) => (
              <option key={value} value={value}>
                {label(value)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Actor id" htmlFor={`${id}-actor`}>
          <input
            id={`${id}-actor`}
            className={`${INPUT} ph-no-capture`}
            value={draft.actorId}
            maxLength={300}
            autoComplete="off"
            onChange={(event) => set({ actorId: event.target.value })}
          />
        </Field>
        <Field label="Action" htmlFor={`${id}-action`}>
          <select
            id={`${id}-action`}
            className={INPUT}
            value={draft.action}
            onChange={(event) => set({ action: pick(EVENT_ACTIONS, event.target.value) })}
          >
            <option value="">Any action</option>
            {EVENT_ACTIONS.map((value) => (
              <option key={value} value={value}>
                {label(value)}
              </option>
            ))}
          </select>
        </Field>
        <Field
          label="Source"
          htmlFor={`${id}-source`}
          hint="Lowercase letters, digits, ., _, or - (for example github)."
        >
          <input
            id={`${id}-source`}
            className={INPUT}
            value={draft.source}
            maxLength={100}
            autoComplete="off"
            aria-invalid={invalidSource}
            onChange={(event) => set({ source: event.target.value })}
          />
        </Field>
        <Field label="From" htmlFor={`${id}-since`}>
          <input
            id={`${id}-since`}
            type="datetime-local"
            className={INPUT}
            value={draft.since}
            onChange={(event) => set({ since: event.target.value })}
          />
        </Field>
        <Field label="Until" htmlFor={`${id}-until`}>
          <input
            id={`${id}-until`}
            type="datetime-local"
            className={INPUT}
            value={draft.until}
            onChange={(event) => set({ until: event.target.value })}
          />
        </Field>
        <Field label="Address or block" htmlFor={`${id}-address`}>
          <input
            id={`${id}-address`}
            className={`${INPUT} ph-no-capture`}
            placeholder="198.51.100.0/24"
            value={draft.address}
            maxLength={49}
            autoComplete="off"
            aria-invalid={invalidAddress}
            onChange={(event) => set({ address: event.target.value })}
          />
        </Field>
        <div className="event-actions">
          <Button
            type="submit"
            variant="primary"
            disabled={invalid}
            busy={searching}
            busyLabel="Searching..."
          >
            <MagnifyingGlass size={14} aria-hidden />
            Search
          </Button>
          <Button
            onClick={() => {
              searched.current = false;
              setDraft(NO_SEARCH);
              setSearch(NO_SEARCH);
              setPrevious(null);
              setVersion((v) => v + 1);
              setCursors([null]);
            }}
          >
            Clear
          </Button>
        </div>
      </form>
      {invalid ? (
        <p role="alert" className="text-sm text-danger">
          {invalidDates
            ? 'Choose valid dates with the end after the start.'
            : invalidSource
              ? 'Source must start with a lowercase letter or digit and use only lowercase letters, digits, ., _, or -.'
              : 'Enter a valid IPv4 or IPv6 address or CIDR block (for example 198.51.100.0/24).'}
        </p>
      ) : dirty ? (
        <p className="text-sm text-muted">
          Choose Search to apply your edits. Results still show your last search.
        </p>
      ) : null}
      <EventTable
        events={page.error === null && !page.loading ? items : []}
        label="Events"
        loading={page.loading}
        error={
          page.error === null ? null : (
            <ErrorNotice
              code={page.error}
              surface="page"
              capability="events.search"
              analytics={analytics}
            />
          )
        }
        emptyText={
          searchKeys(search).length === 0
            ? 'No events yet. Check the activity sources in Integrations.'
            : 'No event matches this search.'
        }
      />
      {page.error ? (
        <Button className="self-start" onClick={page.reload}>
          Retry search
        </Button>
      ) : null}
      <Pager
        canPrevious={cursors.length > 1}
        canNext={nextCursor !== null}
        busy={page.loading}
        onPrevious={() => setCursors((stack) => stack.slice(0, -1))}
        onNext={() => {
          if (nextCursor !== null) setCursors((stack) => [...stack, nextCursor]);
        }}
      />
    </section>
  );
}

interface HuntDraft {
  since: string;
  until: string;
  action: EventAction | '';
  actorKind: EventActorKind | '';
  outcome: EventOutcome | '';
  source: string;
  groups: HuntGroup[];
  bucket: (typeof HUNT_BUCKETS)[number] | '';
  limit: string;
}

function defaultHunt(now: Date = new Date()): HuntDraft {
  return {
    since: localInputValue(new Date(now.getTime() - 7 * DAY_MS)),
    until: localInputValue(new Date(now.getTime() + 60_000)),
    action: '',
    actorKind: '',
    outcome: '',
    source: '',
    groups: ['action'],
    bucket: '',
    limit: '100',
  };
}

function huntInput(draft: HuntDraft): { input: Record<string, unknown>; filters: number } | null {
  const since = isoFromLocal(draft.since);
  const until = isoFromLocal(draft.until);
  const limit = Number(draft.limit);
  if (since === null || until === null) return null;
  if (!Number.isInteger(limit) || limit < 1 || limit > HUNT_LIMIT_MAX) return null;
  const source = draft.source.trim();
  if (source !== '' && !isValidSource(source)) return null;
  const where = {
    ...(draft.action === '' ? {} : { action: [draft.action] }),
    ...(draft.actorKind === '' ? {} : { actor_kind: [draft.actorKind] }),
    ...(draft.outcome === '' ? {} : { outcome: [draft.outcome] }),
    ...(source === '' ? {} : { source: [source] }),
  };
  return {
    input: {
      since,
      until,
      where,
      group_by: draft.groups,
      ...(draft.bucket === '' ? {} : { bucket: draft.bucket }),
      limit,
    },
    filters: Object.keys(where).length,
  };
}

const examples = [
  ['Failed sign-ins by country', 'Show failed sign-ins by country in the last 24 hours'],
  ['Exports by actor', 'Count exports by actor in the last 7 days'],
] as const;

function HuntForm(): ReactNode {
  const { api, analytics } = useApp();
  const id = useId();
  const [draft, setDraft] = useState<HuntDraft>(() => defaultHunt());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [incomplete, setIncomplete] = useState(false);
  const [result, setResult] = useState<Hunt | null>(null);
  const [recent, setRecent] = useState<HuntDraft | null>(null);

  const entry = useRef<HTMLTextAreaElement>(null);
  const [question, setQuestion] = useState('');
  const [feedback, setFeedback] = useState<{ error: boolean; message: string } | null>(null);

  function editQuestion(text: string) {
    setQuestion(text);
    setFeedback(null);
  }
  function applyQuestion(event?: FormEvent) {
    event?.preventDefault();
    if (busy) return;
    const suggestion = draftFromQuestion(question);
    if (!suggestion.ok) {
      setFeedback({ error: true, message: suggestion.message });
      entry.current?.focus();
      return;
    }
    setDraft((current) => ({ ...current, ...suggestion.fields }));
    setIncomplete(false);
    setError(null);
    setResult(null);
    setFeedback({
      error: false,
      message: 'Filters applied. Review the fields below, then choose Run hunt.',
    });
  }
  function set(change: Partial<HuntDraft>) {
    setFeedback(null);
    setDraft((value) => ({ ...value, ...change }));
  }
  function toggleGroup(group: HuntGroup, on: boolean) {
    setFeedback(null);
    setDraft((value) => ({
      ...value,
      groups: on
        ? HUNT_GROUPS.filter((name) => name === group || value.groups.includes(name))
        : value.groups.filter((name) => name !== group),
    }));
  }

  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (busy) return;
    setFeedback(null);
    const built = huntInput(draft);
    setIncomplete(built === null);
    if (built === null) return;
    setBusy(true);
    setError(null);
    try {
      const hunt = await api.call('events.hunt', built.input, huntSchema);
      setRecent(draft);
      setResult(hunt);
      analytics.track('events_hunted', {
        filter_count: built.filters,
        group_by_count: hunt.query.group_by.length,
        bucket: draft.bucket === '' ? null : draft.bucket,
        result_count: hunt.rows.length,
        truncated: hunt.truncated,
      });
    } catch (caught) {
      setError(errorCodeOf(caught));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-labelledby={`${id}-title`} className="flex flex-col gap-4">
      <div className="flex flex-col gap-1">
        <h2 id={`${id}-title`} className="text-base font-semibold">
          Hunt
        </h2>
        <p className="max-w-[65ch] text-sm text-muted">
          Count events over a time range of at most 92 days, filtered and grouped by the columns you
          choose. Review the query with its results.
        </p>
      </div>

      <SavedViews
        kind="hunt"
        draft={draft}
        recent={recent}
        disabled={busy}
        apply={(next) => {
          setQuestion('');
          setFeedback(null);
          setDraft(next);
          setResult(null);
          setError(null);
          setIncomplete(false);
        }}
      />
      <div role="region" aria-label="Draft hunt filters" className="event-question">
        <label htmlFor={`${id}-question`} className="text-sm font-semibold">
          Describe the events to count
        </label>
        <div className="flex min-w-0 flex-col gap-2 sm:flex-row sm:items-center">
          <fieldset className="m-0 flex w-full min-w-0 flex-1 border-0 p-0" disabled={busy}>
            <textarea
              id={`${id}-question`}
              ref={entry}
              rows={2}
              className={`${INPUT} ph-no-capture resize-y py-2`}
              value={question}
              disabled={busy}
              autoComplete="off"
              spellCheck={false}
              placeholder="Count exports by actor in the last 7 days"
              aria-describedby={`${id}-hint`}
              aria-invalid={feedback?.error ?? false}
              aria-errormessage={feedback?.error ? `${id}-feedback` : undefined}
              onChange={(event) => editQuestion(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  applyQuestion();
                }
              }}
            />
          </fieldset>
          <Button
            type="button"
            className="shrink-0"
            disabled={busy}
            onClick={() => applyQuestion()}
          >
            Apply filters
          </Button>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
          <span className="text-muted">Try an example</span>
          {examples.map(([name, value]) => (
            <button
              className="press min-h-9 rounded-sm font-medium text-accent underline decoration-line-strong underline-offset-4 hover:decoration-current disabled:opacity-55"
              key={name}
              type="button"
              disabled={busy}
              onClick={() => {
                editQuestion(value);
                entry.current?.focus();
              }}
            >
              {name}
            </button>
          ))}
        </div>
        <p id={`${id}-hint`} className="text-xs text-muted">
          Enter applies filters locally. Actor kind, source and row limit stay as set. Choose Run
          hunt to query events.
        </p>
        {feedback ? (
          <p
            id={`${id}-feedback`}
            role={feedback.error ? 'alert' : 'status'}
            className={feedback.error ? 'text-sm text-danger' : 'text-sm text-success'}
          >
            {feedback.message}
          </p>
        ) : null}
      </div>
      <form onSubmit={(event) => void submit(event)} className="flex flex-col gap-4">
        <div className="event-query">
          <Field label="From" htmlFor={`${id}-since`}>
            <input
              id={`${id}-since`}
              type="datetime-local"
              required
              className={INPUT}
              value={draft.since}
              onChange={(event) => set({ since: event.target.value })}
            />
          </Field>
          <Field label="Until" htmlFor={`${id}-until`}>
            <input
              id={`${id}-until`}
              type="datetime-local"
              required
              className={INPUT}
              value={draft.until}
              onChange={(event) => set({ until: event.target.value })}
            />
          </Field>
          <Field label="Action" htmlFor={`${id}-action`}>
            <select
              id={`${id}-action`}
              className={INPUT}
              value={draft.action}
              onChange={(event) => set({ action: pick(EVENT_ACTIONS, event.target.value) })}
            >
              <option value="">Any action</option>
              {EVENT_ACTIONS.map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Actor kind" htmlFor={`${id}-kind`}>
            <select
              id={`${id}-kind`}
              className={INPUT}
              value={draft.actorKind}
              onChange={(event) => set({ actorKind: pick(EVENT_ACTOR_KINDS, event.target.value) })}
            >
              <option value="">Any actor</option>
              {EVENT_ACTOR_KINDS.map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Outcome" htmlFor={`${id}-outcome`}>
            <select
              id={`${id}-outcome`}
              className={INPUT}
              value={draft.outcome}
              onChange={(event) => set({ outcome: pick(EVENT_OUTCOMES, event.target.value) })}
            >
              <option value="">Any outcome</option>
              {EVENT_OUTCOMES.map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </select>
          </Field>
          <Field
            label="Source"
            htmlFor={`${id}-source`}
            hint="Lowercase letters, digits, ., _, or -."
          >
            <input
              id={`${id}-source`}
              className={INPUT}
              value={draft.source}
              maxLength={100}
              autoComplete="off"
              aria-invalid={draft.source.trim() !== '' && !isValidSource(draft.source)}
              onChange={(event) => set({ source: event.target.value })}
            />
          </Field>
          <Field label="Time bucket" htmlFor={`${id}-bucket`}>
            <select
              id={`${id}-bucket`}
              className={INPUT}
              value={draft.bucket}
              onChange={(event) => set({ bucket: pick(HUNT_BUCKETS, event.target.value) })}
            >
              <option value="">No bucket</option>
              {HUNT_BUCKETS.map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Most rows" htmlFor={`${id}-limit`}>
            <input
              id={`${id}-limit`}
              type="number"
              min={1}
              max={HUNT_LIMIT_MAX}
              required
              className={INPUT}
              value={draft.limit}
              onChange={(event) => set({ limit: event.target.value })}
            />
          </Field>
        </div>
        <fieldset className="flex flex-col gap-2">
          <legend className="text-xs font-semibold text-muted">
            Count by (at most {HUNT_GROUPS_MAX})
          </legend>
          <div className="flex flex-wrap gap-x-4 gap-y-2">
            {HUNT_GROUPS.map((group) => {
              const on = draft.groups.includes(group);
              return (
                <label key={group} className="flex min-h-9 items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={on}
                    disabled={!on && draft.groups.length >= HUNT_GROUPS_MAX}
                    onChange={(event) => toggleGroup(group, event.target.checked)}
                  />
                  {label(group)}
                </label>
              );
            })}
          </div>
        </fieldset>
        <div>
          <Button type="submit" variant="primary" busy={busy} busyLabel="Running...">
            Run hunt
          </Button>
        </div>
        {incomplete ? (
          <p role="alert" className="text-sm text-danger">
            {draft.source.trim() !== '' && !isValidSource(draft.source)
              ? 'Source must start with a lowercase letter or digit and use only lowercase letters, digits, ., _, or -.'
              : `Give a start and an end time, and a number of rows from 1 to ${HUNT_LIMIT_MAX}.`}
          </p>
        ) : null}
        {error === null ? null : (
          <ErrorNotice code={error} surface="form" capability="events.hunt" analytics={analytics} />
        )}
      </form>
      {result === null ? null : <HuntResult hunt={result} />}
    </section>
  );
}

function groupValue(value: Hunt['rows'][number]['group'][string] | undefined): ReactNode {
  if (value === undefined || value === null) return <span className="text-muted">None</span>;
  if (typeof value === 'object') return <Text value={value} />;
  return String(value);
}

function HuntResult({ hunt }: { hunt: Hunt }): ReactNode {
  const groups = hunt.query.group_by;
  const bucketed = hunt.query.bucket !== null;
  const columns = groups.length + (bucketed ? 1 : 0) + 1;
  return (
    <div className="flex flex-col gap-3">
      {hunt.retention_warning === null ? null : (
        <p role="status" className="text-sm font-medium">
          {hunt.retention_warning}
        </p>
      )}
      <div className="flex flex-col gap-2" data-testid="hunt-query">
        <h3 className="text-sm font-semibold">The query that ran</h3>
        <pre className="max-h-64 overflow-auto rounded-[var(--radius-control)] bg-sunken p-3 font-mono text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">
          {hunt.query.sql}
        </pre>
        <p className="text-xs text-muted">Parameters, in order:</p>
        <pre className="ph-no-capture max-h-40 overflow-auto rounded-[var(--radius-control)] bg-sunken p-3 font-mono text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">
          {JSON.stringify(hunt.query.params, null, 2)}
        </pre>
      </div>
      <TableFrame layout="hunt" label="Hunt results">
        <thead role="rowgroup">
          <tr role="row">
            {groups.map((group) => (
              <th scope="col" key={group} className={TH}>
                {label(group)}
              </th>
            ))}
            {bucketed ? (
              <th scope="col" className={TH}>
                From
              </th>
            ) : null}
            <th scope="col" className={TH}>
              Events
            </th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          <TableState
            columns={columns}
            loading={false}
            error={null}
            empty={hunt.rows.length === 0}
            emptyText="No event passed these filters in this time range."
          />
          {hunt.rows.map((row) => (
            // Rows have no id: the group values and the bucket together are unique to the row.
            <tr role="row" key={JSON.stringify([row.group, row.bucket])}>
              {groups.map((group) => (
                <DataCell
                  label={label(group)}
                  key={group}
                  className={`${TD} ph-no-capture font-mono text-xs [overflow-wrap:anywhere]`}
                >
                  {groupValue(row.group[group])}
                </DataCell>
              ))}
              {bucketed ? (
                <DataCell label="From" className={`${TD} whitespace-nowrap`}>
                  {formatTime(row.bucket)}
                </DataCell>
              ) : null}
              <DataCell label="Events" className={`${TD} font-mono tabular-nums`}>
                {row.count}
              </DataCell>
            </tr>
          ))}
        </tbody>
      </TableFrame>
      {hunt.truncated ? (
        <p className="text-sm text-muted">
          More rows than the {hunt.query.limit} asked for matched; raise the number of rows to see
          more.
        </p>
      ) : null}
    </div>
  );
}
