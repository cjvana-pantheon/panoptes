import { useFilterReset } from './filter-reset.js';
import {
  ArrowClockwise,
  CheckCircle,
  Circle,
  CircleHalf,
  MagnifyingGlass,
  X,
} from '@phosphor-icons/react';
import { useId, useRef, useState, type ReactNode } from 'react';
import { z } from 'zod';
import { ALERT_STATES, CASE_STATUSES, SEVERITIES, label } from '../enums.js';
import { navigate } from '../navigation.js';
import { Button, Field, INPUT, useApp } from '../ui.js';
import './incidents.css';

const queue = z.object({
  account: z.string(),
  kind: z.enum(['cases', 'alerts']),
  q: z
    .string()
    .max(160)
    .refine((s) => s.isWellFormed() && !s.includes('\u0000')),
  severity: z.enum(SEVERITIES).or(z.literal('')),
  status: z.enum(CASE_STATUSES).or(z.literal('')),
  state: z.enum(ALERT_STATES).or(z.literal('')),
  mine: z.boolean(),
  cursors: z.array(z.string().min(1).max(512)),
});
type Filter = z.infer<typeof queue>;
type Kind = Filter['kind'];
function restored(kind: Kind, account: string): Filter | undefined {
  // Keep private search text out of URLs, analytics and storage shared across tabs.
  const entry = z.object({ incident: z.string() }).safeParse(window.history.state).data;
  if (!entry) return;
  try {
    const data = queue.safeParse(JSON.parse(entry.incident)).data;
    if (data?.kind === kind && data.account === account) return data;
  } catch {
    /* Ignore stale or partial history entries. */
  }
}
export function returnToQueue(kind: Kind, account: string) {
  const previous = restored(kind, account);
  return previous ? { incident: JSON.stringify(previous) } : {};
}

export function useIncidentFilters(kind: Kind) {
  const { account } = useApp();
  const initial: Filter = {
    kind,
    account: account.id,
    q: '',
    status: kind === 'cases' ? 'open' : '',
    state: '',
    mine: false,
    severity: '',
    cursors: [],
  };
  const [value, setValue] = useState(() => restored(kind, account.id) ?? initial);
  const [draft, setDraft] = useState(value.q);
  const filtered = useRef(false);
  function save(next: Filter) {
    setValue(next);
    navigate('/' + kind, { replace: true, state: { incident: JSON.stringify(next) } });
  }
  function change(patch: Partial<Filter>) {
    filtered.current = true;
    const next = { ...value, q: draft.trim(), cursors: [], ...patch };
    setDraft(next.q);
    save(next);
  }
  const cursor = value.cursors.at(-1);
  const active = !!(
    draft ||
    value.q ||
    value.severity ||
    value.mine ||
    value.cursors.length ||
    value.state ||
    value.status !== initial.status
  );
  return {
    value,
    filtered,
    draft,
    setDraft,
    active,
    change,
    reset: () => change(initial),
    next: (target: string) => save({ ...value, cursors: [...value.cursors, target] }),
    previous: () => save({ ...value, cursors: value.cursors.slice(0, -1) }),
    link: { incident: JSON.stringify(value) },
    input: {
      limit: 25,
      ...(value.q ? { q: value.q } : {}),
      ...(value.severity ? { severity: value.severity } : {}),
      ...(cursor ? { cursor } : {}),
      ...(kind === 'alerts' && value.state ? { state: value.state } : {}),
      ...(kind === 'cases' && value.status ? { status: value.status } : {}),
      ...(kind === 'cases' && value.mine ? { assignee_account_id: account.id } : {}),
    },
  };
}
export function RefreshQueue({ busy, reload }: { busy: boolean; reload: () => void }) {
  return (
    <Button busy={busy} onClick={reload} busyLabel="Refreshing...">
      <ArrowClockwise aria-hidden size={16} /> Refresh
    </Button>
  );
}

export function IncidentFilters({
  filters,
  reload,
}: {
  filters: ReturnType<typeof useIncidentFilters>;
  reload: () => void;
}): ReactNode {
  const { value, draft, setDraft, change, active, reset } = filters;
  const form = useId();
  const resetFocus = useFilterReset();
  const cases = value.kind === 'cases';
  const query = cases ? 'Case title or ID' : 'Rule name or key';
  return (
    <form
      className="incident-bar queue-filters"
      role="search"
      aria-label={cases ? 'Filter cases' : 'Filter alerts'}
      onSubmit={(e) => {
        e.preventDefault();
        change({});
        // Repeating the same query on the first page leaves the load key unchanged.
        if (!value.cursors.length && draft.trim() === value.q) reload();
      }}
    >
      <Field label={query} htmlFor={form}>
        <div className="incident-search">
          <MagnifyingGlass aria-hidden size={16} />
          <input
            id={form}
            ref={resetFocus.field}
            placeholder={cases ? 'Search cases' : 'Search alerts'}
            type="search"
            autoComplete="off"
            maxLength={160}
            className={INPUT + ' ph-no-capture'}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
          />
        </div>
      </Field>
      <Field label={cases ? 'Status' : 'State'} htmlFor={form + '-state'}>
        {cases ? (
          <select
            id={form + '-state'}
            className={INPUT}
            value={value.status}
            onChange={(e) => change({ status: queue.shape.status.parse(e.currentTarget.value) })}
          >
            <option value="">Any status</option>
            {CASE_STATUSES.map((v) => (
              <option key={v} value={v}>
                {label(v)}
              </option>
            ))}
          </select>
        ) : (
          <select
            id={form + '-state'}
            className={INPUT}
            value={value.state}
            onChange={(e) => change({ state: queue.shape.state.parse(e.currentTarget.value) })}
          >
            <option value="">Any state</option>
            {ALERT_STATES.map((v) => (
              <option key={v} value={v}>
                {label(v)}
              </option>
            ))}
          </select>
        )}
      </Field>
      <Field label="Severity" htmlFor={form + '-severity'}>
        <select
          id={form + '-severity'}
          className={INPUT}
          value={value.severity}
          onChange={(e) => change({ severity: queue.shape.severity.parse(e.currentTarget.value) })}
        >
          <option value="">All levels</option>
          {[...SEVERITIES].reverse().map((v) => (
            <option key={v} value={v}>
              {label(v)}
            </option>
          ))}
        </select>
      </Field>
      <div className="incident-actions">
        {cases ? (
          <label className="incident-mine">
            <input
              type="checkbox"
              checked={value.mine}
              onChange={(e) => change({ mine: e.currentTarget.checked })}
            />
            Assigned to me
          </label>
        ) : null}
        <Button
          variant="quiet"
          disabled={!active}
          onClick={resetFocus.clear(reset)}
          aria-label="Clear filters"
        >
          <X aria-hidden size={16} />
          Clear
        </Button>
        <Button type="submit" variant="primary">
          Search
        </Button>
      </div>
    </form>
  );
}

export function IncidentState({ value }: { value: Filter['status'] | Filter['state'] }) {
  const Icon = value === 'closed' ? CheckCircle : value === 'investigating' ? CircleHalf : Circle;
  return (
    <span className="incident-state" data-state={value}>
      <Icon size={16} weight={value === 'new' ? 'fill' : 'regular'} aria-hidden />
      {label(value)}
    </span>
  );
}
export function QueueInfo({ count, page, kind }: { count: number; page: number; kind: Kind }) {
  const noun = kind === 'cases' ? 'case' : 'alert';
  return (
    <div className="incident-info">
      <span role="status">
        <strong>{count}</strong> {noun}
        {count === 1 ? '' : 's'} on page <strong>{page}</strong>
      </span>
      <span>
        {kind === 'cases' ? 'Latest alert first' : 'Latest event first'} &middot; Local time
      </span>
    </div>
  );
}
