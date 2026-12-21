import { useId, useRef, useState } from 'react';
import { z } from 'zod';
import {
  viewDetailSchema,
  viewSummarySchema,
  viewNameSchema,
  type SavedDefinition,
} from '@panoptes/core/views';
import { errorCodeOf, pageOf } from '../api.js';
import { errorSentence } from '../errors.js';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { Button, Dialog, Field, INPUT, Pager, Text, useApp } from '../ui.js';
import {
  describeDraft,
  editableView,
  periods,
  unpackView,
  windowInstants,
  type ViewProps,
} from './views-model.js';

const stamp = { updated_at: z.iso.datetime() };
const detail = viewDetailSchema.extend(stamp);
const listing = pageOf(viewSummarySchema.extend(stamp));
type Listing = z.infer<typeof listing>;
type Summary = Listing['items'][number];
type Selected = { record: Summary; definition: SavedDefinition };
type Mode = 'closed' | 'save' | 'list' | 'detail' | 'rename' | 'share' | 'delete';

function previewRecord(info: z.infer<typeof detail>, kind: SavedDefinition['kind']): Selected {
  return { record: info, definition: unpackView(kind, info.definition.text) };
}
function key(row: Summary) {
  return { id: row.id, revision: row.revision };
}
function visibility(record: Summary) {
  if (!record.mine)
    return (
      <>
        Shared by{' '}
        <bdi>
          <Text value={record.owner} />
        </bdi>
      </>
    );
  return record.shared ? 'Shared with team' : 'Private';
}

function Preview({ view, now }: { view: SavedDefinition; now: Date }) {
  if (view.kind === 'findings') return null;
  const { since, until } = windowInstants(view.window, now);
  const minutes = view.window.type === 'relative' ? view.window.minutes : null;
  const range = minutes
    ? (periods.find(([value]) => value === String(minutes))?.[1] ?? `Last ${minutes} minutes`)
    : 'Fixed dates';
  const fields: [string, string][] = [
    ['Action', view.action ? label(view.action) : 'Any'],
    ['Actor kind', view.actorKind ? label(view.actorKind) : 'Any'],
    ['Source', view.source || 'Any'],
  ];
  if (view.kind === 'search') {
    if (view.actorId) fields.push(['Actor ID', view.actorId]);
    if (view.address) fields.push(['Address', view.address]);
  } else {
    fields.push(
      ['Outcome', view.outcome ? label(view.outcome) : 'Any'],
      ['Count by', view.groups.map(label).join(', ') || 'All events'],
      ['Time bucket', view.bucket ? label(view.bucket) : 'None'],
      ['Most rows', String(view.limit)]
    );
  }
  return (
    <div className="ph-no-capture min-w-0 rounded-[var(--radius-control)] bg-sunken p-3 text-sm [overflow-wrap:anywhere]">
      <p className="font-semibold">{range}</p>
      <p className="mt-1 text-xs text-muted">
        {formatTime(since)} to {formatTime(until)}
      </p>
      {minutes ? (
        <p className="mt-1 text-xs text-muted">The dates update when you load these filters.</p>
      ) : null}
      <dl className="mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5">
        {fields.map(([field, value]) => (
          <div key={field} className="contents">
            <dt className="text-muted">{field}</dt>
            <dd>
              <bdi>{value}</bdi>
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function SavedViews(props: ViewProps) {
  const { api, account } = useApp();
  const formId = useId();
  const noun = props.kind === 'search' ? 'search' : 'hunt';
  const library = props.kind === 'search' ? 'Saved searches' : 'Saved hunts';
  const request = useRef(0);
  const [mode, setMode] = useState<Mode>('closed');
  const [name, setName] = useState('');
  const [period, setPeriod] = useState('fixed');
  const [query, setQuery] = useState('');
  const [active, setActive] = useState('');
  const [pages, setPages] = useState<string[]>([]);
  const [rows, setRows] = useState<Listing | null>(null);
  const [selected, setSelected] = useState<Selected | null>(null);
  const [clock, setClock] = useState(() => new Date());
  const [pending, setPending] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [note, setNote] = useState('');
  const [notice, setNotice] = useState<{ draft: object; message: string } | null>(null);
  const busy = pending !== null;
  const writing = pending !== null && ['save', 'rename', 'share', 'delete'].includes(pending);
  const record = selected?.record;
  const creating = mode === 'save' ? describeDraft(props, period) : null;
  const title = {
    closed: '',
    list: library,
    save: 'Save ' + noun,
    detail: props.kind === 'search' ? 'Saved search' : 'Saved hunt',
    rename: 'Rename view',
    delete: 'Delete view?',
    share: record?.shared ? 'Remove team access?' : 'Share with your team?',
  }[mode];

  function change(next: Mode) {
    setMode(next);
    setProblem(null);
    setNote('');
    setClock(new Date());
  }
  function close() {
    request.current++;
    setPending(null);
    setSelected(null);
    setRows(null);
    setQuery('');
    setName('');
    change('closed');
  }
  async function run<T>(verb: string, task: () => Promise<T>, accept: (out: T) => void) {
    const ticket = ++request.current;
    setPending(verb);
    setProblem(null);
    setNote('');
    try {
      const result = await task();
      if (ticket === request.current) accept(result);
    } catch (err) {
      if (ticket !== request.current) return;
      const code = errorCodeOf(err);
      if (
        code === 'not_found' ||
        code === 'forbidden' ||
        (code === 'conflict' && verb !== 'rename' && verb !== 'save')
      ) {
        setSelected(null);
        setRows(null);
        setMode('list');
      }
      setProblem(
        code === 'not_found'
          ? 'This view is no longer available.'
          : code === 'conflict'
            ? verb === 'save'
              ? 'You already have a view with this name. Choose another.'
              : verb === 'rename'
                ? 'That name is taken or the view changed. Try another name or reopen the view.'
                : 'The view changed. Refresh the list and review it again.'
            : errorSentence(code)
      );
    } finally {
      if (ticket === request.current) setPending(null);
    }
  }
  function browse(term = '', stack: string[] = []) {
    const cursor = stack.at(-1);
    change('list');
    setSelected(null);
    setRows(null);
    setQuery(term);
    setActive(term);
    setPages(stack);
    void run(
      'list',
      () =>
        api.call(
          'views.list',
          { kind: props.kind, brief: { query: term }, limit: 6, ...(cursor ? { cursor } : {}) },
          listing
        ),
      setRows
    );
  }
  function inspect(item: Summary) {
    void run(
      'get',
      () => api.call('views.get', key(item), detail),
      (info) => {
        setSelected(previewRecord(info, props.kind));
        change('detail');
      }
    );
  }
  function applySaved(item: Summary) {
    // A preview can outlive a share. Recheck both visibility and version.
    void run(
      'use',
      () => api.call('views.get', key(item), detail),
      (info) => {
        const checked = previewRecord(info, props.kind);
        const ready = editableView(checked.definition, new Date());
        if (!ready) {
          setProblem('The dates are ambiguous in local time. Set the filters by hand.');
          return;
        }
        if (props.kind === 'search' && ready.kind === 'search') props.apply(ready.draft);
        else if (props.kind === 'hunt' && ready.kind === 'hunt') props.apply(ready.draft);
        else throw new Error('Unexpected view type.');
        close();
        setNotice({ draft: ready.draft, message: 'Filters loaded. Review them before running.' });
      }
    );
  }
  function save() {
    const checked = viewNameSchema.safeParse(name);
    if (!checked.success) {
      setProblem('Enter a name of 1 to 80 characters.');
      return;
    }
    if (mode === 'save' && creating?.ok) {
      const brief = { name: checked.data, definition: creating.definition };
      void run(
        'save',
        () => api.call('views.save', { brief }, detail),
        () => {
          close();
          setNotice({ draft: props.draft, message: 'Saved privately.' });
        }
      );
    } else if (mode === 'rename' && record) {
      void run(
        'rename',
        () => api.call('views.rename', { ...key(record), brief: { name: checked.data } }, detail),
        (info) => {
          setSelected(previewRecord(info, props.kind));
          change('detail');
          setNote('View renamed.');
        }
      );
    }
  }
  function share(item: Summary) {
    void run(
      'share',
      () => api.call('views.share', { ...key(item), shared: !item.shared }, detail),
      (info) => {
        setSelected(previewRecord(info, props.kind));
        change('detail');
        setNote(info.shared ? 'Team access granted.' : 'Team access removed.');
      }
    );
  }
  function remove(item: Summary) {
    void run(
      'delete',
      () => api.call('views.delete', key(item), z.object({ deleted: z.literal(true) })),
      () => {
        close();
        setNotice({ draft: props.draft, message: 'View deleted.' });
      }
    );
  }
  function restore() {
    if (!props.recent) return;
    if (props.kind === 'search') props.apply(props.recent);
    else props.apply(props.recent);
    setNotice({
      draft: props.recent,
      message: 'Last ' + noun + ' restored. Review the filters before running.',
    });
  }

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          disabled={props.disabled}
          onClick={() => {
            setNotice(null);
            browse();
          }}
        >
          {library}
        </Button>
        <Button
          variant="quiet"
          disabled={props.disabled}
          onClick={() => {
            setPeriod(!props.draft.since && !props.draft.until ? '1440' : 'fixed');
            setNotice(null);
            setName('');
            change('save');
          }}
        >
          Save {noun}
        </Button>
        {props.recent ? (
          <Button
            variant="quiet"
            onClick={restore}
            disabled={props.disabled || props.recent === props.draft}
          >
            Restore last {noun}
          </Button>
        ) : null}
      </div>
      {notice?.draft === props.draft ? (
        <p role="status" className="text-sm text-success">
          {notice.message}
        </p>
      ) : null}
      <Dialog
        open={mode !== 'closed'}
        title={title}
        onClose={() => {
          if (!writing) close();
        }}
      >
        {mode === 'list' ? (
          <>
            <form
              className="flex min-w-0 items-end gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (!busy) browse(query.trim());
              }}
            >
              <div className="min-w-0 grow">
                <Field label="Filter by name" htmlFor={formId}>
                  <input
                    id={formId}
                    value={query}
                    className={INPUT + ' ph-no-capture'}
                    autoComplete="off"
                    maxLength={80}
                    disabled={busy}
                    onChange={(e) => setQuery(e.target.value)}
                  />
                </Field>
              </div>
              <Button type="submit" disabled={busy}>
                Find
              </Button>
              {active ? (
                <Button variant="quiet" disabled={busy} onClick={() => browse()}>
                  Reset
                </Button>
              ) : null}
            </form>
            {pending === 'list' ? (
              <p role="status" className="text-sm text-muted">
                Loading saved views...
              </p>
            ) : null}
            {rows?.items.length === 0 ? (
              <p className="text-sm text-muted">
                {active
                  ? 'No saved views match this name.'
                  : 'No ' +
                    library.toLowerCase() +
                    ' yet. Save the filters on the form to reuse them here.'}
              </p>
            ) : null}
            {rows && rows.items.length > 0 ? (
              <ul className="divide-y divide-line">
                {rows.items.map((row) => (
                  <li key={row.id}>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => inspect(row)}
                      className="press ph-no-capture flex w-full min-w-0 flex-col gap-1 rounded-[var(--radius-control)] p-2 text-left hover:bg-sunken disabled:opacity-70"
                    >
                      <span className="text-sm font-semibold text-accent [overflow-wrap:anywhere]">
                        <bdi>
                          <Text value={row.name} />
                        </bdi>
                      </span>
                      <span className="text-xs text-muted [overflow-wrap:anywhere]">
                        {visibility(row)}. Updated {formatTime(row.updated_at)}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            ) : null}
            {pending === 'get' ? (
              <p role="status" className="text-sm">
                Opening view...
              </p>
            ) : null}
            {rows ? (
              <Pager
                busy={busy}
                canNext={!!rows.next_cursor}
                canPrevious={pages.length > 0}
                onNext={() => {
                  if (rows.next_cursor) browse(active, [...pages, rows.next_cursor]);
                }}
                onPrevious={() => browse(active, pages.slice(0, -1))}
              />
            ) : null}
          </>
        ) : null}

        {mode === 'save' || mode === 'rename' ? (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!busy) save();
            }}
            className="flex flex-col gap-4"
          >
            <Field label="View name" htmlFor={formId}>
              <input
                id={formId}
                autoComplete="off"
                value={name}
                maxLength={80}
                disabled={busy}
                className={INPUT + ' ph-no-capture'}
                onChange={(e) => {
                  setName(e.target.value);
                  setProblem(null);
                }}
              />
            </Field>
            {mode === 'save' ? (
              <>
                <Field label="Time window" htmlFor={formId + '-range'}>
                  <select
                    id={formId + '-range'}
                    className={INPUT}
                    disabled={busy}
                    value={period}
                    onChange={(e) => {
                      setPeriod(e.target.value);
                      setClock(new Date());
                      setProblem(null);
                    }}
                  >
                    {periods.map(([v, text]) => (
                      <option key={v} value={v}>
                        {text}
                      </option>
                    ))}
                  </select>
                </Field>
                {creating?.ok ? (
                  <Preview view={creating.definition} now={clock} />
                ) : creating ? (
                  <p role="alert" className="text-sm text-danger">
                    {creating.message}
                  </p>
                ) : null}
                <p className="text-sm text-muted">
                  Only you can open a new view. Saving keeps the filters and time window. Results
                  stay out of the view.
                </p>
              </>
            ) : record?.shared ? (
              <p className="text-sm text-muted">Everyone with access will see the new name.</p>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                variant="quiet"
                disabled={busy}
                onClick={() => {
                  if (mode === 'rename') change('detail');
                  else close();
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                type="submit"
                busy={writing}
                busyLabel="Saving..."
                disabled={busy || creating?.ok === false}
              >
                {mode === 'save' ? 'Save privately' : 'Save name'}
              </Button>
            </div>
          </form>
        ) : null}
        {selected && record && ['detail', 'share', 'delete'].includes(mode) ? (
          <>
            <div className="ph-no-capture min-w-0 text-sm [overflow-wrap:anywhere]">
              <p className="font-semibold">
                <bdi>
                  <Text value={record.name} />
                </bdi>
              </p>
              <p className="mt-1 text-xs text-muted">{visibility(record)}</p>
            </div>
            {mode !== 'delete' ? <Preview view={selected.definition} now={clock} /> : null}
            {mode === 'detail' ? (
              <>
                <p className="text-sm text-muted">
                  Load these filters into the form to review or change them before running.
                </p>
                {record.mine ? (
                  <div className="flex flex-wrap items-center gap-2 border-t border-line pt-3">
                    <Button
                      disabled={busy}
                      onClick={() => {
                        setName(record.name.text);
                        change('rename');
                      }}
                    >
                      Rename
                    </Button>
                    {account.role === 'admin' || record.shared ? (
                      <Button disabled={busy} onClick={() => change('share')}>
                        {record.shared ? 'Remove team access' : 'Share with team'}
                      </Button>
                    ) : null}
                    <Button
                      variant="quiet"
                      className="text-danger"
                      disabled={busy}
                      onClick={() => change('delete')}
                    >
                      Delete
                    </Button>
                  </div>
                ) : (
                  <p className="text-xs text-muted">
                    Shared read-only. You can save your own private copy from the form.
                  </p>
                )}
                <div className="flex flex-wrap justify-between gap-2">
                  <Button variant="quiet" disabled={busy} onClick={() => browse(active, pages)}>
                    Back to list
                  </Button>
                  <Button
                    variant="primary"
                    busy={pending === 'use'}
                    busyLabel="Checking..."
                    disabled={busy}
                    onClick={() => applySaved(record)}
                  >
                    Load filters
                  </Button>
                </div>
              </>
            ) : (
              <>
                <p className="text-sm">
                  {mode === 'delete'
                    ? 'This permanently removes the view for everyone. The underlying events stay available.'
                    : record.shared
                      ? 'Team members will lose access to the saved view. They may already have copied the filters.'
                      : 'All active team members can see the name and every filter above, including any actor IDs and addresses. They can load a copy but cannot edit your view.'}
                </p>
                <div className="flex flex-wrap justify-end gap-2">
                  <Button disabled={busy} variant="quiet" onClick={() => change('detail')}>
                    Cancel
                  </Button>
                  {mode === 'delete' ? (
                    <Button
                      variant="danger"
                      busy={busy}
                      busyLabel="Deleting..."
                      onClick={() => remove(record)}
                    >
                      Delete permanently
                    </Button>
                  ) : (
                    <Button
                      variant="primary"
                      busy={busy}
                      busyLabel="Updating..."
                      onClick={() => share(record)}
                    >
                      {record.shared ? 'Make private' : 'Share read-only'}
                    </Button>
                  )}
                </div>
              </>
            )}
          </>
        ) : null}
        {problem ? (
          <p role="alert" className="text-sm text-danger">
            {problem}
          </p>
        ) : null}
        {note ? (
          <p role="status" className="text-sm text-success">
            {note}
          </p>
        ) : null}
        {mode === 'list' || mode === 'detail' ? (
          <div className="flex items-center justify-end gap-2">
            {mode === 'list' ? (
              <Button variant="quiet" disabled={busy} onClick={() => browse(active)}>
                Refresh list
              </Button>
            ) : null}
            <Button onClick={close}>Close</Button>
          </div>
        ) : null}
      </Dialog>
    </>
  );
}
