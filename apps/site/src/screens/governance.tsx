import { type ReactNode, useEffect, useRef, useState } from 'react';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  Pager,
  ScreenHeader,
  Text,
  useApp,
} from '../ui.js';
import {
  caption,
  quantity,
  classes,
  exportRows,
  grantStates,
  labelStates,
  readPage,
  type Filters,
  type Item,
  type Page,
  type Scope,
  type View,
} from './governance-model.js';
import { DecisionEditor, ScopeEditor } from './governance-review.js';

const defaults: Filters = { kind: '', status: '', query: '' };
const names = { grants: 'Access reviews', data: 'Data classes' };
const pageSize = 25;

function Download({
  view,
  filters,
  page,
}: {
  view: View;
  filters: Filters;
  page: Page;
}): ReactNode {
  const { api } = useApp();
  const request = useRef(0);
  const [count, setCount] = useState<number | null>(null);
  const [state, setState] = useState<'idle' | 'ready' | 'error'>('idle');
  useEffect(
    () => () => {
      request.current++;
    },
    []
  );
  async function download() {
    const id = ++request.current;
    setCount(0);
    setState('idle');
    try {
      const data = await exportRows(api, view, filters, page, (current) => {
        if (id !== request.current) return false;
        setCount(current);
        return true;
      });
      if (!data || id !== request.current) return;
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'governance-' + view + '.json';
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setState('ready');
    } catch {
      if (id === request.current) setState('error');
    } finally {
      if (id === request.current) setCount(null);
    }
  }
  return (
    <div className="flex flex-wrap items-center gap-2">
      {state === 'error' ? (
        <p role="alert" className="max-w-56 text-xs text-danger">
          Export stopped. Refresh the inventory and try again.
        </p>
      ) : null}
      {state === 'ready' ? (
        <p role="status" className="text-xs text-muted">
          JSON ready
        </p>
      ) : null}
      <Button
        disabled={!page.matching}
        busy={count !== null}
        busyLabel={'Exporting ' + String(count) + ' / ' + String(page.matching)}
        onClick={() => void download()}
      >
        Export JSON
      </Button>
      {count !== null ? (
        <Button
          onClick={() => {
            request.current++;
            setCount(null);
          }}
        >
          Cancel export
        </Button>
      ) : null}
    </div>
  );
}

function Summary({ page }: { page: Page }): ReactNode {
  return (
    <div className="flex flex-col gap-1 text-sm">
      {'policy' in page ? (
        <>
          <p>
            <strong className="text-accent">{page.due} due</strong> /{' '}
            {quantity(page.removals, 'removal request')} / {quantity(page.total, 'active record')}
          </p>
          <p className="text-muted">
            {page.policy.selected} selected / Every {quantity(page.policy.review_days, 'day')}
          </p>
          {page.excluded > 0 ? (
            <p className="text-muted">
              {quantity(page.excluded, 'inactive or missing record')} omitted.
            </p>
          ) : null}
        </>
      ) : (
        <>
          <p>
            <strong>{quantity(page.total, 'entry', 'entries')}</strong> /{' '}
            {quantity(page.names_only, 'table')} without column details
          </p>
          <p className="text-muted">
            Suggestions use declared names and types. The review never reads row values.
          </p>
          {page.clipped > 0 ? (
            <p className="text-muted">
              {quantity(page.clipped, 'table')} limited to the first 200 columns.
            </p>
          ) : null}
          {page.partial ? (
            <p role="status" className="text-danger">
              Counts and downloads cover only the first 2,000 tables or 10,000 entries.
            </p>
          ) : null}
        </>
      )}
      {page.invalid > 0 ? (
        <p role="status" className="text-danger">
          {quantity(page.invalid, 'invalid metadata record')} omitted.
        </p>
      ) : null}
    </div>
  );
}

function Search({
  view,
  page,
  filters,
  apply,
}: {
  view: View;
  page: Page | null;
  filters: Filters;
  apply: (filters: Filters) => void;
}): ReactNode {
  const [draft, setDraft] = useState(filters.query);
  const access = view === 'grants';
  const counts = new Map(
    page && 'counts' in page
      ? page.counts.map((row) => [row.data_class, row.count] as [string, number])
      : []
  );
  const current = { ...filters, query: draft.trim() };
  return (
    <form
      className="grid grid-cols-1 items-end gap-3 sm:grid-cols-2 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)_auto]"
      onSubmit={(event) => {
        event.preventDefault();
        apply(current);
      }}
    >
      <Field
        htmlFor="governance-query"
        label={access ? 'ID, role, plan or permission' : 'Table, column, type or asset'}
      >
        <input
          id="governance-query"
          type="search"
          autoComplete="off"
          spellCheck={false}
          className={INPUT + ' ph-no-capture'}
          maxLength={200}
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
        />
      </Field>
      <Field htmlFor="governance-kind" label={access ? 'Identity type' : 'Class'}>
        <select
          className={INPUT}
          id="governance-kind"
          value={filters.kind}
          onChange={(event) => apply({ ...current, kind: event.target.value })}
        >
          <option value="">{access ? 'All types' : 'All classes'}</option>
          {(access ? ['user', 'api_key'] : classes).map((option) => (
            <option value={option} key={option}>
              {caption(option)}
              {counts.has(option) ? ' (' + String(counts.get(option)) + ')' : ''}
            </option>
          ))}
        </select>
      </Field>
      <Field htmlFor="governance-status" label={access ? 'Review state' : 'Class source'}>
        <select
          className={INPUT}
          id="governance-status"
          value={filters.status}
          onChange={(event) => apply({ ...current, status: event.target.value })}
        >
          <option value="">Any</option>
          {(access ? ['due', ...grantStates] : labelStates).map((option) => (
            <option key={option} value={option}>
              {caption(option)}
            </option>
          ))}
        </select>
      </Field>
      <div className="flex gap-2">
        <Button type="submit" variant="primary">
          Search
        </Button>
        <Button
          disabled={!draft && !filters.kind && !filters.query && !filters.status}
          onClick={() => {
            setDraft('');
            apply(defaults);
          }}
        >
          Clear
        </Button>
      </div>
    </form>
  );
}

function Entry({ item, open }: { item: Item; open: () => void }): ReactNode {
  const { account } = useApp();
  const access = 'identity_id' in item;
  const action = account.role === 'admin' ? (access ? 'Review' : 'Classify') : 'Details';
  const label = access
    ? caption(item.kind) + ' ' + shortId(item.identity_id)
    : item.table.text + (item.column ? ' / ' + item.column.text : '');
  const due =
    item.status === 'changed' || item.status === 'expired' || item.status === 'unreviewed';
  return (
    <li className="grid min-w-0 grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-2 px-4 py-3 text-sm md:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)_minmax(0,1fr)_auto] ph-no-capture [overflow-wrap:anywhere]">
      <div className="min-w-0">
        {access ? (
          <>
            <p className="font-medium">
              {caption(item.kind)}
              {item.role ? (
                <>
                  {' '}
                  / <Text value={item.role} />
                </>
              ) : null}
            </p>
            <p className="font-mono text-xs text-muted">
              {shortId(item.identity_id)}
              {item.plan ? (
                <>
                  {' '}
                  / <Text value={item.plan} />
                </>
              ) : null}
            </p>
          </>
        ) : (
          <>
            <p className="font-mono text-sm font-medium">
              <Text value={item.table} />
            </p>
            <p className="text-xs text-muted">
              {item.column ? <Text value={item.column} /> : 'Table'}
              {item.type ? (
                <>
                  {' '}
                  / <Text value={item.type} />
                </>
              ) : null}
            </p>
          </>
        )}
      </div>
      <div className="col-span-2 min-w-0 text-xs md:col-auto">
        {access ? (
          <>
            <p>
              {item.kind === 'api_key'
                ? quantity(item.scopes.length, 'permission')
                : quantity(item.project_count, 'project')}
              {item.team_admin ? ' / Team admin' : ''}
            </p>
            <p className="text-muted">
              {item.last_active_at
                ? 'Active ' + formatTime(item.last_active_at)
                : 'No activity date'}
            </p>
          </>
        ) : (
          <>
            <p className="text-sm">{caption(item.data_class)}</p>
            <p className="text-muted">
              <Text value={item.asset_key} />
            </p>
          </>
        )}
      </div>
      <div className="col-span-2 min-w-0 md:col-auto">
        <p className={due ? 'font-medium text-accent' : 'font-medium'}>{caption(item.status)}</p>
        <p className="text-xs text-muted">
          {access
            ? item.due_at && item.status === 'kept'
              ? 'Due ' + formatTime(item.due_at)
              : item.review
                ? 'Reviewed ' + formatTime(item.review.reviewed_at)
                : 'Awaiting a decision'
            : item.status === 'marked'
              ? 'Assigned by an administrator'
              : item.basis}
        </p>
      </div>
      <Button
        className="col-start-2 row-start-1 md:col-auto md:row-auto"
        onClick={open}
        aria-label={action + ' ' + label}
      >
        {action}
      </Button>
    </li>
  );
}

function Ledger({ view }: { view: View }): ReactNode {
  const { api, account, analytics } = useApp();
  const [filters, setFilters] = useState(defaults);
  const [pages, setPages] = useState<string[]>([]);
  const [editor, setEditor] = useState<Scope | Item | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const cursor = pages.at(-1) ?? null;
  const loaded = useLoad(
    () => readPage(api, view, filters, cursor, pageSize),
    JSON.stringify([view, filters, cursor])
  );
  const page = loaded.loading ? null : loaded.data;
  const next = page?.next_cursor;
  const start = pages.length * pageSize + 1;
  function refresh(message: string | null = null) {
    setPages([]);
    setNotice(message);
    loaded.reload();
  }
  const actions = {
    busy,
    setBusy,
    cancel: () => {
      if (!busy) setEditor(null);
    },
    saved: (message: string) => {
      setEditor(null);
      refresh(message);
    },
  };
  const access = view === 'grants';
  const editingScope = editor && 'identity_ids' in editor;
  const empty = page?.total
    ? 'No matches. Clear the filters or change your search.'
    : access
      ? page && 'policy' in page && page.policy.selected === 0
        ? account.role === 'admin'
          ? 'Choose internal user or API key records in Edit scope to start a review.'
          : 'An administrator has not selected any identity records yet.'
        : 'No active records in this scope. Check the selected identities.'
      : 'No database objects yet. Import a database object asset with column metadata to start classifying.';
  return (
    <section aria-label={names[view]} className="flex min-w-0 flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        {loaded.data ? <Summary page={loaded.data} /> : null}
        <div className="flex flex-wrap items-center gap-2">
          {page && 'policy' in page && account.role === 'admin' ? (
            <Button onClick={() => setEditor(page.policy)}>Edit scope</Button>
          ) : null}
          <Button busy={loaded.loading} busyLabel="Refreshing..." onClick={() => refresh()}>
            Refresh
          </Button>
          {page ? <Download view={view} filters={filters} page={page} /> : null}
        </div>
      </div>
      {page && 'policy' in page && page.empty_scope_warning ? (
        <aside
          role="status"
          aria-label="Empty access-review scope warning"
          className="flex flex-wrap items-start justify-between gap-3 rounded-[var(--radius-control)] border border-line bg-surface px-4 py-3 text-sm"
        >
          <div className="min-w-0 flex-1 space-y-1">
            <p className="font-semibold text-accent">
              Access-review scope warning: 0 active in-scope subjects
            </p>
            {(page.scope_warnings.length > 0
              ? page.scope_warnings
              : [
                  'Access-review scope currently matches 0 active identities. SOC 2 access-review controls (CC6.1, CC6.2, CC6.3) cannot be treated as passing until active subjects are configured.',
                ]
            ).map((warning) => (
              <p key={warning} className="text-xs leading-5 text-muted">
                {warning}
              </p>
            ))}
          </div>
          {account.role === 'admin' ? (
            <Button onClick={() => setEditor(page.policy)}>Edit scope</Button>
          ) : null}
        </aside>
      ) : null}
      {notice ? (
        <p role="status" className="text-sm font-medium text-success">
          {notice}
        </p>
      ) : null}
      <Search
        view={view}
        filters={filters}
        page={loaded.data}
        apply={(value) => {
          const repeat = JSON.stringify(filters) === JSON.stringify(value);
          setFilters(value);
          setPages([]);
          setNotice(null);
          if (repeat) loaded.reload();
        }}
      />
      {loaded.error ? (
        <ErrorNotice
          code={loaded.error}
          surface="page"
          capability={'governance.' + view}
          analytics={analytics}
        />
      ) : !page ? (
        <p role="status" className="text-sm text-muted">
          Loading inventory...
        </p>
      ) : !page.items.length ? (
        <p
          role="status"
          className="rounded-[var(--radius-control)] border border-line bg-surface px-4 py-5 text-sm text-muted"
        >
          {empty}
        </p>
      ) : (
        <div className="flex min-w-0 flex-col gap-3">
          <p aria-live="polite" className="text-xs text-muted">
            {start} to {start + page.items.length - 1} of {page.matching} matching entries
          </p>
          <ul className="min-w-0 divide-y divide-line rounded-[var(--radius-control)] border border-line bg-surface">
            {page.items.map((item) => (
              <Entry key={item.id} item={item} open={() => setEditor(item)} />
            ))}
          </ul>
          <Pager
            canPrevious={pages.length > 0}
            canNext={!!next}
            busy={loaded.loading}
            onPrevious={() => setPages((list) => list.slice(0, -1))}
            onNext={() => {
              if (next) setPages((list) => [...list, next]);
            }}
          />
        </div>
      )}
      <Dialog
        open={!!editor}
        onClose={actions.cancel}
        title={
          editingScope ? 'Edit review scope' : access ? 'Access review' : 'Data classification'
        }
      >
        {editor ? (
          editingScope ? (
            <ScopeEditor scope={editor} actions={actions} />
          ) : (
            <DecisionEditor item={editor} actions={actions} />
          )
        ) : null}
      </Dialog>
    </section>
  );
}

export function GovernanceScreen(): ReactNode {
  const [view, setView] = useState<View>('grants');
  return (
    <div className="flex min-w-0 flex-col gap-5">
      <ScreenHeader title="Governance">
        {(['grants', 'data'] as const).map((key) => (
          <Button
            key={key}
            variant={view === key ? 'primary' : 'secondary'}
            aria-pressed={view === key}
            onClick={() => setView(key)}
          >
            {names[key]}
          </Button>
        ))}
      </ScreenHeader>
      <Ledger view={view} key={view} />
    </div>
  );
}
