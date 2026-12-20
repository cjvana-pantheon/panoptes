import { useFilterReset } from './filter-reset.js';
import { formats } from './intake-model.js';
import { INTAKE_FORMATS } from '@panoptes/core/intake';
import { useEffect, useId, useRef, useState, type MouseEventHandler } from 'react';
import {
  ComponentRows,
  WorkspaceMap,
  packageEntry,
  relationship,
  focusLocation,
} from './workspace-map.js';
import { z } from 'zod';
import {
  ArrowClockwise,
  ArrowRight,
  ArrowBendLeftUp,
  Stack,
  Cube,
  MagnifyingGlass,
  GitBranch,
  Clock,
  ClockCountdown,
  FolderSimple,
  PlugsConnected,
} from '@phosphor-icons/react';
import { pageOf } from '../api.js';
import { errorSentence } from '../errors.js';
import { formatTime, shortCommit } from '../format.js';
import { useLoad } from '../load.js';
import { navigate, useHistoryState } from '../navigation.js';
import { Button, Dialog, Field, INPUT, Link, Pager, ScreenHeader, useApp } from '../ui.js';

const word = z.object({ text: z.string() });
const workspace = relationship.extend({
  latest: z.iso.datetime(),
  commit_sha: z.string(),
  branch: word,
  format: z.enum(INTAKE_FORMATS),
  components: z.int(),
  matches: z.int(),
  stale: z.boolean(),
  branches: z.int(),
  reports: z.int(),
  active: z.int(),
  urgent: z.int(),
  late: z.int(),
  unassigned: z.int(),
  owners: z.array(word),
});
type Workspace = z.infer<typeof workspace>;
const groups = pageOf(workspace);
const components = pageOf(z.object({ name: word, streams: z.int(), workspaces: z.int() }));
const initial = { search: '', component: '', exact: false, filter: 'all' };
const workspaceLink = 'workspace-link text-accent';
type Scope = { repo: string; workspace: string };
function Feedback({
  error,
  loading,
  retry,
}: {
  error: string | null;
  loading: boolean;
  retry: () => void;
}) {
  if (loading)
    return (
      <p role="status" className="flex items-center gap-3 text-sm text-muted">
        <span aria-hidden="true" className="row-loader" />
        Loading inventory...
      </p>
    );
  return error ? (
    <div role="alert" className="flex flex-wrap items-center gap-3 text-sm text-danger">
      {errorSentence(error)}
      <Button onClick={retry}>Retry</Button>
    </div>
  ) : null;
}
function usePages() {
  const [stack, setStack] = useState<string[]>([]);
  const cursor = stack.at(-1);
  return {
    cursor,
    reset: () => setStack([]),
    pager: (next: string | null | undefined, loading: boolean) => (
      <Pager
        busy={loading}
        canPrevious={stack.length > 0}
        canNext={!!next}
        onPrevious={() => setStack((s) => s.slice(0, -1))}
        onNext={() => {
          if (next) setStack((s) => [...s, next]);
        }}
      />
    ),
  };
}
function Inventory({
  scope,
  close,
  related,
}: {
  scope: Scope;
  close: () => void;
  related: (name: string) => void;
}) {
  const { api } = useApp();
  const { cursor, reset, pager } = usePages();
  const [draft, setDraft] = useState('');
  const [search, setSearch] = useState('');
  const { data, loading, error, reload } = useLoad(
    () =>
      api.call(
        'workspaces.components',
        { repository: scope.repo, workspace: scope.workspace, search, cursor, limit: 10 },
        components
      ),
    JSON.stringify([scope, search, cursor])
  );
  return (
    <>
      <p className="data-type ph-no-capture [overflow-wrap:anywhere]">
        {scope.repo} / {scope.workspace}
      </p>
      <p className="text-sm leading-5 text-muted">
        Choose a component to see which workspaces report it. Each branch and channel contributes
        its latest CycloneDX inventory.
      </p>
      <form
        className="workspace-inventory-filters"
        onSubmit={(e) => {
          e.preventDefault();
          reset();
          setSearch(draft.trim());
        }}
      >
        <div className="min-w-0 flex-1">
          <Field label="Filter components" htmlFor="inventory-query">
            <input
              id="inventory-query"
              type="search"
              value={draft}
              maxLength={500}
              className={INPUT}
              onChange={(e) => setDraft(e.target.value)}
            />
          </Field>
        </div>
        <Button type="submit">Filter</Button>
        {draft || search ? (
          <Button
            onClick={() => {
              setDraft('');
              setSearch('');
              reset();
            }}
          >
            Reset
          </Button>
        ) : null}
      </form>
      <Feedback error={error} loading={loading} retry={reload} />
      {data && !loading ? (
        data.items.length ? (
          <ul className="workspace-parts ph-no-capture">
            {data.items.map((row) => (
              <li key={row.name.text}>
                <button onClick={() => related(row.name.text)} type="button">
                  <span className="min-w-0 flex-1">
                    <span className="data-type block">{row.name.text}</span>
                    <span className="text-xs text-muted">
                      {row.streams} {row.streams === 1 ? 'inventory' : 'inventories'} here &middot;{' '}
                      {row.workspaces} {row.workspaces === 1 ? 'workspace' : 'workspaces'} in total
                    </span>
                  </span>
                  <ArrowRight size={16} />
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-muted" role="status">
            No matching components.
          </p>
        )
      ) : null}
      {pager(data?.next_cursor, loading)}
      <div className="flex justify-end">
        <Button onClick={close}>Close</Button>
      </div>
    </>
  );
}

function Details({
  row,
  inspect,
  location,
}: {
  row: Workspace;
  inspect: (scope: Scope) => void;
  location: string | null;
}) {
  const state = { repo: row.repository.text, workspace: row.workspace.text };
  const service = row.service;
  const received = formatTime(row.latest);
  const TimeIcon = row.stale ? ClockCountdown : Clock;
  return (
    <li className="workspace-row">
      <div className="workspace-record">
        <div className="workspace-path">
          <h2
            id={location ? location + '-record' : undefined}
            tabIndex={location ? -1 : undefined}
            aria-describedby={location ? location + '-repository' : undefined}
          >
            <FolderSimple size={20} aria-hidden="true" />
            {state.workspace === '.' ? 'Repository root' : state.workspace}
          </h2>
          <p id={location ? location + '-repository' : undefined} className="data-type">
            {state.repo}
          </p>
        </div>
        <div className="workspace-ownership">
          <p>
            <PlugsConnected size={16} aria-hidden="true" />
            {service ? (
              <span>
                <strong>{service.name.text}</strong> &middot; {service.owner.text}
                {!service.active && ' (inactive)'}
              </span>
            ) : (
              'No service assigned'
            )}
          </p>
          <p>
            Finding owners &middot;{' '}
            {row.owners.length ? row.owners.map((o) => o.text).join(', ') : 'None assigned'}
            {row.owners.length >= 10 ? ' (first 10)' : ''}
          </p>
        </div>
        <div className="workspace-source">
          <p className={row.stale ? 'workspace-stale' : ''}>
            <TimeIcon size={16} aria-hidden="true" />
            <span className="workspace-time">
              <span>{row.stale ? 'Stale report' : 'Last received'}</span>
              <time dateTime={row.latest}>{received}</time>
            </span>
          </p>
          <p>
            <GitBranch size={16} aria-hidden="true" />
            <span>
              {row.branch.text} &middot;{' '}
              <code title={row.commit_sha}>{shortCommit(row.commit_sha)}</code> &middot;{' '}
              {formats[row.format]}
            </span>
          </p>
        </div>
      </div>
      <dl className="workspace-counts">
        {(
          [
            ['Open findings', row.active],
            ['High or critical', row.urgent],
            ['Overdue', row.late],
            ['Unassigned', row.unassigned],
            ['Components', row.components],
            ['Reports', row.reports],
          ] as const
        ).map(([name, n]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd className={name === 'Overdue' && n > 0 ? 'text-danger' : ''}>
              {n.toLocaleString()}
            </dd>
          </div>
        ))}
      </dl>
      <div className="workspace-links">
        <p>
          {row.branches} {row.branches === 1 ? 'branch' : 'branches'} &middot;{' '}
          {row.matches === 0
            ? 'No deployment feed matches the latest report commit'
            : row.matches +
              ' deployment ' +
              (row.matches === 1 ? 'feed matches' : 'feeds match') +
              ' the latest report commit'}
        </p>
        <div>
          <Button onClick={() => navigate('/findings', { state })}>View findings</Button>
          <Button onClick={() => navigate('/intake', { state })}>View CI reports</Button>
          {row.components > 0 && <Button onClick={() => inspect(state)}>View components</Button>}
          {row.matches > 0 && (
            <Link to="/providers" className={workspaceLink}>
              View integrations <ArrowRight size={16} aria-hidden="true" />
            </Link>
          )}
          {location && (
            <Button
              variant="quiet"
              aria-controls={location + '-node'}
              onClick={() => focusLocation(location + '-node')}
            >
              <ArrowBendLeftUp size={16} aria-hidden="true" />
              Back to map
              <span className="sr-only">
                {' '}
                for {state.repo} / {state.workspace}
              </span>
            </Button>
          )}
        </div>
      </div>
    </li>
  );
}

type SearchReset = ReturnType<typeof useFilterReset>;
function WorkspaceList({
  filters,
  resetFocus,
}: {
  filters: typeof initial;
  resetFocus: SearchReset;
}) {
  const focus = useRef<HTMLDivElement>(null);
  const firstMap = useRef(filters.exact);
  const mapId = useId();
  const { api } = useApp();
  const { cursor, reset, pager } = usePages();
  const [scope, setScope] = useState<Scope | null>(null);
  const [draft, setDraft] = useState(filters);
  const key = JSON.stringify([filters, cursor]);
  const {
    data: loaded,
    error,
    loading,
    reload,
  } = useLoad(
    async () => ({
      key,
      result: await api.call('workspaces.list', { ...filters, limit: 10, cursor }, groups),
    }),
    key
  );
  const data = loaded?.key === key ? loaded.result : null;
  useEffect(() => {
    if (!firstMap.current || loading || !data) return;
    firstMap.current = false;
    const list = focus.current;
    const map = list?.querySelector<HTMLElement>('.component-map');
    if (list && map) {
      map.focus({ preventScroll: true });
      // Keep the mode switch and filters together. On short screens, leave
      // room for the sticky header and the first part of the map instead.
      const aboveMap = map.getBoundingClientRect().top - list.getBoundingClientRect().top;
      const anchor =
        aboveMap + 240 < window.innerHeight
          ? list
          : (list.querySelector<HTMLElement>('.workspace-search-actions') ?? map);
      anchor.scrollIntoView({ block: 'start' });
    } else list?.focus({ preventScroll: true });
  }, [loading, data]);
  const apply = (v: typeof initial) => {
    reset();
    navigate('/workspaces', {
      state: { mode: 'folders', ...v, exact: String(v.exact) },
      replace: true,
    });
    setDraft(v);
  };
  const related = (component: string) => {
    setScope(null);
    selectComponent(component);
  };
  // Both lists share the same immutable page. The position synchronizes
  // their focus targets without exposing workspace names in URLs or IDs.
  const hasMap = Boolean(
    filters.exact && filters.component && data?.items.length && data.items.every((r) => r.inventory)
  );
  const filtered = !!filters.search || !!filters.component || filters.filter !== 'all';
  return (
    <div ref={focus} tabIndex={-1} className="space-y-5 outline-none">
      <WorkspaceHeader busy={loading} reload={reload} />
      {!filters.exact ? (
        <p className="inventory-explain">
          Open counts include earlier findings. A matching commit alone cannot confirm deployment.
        </p>
      ) : null}
      <form
        className="workspace-filters queue-filters"
        onSubmit={(e) => {
          e.preventDefault();
          apply({ ...draft, search: draft.search.trim(), component: draft.component.trim() });
        }}
      >
        <Field label="Repository or path" htmlFor="workspace-name">
          <input
            className={INPUT}
            type="search"
            id="workspace-name"
            ref={resetFocus.field}
            placeholder="Repository or folder"
            maxLength={500}
            value={draft.search}
            onChange={(e) => setDraft({ ...draft, search: e.target.value })}
          />
        </Field>
        <Field
          htmlFor="workspace-component"
          label={draft.exact ? 'Exact component' : 'Component or version'}
        >
          <input
            className={INPUT}
            type="search"
            id="workspace-component"
            placeholder="Name or version"
            maxLength={500}
            value={draft.component}
            onChange={(e) => setDraft({ ...draft, component: e.target.value, exact: false })}
          />
        </Field>
        <Field label="Show" htmlFor="workspace-status">
          <select
            className={INPUT}
            id="workspace-status"
            value={draft.filter}
            onChange={(e) => setDraft({ ...draft, filter: e.target.value })}
          >
            <option value="all">All workspaces</option>
            <option value="late">Overdue work</option>
            <option value="unassigned">Unassigned work</option>
            <option value="stale">No report in 7 days</option>
          </select>
        </Field>
        <SearchActions clear={resetFocus.clear(() => apply(initial))} />
      </form>
      <Feedback loading={loading} error={error} retry={reload} />
      {data ? (
        data.items.length ? (
          <>
            {hasMap ? (
              <WorkspaceMap mapId={mapId} component={filters.component} items={data.items} />
            ) : null}
            <ul className="workspace-list ph-no-capture">
              {data.items.map((row, i) => (
                <Details
                  location={hasMap ? mapId + '-' + i : null}
                  key={JSON.stringify([row.repository.text, row.workspace.text])}
                  row={row}
                  inspect={setScope}
                />
              ))}
            </ul>
          </>
        ) : (
          <div role="status" className="empty-inventory">
            <Stack size={25} className="mx-auto" weight="duotone" />
            {filtered ? (
              <p>No matching workspaces. Clear your filters to see every report.</p>
            ) : (
              <>
                <p>Import a CI report to add your first workspace.</p>
                <Link className={workspaceLink} to="/intake">
                  Import a report <ArrowRight size={15} />
                </Link>
              </>
            )}
          </div>
        )
      ) : null}
      {pager(data?.next_cursor, loading)}
      <Dialog open={!!scope} title="Component inventory" onClose={() => setScope(null)}>
        {scope ? <Inventory scope={scope} close={() => setScope(null)} related={related} /> : null}
      </Dialog>
    </div>
  );
}

const lookup = z.object({
  mode: z.literal('components'),
  search: z.string().max(500),
  filter: z.enum(['all', 'shared', 'unowned', 'stale']),
});
const listing = z.object({
  mode: z.literal('folders'),
  search: z.string().max(500),
  component: z.string().max(500),
  exact: z.enum(['true', 'false']),
  filter: z.enum(['all', 'stale', 'late', 'unassigned']),
});
const indexPage = pageOf(packageEntry);
function showIndex() {
  navigate('/workspaces', { state: { mode: 'components', search: '', filter: 'all' } });
}
function selectComponent(component: string) {
  navigate('/workspaces', {
    state: { mode: 'folders', search: '', component, exact: 'true', filter: 'all' },
  });
  window.scrollTo(0, 0);
}
function SearchActions({ clear }: { clear: MouseEventHandler<HTMLButtonElement> }) {
  return (
    <div className="workspace-search-actions">
      <Button variant="primary" type="submit">
        <MagnifyingGlass size={16} aria-hidden="true" />
        Search
      </Button>
      <Button onClick={clear}>Clear</Button>
    </div>
  );
}
function WorkspaceHeader({
  index = false,
  reload,
  busy,
}: {
  index?: boolean;
  reload: () => void;
  busy: boolean;
}) {
  return (
    <ScreenHeader title="Workspaces">
      <div role="group" aria-label="Explore inventory" className="option-track workspace-modes">
        <button
          type="button"
          aria-pressed={!index}
          onClick={() => {
            if (index)
              navigate('/workspaces', {
                state: {
                  mode: 'folders',
                  search: '',
                  component: '',
                  exact: 'false',
                  filter: 'all',
                },
              });
          }}
        >
          <Stack size={16} aria-hidden="true" />
          Workspace list
        </button>
        <button
          type="button"
          aria-pressed={index}
          onClick={() => {
            if (!index) showIndex();
          }}
        >
          <Cube size={16} aria-hidden="true" />
          Component index
        </button>
      </div>
      <Button busy={busy} onClick={reload}>
        <ArrowClockwise size={16} aria-hidden="true" />
        Refresh
      </Button>
    </ScreenHeader>
  );
}

function PackageIndex({
  query,
  resetFocus,
}: {
  query: z.output<typeof lookup>;
  resetFocus: SearchReset;
}) {
  const { api } = useApp();
  const [draft, setDraft] = useState<{ search: string; filter: string }>({
    search: query.search,
    filter: query.filter,
  });
  const { cursor, reset, pager } = usePages();
  const params = { search: query.search, filter: query.filter, cursor, limit: 12 };
  const key = JSON.stringify(params);
  const { data, error, loading, reload } = useLoad(
    async () => ({ key, result: await api.call('workspaces.packages', params, indexPage) }),
    key
  );
  const filtered = !!query.search || query.filter !== 'all';
  const results = data?.key === key ? data.result : null;
  const apply = (search: string, filter: string) => {
    reset();
    setDraft({ search, filter });
    navigate('/workspaces', { state: { mode: 'components', filter, search }, replace: true });
  };
  return (
    <>
      <WorkspaceHeader index reload={reload} busy={loading} />
      <p className="inventory-explain">
        Select a component to see its workspaces and owners. Each branch and channel contributes its
        latest CycloneDX inventory.
      </p>
      <form
        className="workspace-filters queue-filters is-index"
        onSubmit={(e) => {
          e.preventDefault();
          apply(draft.search.trim(), draft.filter);
        }}
      >
        <Field label="Name or version" htmlFor="index-needle">
          <input
            className={INPUT}
            type="search"
            id="index-needle"
            ref={resetFocus.field}
            maxLength={500}
            value={draft.search}
            placeholder="Search components"
            onChange={(e) => setDraft({ ...draft, search: e.target.value })}
          />
        </Field>
        <Field label="Coverage" htmlFor="index-filter">
          <select
            className={INPUT}
            id="index-filter"
            value={draft.filter}
            onChange={(e) => setDraft({ ...draft, filter: e.target.value })}
          >
            <option value="all">All components</option>
            <option value="shared">Shared by workspaces</option>
            <option value="unowned">Missing active owner</option>
            <option value="stale">Inventory over 7 days old</option>
          </select>
        </Field>
        <SearchActions clear={resetFocus.clear(() => apply('', 'all'))} />
      </form>
      <Feedback loading={loading} error={error} retry={reload} />
      {results ? (
        results.items.length ? (
          <ComponentRows items={results.items} select={selectComponent} />
        ) : (
          <div role="status" className="empty-inventory">
            <Cube size={30} weight="duotone" />
            {filtered ? (
              <p>No matching components. Clear the filters to see all inventories.</p>
            ) : cursor ? (
              <p>This page is empty. Check the previous page for updated results.</p>
            ) : (
              <>
                <p>
                  No components yet. Import a CycloneDX report to see the packages in each
                  workspace.
                </p>
                <Link to="/intake" className={workspaceLink}>
                  Import a report <ArrowRight size={15} />
                </Link>
              </>
            )}
          </div>
        )
      ) : null}
      {pager(results?.next_cursor, loading)}
    </>
  );
}

export function WorkspacesScreen() {
  const resetFocus = useFilterReset();
  const state = useHistoryState();
  const container = useRef<HTMLDivElement>(null);
  const active = lookup.or(listing).safeParse(JSON.parse(state)).data;
  const mode = active?.mode ?? 'folders';
  const exact = active?.mode === 'folders' && active.exact === 'true';
  const previousMode = useRef(mode);
  useEffect(() => {
    if (previousMode.current === mode) return;
    previousMode.current = mode;
    if (!exact)
      container.current
        ?.querySelector<HTMLButtonElement>('.workspace-modes [aria-pressed="true"]')
        ?.focus();
  }, [mode, exact]);
  const filters =
    active?.mode === 'folders'
      ? {
          search: active.search,
          filter: active.filter,
          component: active.component,
          exact,
        }
      : initial;
  return (
    <div ref={container} className="workspace-explorer space-y-5">
      {active?.mode === 'components' ? (
        <PackageIndex query={active} resetFocus={resetFocus} />
      ) : (
        <WorkspaceList
          resetFocus={resetFocus}
          key={filters.exact ? filters.component : 'workspaces'}
          filters={filters}
        />
      )}
    </div>
  );
}
