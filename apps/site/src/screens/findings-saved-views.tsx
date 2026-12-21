import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { z } from 'zod';
import {
  savedDefinitionSchema,
  viewDetailSchema,
  viewNameSchema,
  viewSummarySchema,
  type SavedFindingsDefinition,
} from '@panoptes/core/views';
import { errorCodeOf, pageOf } from '../api.js';
import { label } from '../enums.js';
import { errorSentence } from '../errors.js';
import { formatTime } from '../format.js';
import { Button, Dialog, Field, INPUT, Text, useApp } from '../ui.js';

const stamp = { updated_at: z.iso.datetime() };
const detailSchema = viewDetailSchema.extend(stamp);
const listingSchema = pageOf(viewSummarySchema.extend(stamp));
export type FindingsSavedViewSummary = z.output<typeof listingSchema>['items'][number];

export interface FindingsFilterSnapshot {
  repo: string;
  branch: string;
  workspace: string;
  severity: SavedFindingsDefinition['severity'];
  status: SavedFindingsDefinition['status'];
  source: SavedFindingsDefinition['source'];
  family: SavedFindingsDefinition['family'];
  q: string;
  overdue: boolean;
  group_by: SavedFindingsDefinition['group_by'];
}

export function formatFindingsResultSummary(args: {
  pageCount: number;
  pageIndex: number;
  pageSize: number;
  totalGroups?: number | null | undefined;
  totalFindings?: number | null | undefined;
  grouped: boolean;
}): string {
  const { pageCount, pageIndex, pageSize, totalGroups, totalFindings, grouped } = args;
  if (grouped && typeof totalGroups === 'number' && typeof totalFindings === 'number') {
    const start = pageCount === 0 ? 0 : pageIndex * pageSize + 1;
    const end = pageCount === 0 ? 0 : start + pageCount - 1;
    const groupWord = totalGroups === 1 ? 'group' : 'groups';
    const findingWord = totalFindings === 1 ? 'finding' : 'findings';
    return (
      'Showing ' +
      start.toLocaleString() +
      '-' +
      end.toLocaleString() +
      ' of ' +
      totalGroups.toLocaleString() +
      ' ' +
      groupWord +
      ' (' +
      totalFindings.toLocaleString() +
      ' ' +
      findingWord +
      ')'
    );
  }
  const noun = grouped ? 'group' : 'finding';
  return pageCount.toLocaleString() + ' ' + noun + (pageCount === 1 ? '' : 's') + ' on this page';
}

export function buildFindingsSavedDefinition(
  snapshot: FindingsFilterSnapshot
): SavedFindingsDefinition {
  return {
    kind: 'findings',
    repo: snapshot.repo.trim(),
    branch: snapshot.branch.trim(),
    workspace: snapshot.workspace.trim(),
    severity: snapshot.severity,
    status: snapshot.status,
    source: snapshot.source,
    family: snapshot.family,
    q: snapshot.q.trim(),
    overdue: snapshot.overdue,
    group_by: snapshot.group_by,
  };
}

export function describeFindingsSavedView(def: SavedFindingsDefinition): [string, string][] {
  const rows: [string, string][] = [];
  rows.push([
    'View mode',
    def.group_by === 'groups'
      ? 'Active groups'
      : def.group_by === 'shared_remediation'
        ? 'Shared remediation groups'
        : 'All findings',
  ]);
  if (def.repo) rows.push(['Repository', def.repo]);
  if (def.branch) rows.push(['Branch', def.branch]);
  if (def.workspace) rows.push(['Workspace', def.workspace]);
  if (def.severity) rows.push(['Severity', label(def.severity)]);
  if (def.status) rows.push(['Status', label(def.status)]);
  if (def.source) rows.push(['Source', label(def.source)]);
  if (def.family) rows.push(['Scanner family', def.family]);
  if (def.q) rows.push(['Search', def.q]);
  if (def.overdue) rows.push(['Due', 'Overdue only']);
  return rows;
}

function parseFindingsDefinition(text: string): SavedFindingsDefinition {
  const parsed = savedDefinitionSchema.parse(JSON.parse(text));
  if (parsed.kind !== 'findings') {
    throw new Error('Unexpected saved view kind.');
  }
  return parsed;
}

function visibilityLabel(record: FindingsSavedViewSummary): string {
  if (!record.mine) return 'Shared by ' + record.owner.text;
  return record.shared ? 'Shared with team' : 'Private';
}

type ModalMode = 'closed' | 'save' | 'manage' | 'rename' | 'share' | 'delete';

export function FindingsSavedViews({
  current,
  disabled,
  onApply,
}: {
  current: FindingsFilterSnapshot;
  disabled: boolean;
  onApply: (definition: SavedFindingsDefinition, viewName: string) => void;
}) {
  const { api, account } = useApp();
  const selectId = useId();
  const nameId = useId();
  const reqId = useRef(0);
  const [views, setViews] = useState<FindingsSavedViewSummary[]>([]);
  const [loadingList, setLoadingList] = useState(false);
  const [listError, setListError] = useState<string | null>(null);
  const [activeId, setActiveId] = useState('');
  const [selected, setSelected] = useState<{
    record: FindingsSavedViewSummary;
    definition: SavedFindingsDefinition;
  } | null>(null);
  const [mode, setMode] = useState<ModalMode>('closed');
  const [nameInput, setNameInput] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState('');

  const canSave = account.role === 'admin' || account.role === 'member';
  const busy = busyAction !== null;

  const loadList = useCallback(async () => {
    setLoadingList(true);
    setListError(null);
    try {
      const page = await api.call('views.list', { kind: 'findings', limit: 50 }, listingSchema);
      setViews(page.items);
    } catch (err) {
      setListError(errorSentence(errorCodeOf(err)));
    } finally {
      setLoadingList(false);
    }
  }, [api]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  async function applyById(id: string) {
    setActiveId(id);
    setStatusMessage('');
    setProblem(null);
    if (!id) {
      setSelected(null);
      return;
    }
    const item = views.find((v) => v.id === id);
    if (!item) return;
    const ticket = ++reqId.current;
    setBusyAction('apply');
    try {
      const detail = await api.call(
        'views.get',
        { id: item.id, revision: item.revision },
        detailSchema
      );
      if (ticket !== reqId.current) return;
      const definition = parseFindingsDefinition(detail.definition.text);
      setSelected({ record: detail, definition });
      onApply(definition, detail.name.text);
      setStatusMessage('Applied saved filter "' + detail.name.text + '".');
    } catch (err) {
      if (ticket !== reqId.current) return;
      const code = errorCodeOf(err);
      setProblem(
        code === 'not_found'
          ? 'This saved filter is no longer available.'
          : code === 'conflict'
            ? 'This saved filter changed. Refresh saved filters and try again.'
            : errorSentence(code)
      );
      void loadList();
    } finally {
      if (ticket === reqId.current) setBusyAction(null);
    }
  }

  function closeModal() {
    if (busy) return;
    setMode('closed');
    setProblem(null);
    setNameInput('');
  }

  async function saveCurrentFilter() {
    const checkedName = viewNameSchema.safeParse(nameInput);
    if (!checkedName.success) {
      setProblem('Enter a name of 1 to 80 characters.');
      return;
    }
    const candidate = buildFindingsSavedDefinition(current);
    const checkedDef = savedDefinitionSchema.safeParse(candidate);
    if (!checkedDef.success) {
      setProblem('Check the current repository, branch, or workspace filters before saving.');
      return;
    }
    const ticket = ++reqId.current;
    setBusyAction('save');
    setProblem(null);
    try {
      const created = await api.call(
        'views.save',
        { brief: { name: checkedName.data, definition: checkedDef.data } },
        detailSchema
      );
      if (ticket !== reqId.current) return;
      const definition = parseFindingsDefinition(created.definition.text);
      setSelected({ record: created, definition });
      setActiveId(created.id);
      setMode('closed');
      setNameInput('');
      setStatusMessage('Saved filter "' + created.name.text + '" privately.');
      void loadList();
    } catch (err) {
      if (ticket !== reqId.current) return;
      const code = errorCodeOf(err);
      setProblem(
        code === 'conflict'
          ? 'You already have a saved filter with this name. Choose another.'
          : errorSentence(code)
      );
    } finally {
      if (ticket === reqId.current) setBusyAction(null);
    }
  }

  async function renameSelected() {
    if (!selected) return;
    const checkedName = viewNameSchema.safeParse(nameInput);
    if (!checkedName.success) {
      setProblem('Enter a name of 1 to 80 characters.');
      return;
    }
    const ticket = ++reqId.current;
    setBusyAction('rename');
    setProblem(null);
    try {
      const updated = await api.call(
        'views.rename',
        {
          id: selected.record.id,
          revision: selected.record.revision,
          brief: { name: checkedName.data },
        },
        detailSchema
      );
      if (ticket !== reqId.current) return;
      setSelected({
        record: updated,
        definition: parseFindingsDefinition(updated.definition.text),
      });
      setMode('manage');
      setStatusMessage('Renamed saved filter.');
      void loadList();
    } catch (err) {
      if (ticket !== reqId.current) return;
      const code = errorCodeOf(err);
      setProblem(
        code === 'conflict'
          ? 'That name is taken or the saved filter changed.'
          : errorSentence(code)
      );
    } finally {
      if (ticket === reqId.current) setBusyAction(null);
    }
  }

  async function toggleShareSelected() {
    if (!selected) return;
    const ticket = ++reqId.current;
    setBusyAction('share');
    setProblem(null);
    try {
      const updated = await api.call(
        'views.share',
        {
          id: selected.record.id,
          revision: selected.record.revision,
          shared: !selected.record.shared,
        },
        detailSchema
      );
      if (ticket !== reqId.current) return;
      setSelected({
        record: updated,
        definition: parseFindingsDefinition(updated.definition.text),
      });
      setMode('manage');
      setStatusMessage(
        updated.shared ? 'Shared filter with your team.' : 'Removed team access from saved filter.'
      );
      void loadList();
    } catch (err) {
      if (ticket !== reqId.current) return;
      setProblem(errorSentence(errorCodeOf(err)));
    } finally {
      if (ticket === reqId.current) setBusyAction(null);
    }
  }

  async function deleteSelected() {
    if (!selected) return;
    const ticket = ++reqId.current;
    setBusyAction('delete');
    setProblem(null);
    try {
      await api.call(
        'views.delete',
        { id: selected.record.id, revision: selected.record.revision },
        z.object({ deleted: z.literal(true) })
      );
      if (ticket !== reqId.current) return;
      setSelected(null);
      setActiveId('');
      setMode('closed');
      setStatusMessage('Saved filter deleted.');
      void loadList();
    } catch (err) {
      if (ticket !== reqId.current) return;
      setProblem(errorSentence(errorCodeOf(err)));
    } finally {
      if (ticket === reqId.current) setBusyAction(null);
    }
  }

  const draftPreview = describeFindingsSavedView(buildFindingsSavedDefinition(current));
  const activeSummary = views.find((v) => v.id === activeId) ?? selected?.record ?? null;

  return (
    <div className="finding-saved-views">
      <div className="finding-saved-bar">
        <Field label="Saved scoped filter" htmlFor={selectId}>
          <select
            id={selectId}
            className={INPUT + ' ph-no-capture'}
            disabled={disabled || busy || loadingList}
            value={activeId}
            onChange={(event) => void applyById(event.target.value)}
          >
            <option value="">
              {loadingList
                ? 'Loading saved filters...'
                : views.length === 0
                  ? 'No saved filters yet'
                  : 'Apply a saved filter...'}
            </option>
            {views.map((view) => (
              <option key={view.id} value={view.id}>
                {view.name.text} ({visibilityLabel(view)})
              </option>
            ))}
          </select>
        </Field>
        {canSave ? (
          <Button
            variant="secondary"
            disabled={disabled || busy}
            onClick={() => {
              setProblem(null);
              setNameInput('');
              setMode('save');
            }}
          >
            Save filter
          </Button>
        ) : null}
        {selected && activeSummary ? (
          <Button
            variant="quiet"
            disabled={disabled || busy}
            onClick={() => {
              setProblem(null);
              setMode('manage');
            }}
          >
            Manage filter
          </Button>
        ) : null}
      </div>
      {listError ? (
        <p role="alert" className="text-xs text-danger">
          Saved filters unavailable: {listError}
        </p>
      ) : null}
      {problem && mode === 'closed' ? (
        <p role="alert" className="text-xs text-danger">
          {problem}
        </p>
      ) : null}
      {statusMessage ? (
        <p role="status" className="text-xs text-success">
          {statusMessage}
        </p>
      ) : null}
      <Dialog
        open={mode !== 'closed'}
        onClose={closeModal}
        title={
          mode === 'save'
            ? 'Save scoped findings filter'
            : mode === 'rename'
              ? 'Rename saved filter'
              : mode === 'share'
                ? selected?.record.shared
                  ? 'Remove team access?'
                  : 'Share filter with team?'
                : mode === 'delete'
                  ? 'Delete saved filter?'
                  : 'Saved findings filter'
        }
      >
        {mode === 'save' ? (
          <form
            className="flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              if (!busy) void saveCurrentFilter();
            }}
          >
            <Field label="Filter name" htmlFor={nameId}>
              <input
                id={nameId}
                className={INPUT + ' ph-no-capture'}
                maxLength={80}
                autoComplete="off"
                placeholder="e.g. Prod API high & critical"
                value={nameInput}
                disabled={busy}
                onChange={(event) => {
                  setNameInput(event.target.value);
                  setProblem(null);
                }}
              />
            </Field>
            <div className="ph-no-capture rounded-[var(--radius-control)] bg-sunken p-3 text-sm">
              <p className="font-semibold">Included filter criteria</p>
              <dl className="mt-2 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs">
                {draftPreview.map(([fieldName, value]) => (
                  <div key={fieldName} className="contents">
                    <dt className="text-muted">{fieldName}</dt>
                    <dd className="[overflow-wrap:anywhere]">
                      <bdi>{value}</bdi>
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
            <p className="text-xs text-muted">
              Saved filters start private to your account. Only filter settings are stored; finding
              rows are queried live when applied.
            </p>
            {problem ? (
              <p role="alert" className="text-sm text-danger">
                {problem}
              </p>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="quiet" disabled={busy} onClick={closeModal}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" busy={busy} busyLabel="Saving...">
                Save privately
              </Button>
            </div>
          </form>
        ) : null}

        {mode === 'manage' && selected ? (
          <div className="flex flex-col gap-4">
            <div className="ph-no-capture text-sm">
              <p className="font-semibold">
                <bdi>
                  <Text value={selected.record.name} />
                </bdi>
              </p>
              <p className="text-xs text-muted">
                {visibilityLabel(selected.record)} / Updated{' '}
                {formatTime(selected.record.updated_at)}
              </p>
            </div>
            <div className="ph-no-capture rounded-[var(--radius-control)] bg-sunken p-3 text-sm">
              <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs">
                {describeFindingsSavedView(selected.definition).map(([fieldName, value]) => (
                  <div key={fieldName} className="contents">
                    <dt className="text-muted">{fieldName}</dt>
                    <dd className="[overflow-wrap:anywhere]">
                      <bdi>{value}</bdi>
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
            {selected.record.mine ? (
              <div className="flex flex-wrap items-center gap-2 border-t border-line pt-3">
                <Button
                  disabled={busy}
                  onClick={() => {
                    setNameInput(selected.record.name.text);
                    setProblem(null);
                    setMode('rename');
                  }}
                >
                  Rename
                </Button>
                {account.role === 'admin' || selected.record.shared ? (
                  <Button
                    disabled={busy}
                    onClick={() => {
                      setProblem(null);
                      setMode('share');
                    }}
                  >
                    {selected.record.shared ? 'Remove team access' : 'Share with team'}
                  </Button>
                ) : null}
                <Button
                  variant="quiet"
                  className="text-danger"
                  disabled={busy}
                  onClick={() => {
                    setProblem(null);
                    setMode('delete');
                  }}
                >
                  Delete
                </Button>
              </div>
            ) : (
              <p className="text-xs text-muted">
                Shared read-only. You can save your own private copy with Save filter.
              </p>
            )}
            {problem ? (
              <p role="alert" className="text-sm text-danger">
                {problem}
              </p>
            ) : null}
            <div className="flex justify-end gap-2">
              <Button onClick={closeModal}>Close</Button>
            </div>
          </div>
        ) : null}

        {mode === 'rename' && selected ? (
          <form
            className="flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              if (!busy) void renameSelected();
            }}
          >
            <Field label="New filter name" htmlFor={nameId}>
              <input
                id={nameId}
                className={INPUT + ' ph-no-capture'}
                maxLength={80}
                autoComplete="off"
                value={nameInput}
                disabled={busy}
                onChange={(event) => {
                  setNameInput(event.target.value);
                  setProblem(null);
                }}
              />
            </Field>
            {problem ? (
              <p role="alert" className="text-sm text-danger">
                {problem}
              </p>
            ) : null}
            <div className="flex justify-end gap-2">
              <Button variant="quiet" disabled={busy} onClick={() => setMode('manage')}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" busy={busy} busyLabel="Saving...">
                Save name
              </Button>
            </div>
          </form>
        ) : null}

        {mode === 'share' && selected ? (
          <div className="flex flex-col gap-4">
            <p className="text-sm">
              {selected.record.shared
                ? 'Team members will no longer see this saved filter in their Findings filter dropdown.'
                : 'All active team members will see this filter name and its scope values (repository, branch, workspace, severity, status, source, search text) read-only.'}
            </p>
            {problem ? (
              <p role="alert" className="text-sm text-danger">
                {problem}
              </p>
            ) : null}
            <div className="flex justify-end gap-2">
              <Button variant="quiet" disabled={busy} onClick={() => setMode('manage')}>
                Cancel
              </Button>
              <Button
                variant="primary"
                busy={busy}
                busyLabel="Updating..."
                onClick={() => void toggleShareSelected()}
              >
                {selected.record.shared ? 'Make private' : 'Share read-only'}
              </Button>
            </div>
          </div>
        ) : null}

        {mode === 'delete' && selected ? (
          <div className="flex flex-col gap-4">
            <p className="text-sm">
              This permanently removes the saved filter. Underlying findings remain unchanged.
            </p>
            {problem ? (
              <p role="alert" className="text-sm text-danger">
                {problem}
              </p>
            ) : null}
            <div className="flex justify-end gap-2">
              <Button variant="quiet" disabled={busy} onClick={() => setMode('manage')}>
                Cancel
              </Button>
              <Button
                variant="danger"
                busy={busy}
                busyLabel="Deleting..."
                onClick={() => void deleteSelected()}
              >
                Delete permanently
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>
    </div>
  );
}
