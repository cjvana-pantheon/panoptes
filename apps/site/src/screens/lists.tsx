import { useState } from 'react';
import { z } from 'zod';
import {
  referenceListsSchema,
  referenceListSchema,
  listSavedSchema,
  entriesAddedSchema,
  entriesRemovedSchema,
  errorCodeOf,
  type ReferenceListItem,
} from '../api.js';
import { label, LIST_VALUE_TYPES, type ListValueType } from '../enums.js';
import { formatTime, isoFromLocal } from '../format.js';
import { useLoad } from '../load.js';
import { Button, ErrorNotice, Field, INPUT, Pager, ScreenHeader, Text, useApp } from '../ui.js';
import { validateListEntryValue } from './form-validation.js';

const card = 'min-w-0 rounded-[var(--radius-control)] border border-line bg-surface p-4 text-sm';
const listDetails = referenceListSchema.extend({ next_cursor: z.string().nullable() });
const hints: Record<ListValueType, string> = {
  country: 'Two-letter country code',
  identity: 'Use the format user:example',
  asn: 'Network number in decimal',
  email_domain: 'Domain only, such as example.org',
  address: 'Single address or CIDR block',
  user_agent: 'Case-insensitive substring',
  string: 'Exact text, including letter case',
};
export function ListsScreen() {
  const { api, analytics, account } = useApp();
  const library = useLoad(() => api.call('lists.list', {}, referenceListsSchema), 'list-library');
  const [selected, setSelected] = useState('');
  const [refresh, setRefresh] = useState(0);
  const [creating, setCreating] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [name, setName] = useState('');
  const [type, setType] = useState<ListValueType>('string');
  const [description, setDescription] = useState('');
  const [message, setMessage] = useState('');
  const items = library.data?.items ?? [];
  const current = items.find((i) => i.name === selected) ?? items[0];
  const duplicate = items.some((i) => i.name === name);
  const valid = /^[a-z][a-z0-9_]{0,59}$/.test(name) && !duplicate;
  const admin = account.role === 'admin';
  function reload() {
    library.reload();
    setRefresh((n) => n + 1);
  }
  async function create() {
    if (saving || !valid || library.loading) return;
    setSaving(true);
    setError('');
    setMessage('');
    try {
      const row = await api.call(
        'lists.save',
        { name, value_type: type, description, create_only: true },
        listSavedSchema
      );
      setSelected(row.name);
      setCreating(false);
      setName('');
      setDescription('');
      setType('string');
      setMessage('List created.');
      reload();
    } catch (caught) {
      setError(errorCodeOf(caught));
    } finally {
      setSaving(false);
    }
  }
  return (
    <div className="flex min-w-0 flex-col gap-5">
      <ScreenHeader title="Reference lists">
        <Button
          onClick={() => {
            setMessage('');
            reload();
          }}
          disabled={saving}
          busy={library.loading}
          busyLabel="Refreshing..."
        >
          Refresh
        </Button>
        {admin ? (
          <Button
            variant={creating ? 'quiet' : 'primary'}
            disabled={saving}
            onClick={() => {
              setCreating(!creating);
              setError('');
              setMessage('');
            }}
          >
            {creating ? 'Cancel' : 'New list'}
          </Button>
        ) : null}
      </ScreenHeader>
      <p className="max-w-[70ch] text-sm text-muted">
        Rules can match values in a named list. Expired entries stay visible and stop matching.{' '}
        {admin ? '' : 'Only administrators can edit lists.'}
      </p>
      {admin && creating ? (
        <form
          className={card + ' ph-no-capture space-y-3'}
          onSubmit={(e) => {
            e.preventDefault();
            void create();
          }}
        >
          <div className="grid min-w-0 gap-3 sm:grid-cols-2">
            <Field
              label="List name"
              htmlFor="list-name"
              hint="Start with a lowercase letter. Use lowercase letters, numbers and underscores."
            >
              <input
                className={INPUT}
                value={name}
                id="list-name"
                maxLength={60}
                pattern="[a-z][a-z0-9_]*"
                autoComplete="off"
                required
                readOnly={saving}
                onChange={(e) => setName(e.target.value)}
                aria-invalid={!!name && !valid}
              />
            </Field>
            <Field
              label="Value type"
              htmlFor="list-type"
              hint="The type stays fixed after creation."
            >
              <select
                id="list-type"
                className={INPUT}
                disabled={saving}
                value={type}
                onChange={(e) => setType(z.enum(LIST_VALUE_TYPES).parse(e.target.value))}
              >
                {LIST_VALUE_TYPES.map((t) => (
                  <option value={t} key={t}>
                    {label(t)}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          {name && !valid ? (
            <p role="alert" className="text-xs text-danger">
              {duplicate ? 'A list with this name already exists.' : 'Check the name format.'}
            </p>
          ) : null}
          <Field label="Description (optional)" htmlFor="list-description">
            <input
              id="list-description"
              className={INPUT}
              maxLength={2000}
              readOnly={saving}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </Field>
          {error ? (
            <ErrorNotice
              analytics={analytics}
              capability="lists.save"
              code={error}
              surface="form"
            />
          ) : null}
          <Button
            type="submit"
            variant="primary"
            busy={saving}
            busyLabel="Creating..."
            disabled={!valid || library.loading || !library.data}
          >
            Create list
          </Button>
        </form>
      ) : null}
      {message ? (
        <p role="status" className="text-sm text-muted">
          {message}
        </p>
      ) : null}
      {library.error ? (
        <ErrorNotice
          analytics={analytics}
          capability="lists.list"
          code={library.error}
          surface="page"
        />
      ) : !library.data ? (
        <p role="status" className="text-sm text-muted">
          Loading lists...
        </p>
      ) : current ? (
        <div className="grid min-w-0 items-start gap-4 lg:grid-cols-[minmax(13rem,1fr)_minmax(0,3fr)]">
          <div className="ph-no-capture min-w-0">
            <Field label="Reference list" htmlFor="lists-select">
              <select
                id="lists-select"
                className={INPUT}
                value={current.name}
                disabled={library.loading || saving}
                onChange={(e) => {
                  setSelected(e.target.value);
                  setMessage('');
                }}
              >
                {items.map((row) => (
                  <option key={row.name} value={row.name}>
                    {row.name} ({row.active})
                  </option>
                ))}
              </select>
            </Field>
            <p className="mt-3 text-xs text-muted">
              {label(current.value_type)} &middot; {current.active} active of {current.entries}
            </p>
            {current.description ? (
              <p className="mt-2 text-sm text-muted [overflow-wrap:anywhere]">
                <Text value={current.description} />
              </p>
            ) : null}
            {current.derived ? <p className="mt-2 text-xs font-semibold">Read only</p> : null}
          </div>
          <Entries
            key={current.name}
            row={current}
            refresh={refresh}
            reload={() => {
              library.reload();
              setMessage('');
            }}
          />
        </div>
      ) : (
        <p>No reference lists available.</p>
      )}
    </div>
  );
}
type Act = 'lists.save' | 'lists.add_entries' | 'lists.remove_entries';
function Entries({
  row,
  refresh,
  reload,
}: {
  row: ReferenceListItem;
  refresh: number;
  reload: () => void;
}) {
  const { api, account, analytics } = useApp();
  const [pages, setPages] = useState<string[]>([]);
  const cursor = pages.at(-1);
  const state = useLoad(
    () =>
      api.call(
        'lists.get',
        { name: row.name, limit: 20, ...(cursor ? { cursor } : {}) },
        listDetails
      ),
    JSON.stringify([row.name, refresh, cursor])
  );
  const [busy, setBusy] = useState<Act | null>(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState<{ action: Act; code: string } | null>(null);
  const [value, setValue] = useState(''),
    [reason, setReason] = useState(''),
    [expires, setExpires] = useState('');
  const [editing, setEditing] = useState(false),
    [description, setDescription] = useState('');
  const [removing, setRemoving] = useState<string | null>(null);
  const next = state.data?.next_cursor;
  const editable = account.role === 'admin' && !row.derived;
  const locked = !!busy || state.loading;
  const at = isoFromLocal(expires);
  const invalidDate = expires !== '' && (!at || Date.parse(at) <= Date.now());
  const valueError = value.trim() === '' ? null : validateListEntryValue(row.value_type, value);
  async function change(action: Act) {
    if (!editable || locked) return;
    setError(null);
    setNotice('');
    if (action === 'lists.add_entries' && (!value.trim() || valueError !== null || invalidDate)) {
      return;
    }
    setBusy(action);
    try {
      const name = row.name;
      if (action === 'lists.save') {
        await api.call(action, { name, value_type: row.value_type, description }, listSavedSchema);
        setNotice('Description saved.');
        setEditing(false);
      } else if (action === 'lists.add_entries') {
        const saved = await api.call(
          action,
          { name, entries: [{ value: value.trim(), reason, ...(at ? { expires_at: at } : {}) }] },
          entriesAddedSchema
        );
        setNotice(saved.added ? 'Entry added.' : 'Entry updated.');
        setValue('');
        setReason('');
        setExpires('');
      } else if (removing) {
        const result = await api.call(action, { name, values: [removing] }, entriesRemovedSchema);
        setNotice(result.removed ? 'Entry removed.' : 'Entry already removed.');
      }
      setRemoving(null);
      setPages([]);
      state.reload();
      reload();
    } catch (caught) {
      setError({ action, code: errorCodeOf(caught) });
    } finally {
      setBusy(null);
    }
  }
  return (
    <section className="ph-no-capture flex min-w-0 flex-col gap-3" aria-label="List entries">
      {editable ? (
        <div className={card + ' space-y-3'}>
          {editing ? (
            <form
              className="space-y-3"
              onSubmit={(e) => {
                e.preventDefault();
                void change('lists.save');
              }}
            >
              <Field label="Description" htmlFor="edit-list-description">
                <input
                  id="edit-list-description"
                  className={INPUT}
                  maxLength={2000}
                  value={description}
                  readOnly={!!busy}
                  onChange={(e) => setDescription(e.target.value)}
                />
              </Field>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="submit"
                  disabled={locked}
                  busy={busy === 'lists.save'}
                  busyLabel="Saving..."
                >
                  Save description
                </Button>
                <Button variant="quiet" disabled={!!busy} onClick={() => setEditing(false)}>
                  Cancel edit
                </Button>
              </div>
            </form>
          ) : (
            <form
              className="space-y-3"
              onSubmit={(e) => {
                e.preventDefault();
                void change('lists.add_entries');
              }}
            >
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h2 className="font-semibold">Add or update an entry</h2>
                <Button
                  variant="quiet"
                  disabled={locked}
                  onClick={() => {
                    setDescription(row.description?.text ?? '');
                    setEditing(true);
                  }}
                >
                  Edit description
                </Button>
              </div>
              <div className="grid min-w-0 gap-3 sm:grid-cols-2">
                <Field label="Value" htmlFor="entry-value" hint={hints[row.value_type]}>
                  <input
                    className={INPUT}
                    id="entry-value"
                    required
                    autoComplete="off"
                    value={value}
                    maxLength={300}
                    readOnly={!!busy}
                    aria-invalid={valueError !== null}
                    onChange={(e) => setValue(e.target.value)}
                  />
                </Field>
                <Field
                  label="Expires (optional)"
                  htmlFor="entry-expiry"
                  hint="Local time. Leave blank to keep this value active."
                >
                  <input
                    id="entry-expiry"
                    type="datetime-local"
                    className={INPUT}
                    value={expires}
                    readOnly={!!busy}
                    onChange={(e) => setExpires(e.target.value)}
                    aria-invalid={invalidDate}
                  />
                </Field>
              </div>
              {valueError ? (
                <p role="alert" className="text-xs text-danger">
                  {valueError}
                </p>
              ) : null}
              {invalidDate ? (
                <p role="alert" className="text-xs text-danger">
                  Choose a future expiration time.
                </p>
              ) : null}
              <Field label="Reason (optional)" htmlFor="entry-reason">
                <input
                  id="entry-reason"
                  className={INPUT}
                  value={reason}
                  readOnly={!!busy}
                  maxLength={1000}
                  onChange={(e) => setReason(e.target.value)}
                />
              </Field>
              <p className="text-xs text-muted">
                Saving an existing value replaces its reason and expiration.
              </p>
              <Button
                type="submit"
                variant="primary"
                disabled={!value.trim() || valueError !== null || invalidDate || locked}
                busy={busy === 'lists.add_entries'}
                busyLabel="Saving..."
              >
                Save entry
              </Button>
            </form>
          )}
        </div>
      ) : null}
      {notice ? (
        <p role="status" className="text-sm text-muted">
          {notice}
        </p>
      ) : null}
      {error ? (
        <ErrorNotice
          surface="form"
          capability={error.action}
          analytics={analytics}
          code={error.code}
        />
      ) : null}
      {state.error ? (
        <ErrorNotice
          surface="page"
          capability="lists.get"
          analytics={analytics}
          code={state.error}
        />
      ) : state.loading ? (
        <p role="status" className="text-sm text-muted">
          Loading entries...
        </p>
      ) : state.data?.entries.length ? (
        <ul className={card + ' divide-y divide-line'}>
          {state.data.entries.map((e) => (
            <li
              className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
              key={e.value.text}
            >
              <div className="min-w-0 space-y-1 [overflow-wrap:anywhere]">
                <p className="font-mono">
                  <Text value={e.value} />
                </p>
                {e.reason ? (
                  <p className="text-muted">
                    <Text value={e.reason} />
                  </p>
                ) : null}
                <p className="text-xs text-muted">
                  {e.expired ? 'Expired' : e.expires_at ? 'Expires' : 'Active'}{' '}
                  {formatTime(e.expires_at)}
                  {e.added_at
                    ? ' / Saved by ' + e.added_by_kind + ' ' + formatTime(e.added_at)
                    : ''}
                </p>
              </div>
              {editable ? (
                removing === e.value.text ? (
                  <div className="flex flex-wrap gap-1">
                    <Button
                      variant="danger"
                      disabled={locked}
                      busy={busy === 'lists.remove_entries'}
                      busyLabel="Removing..."
                      onClick={() => void change('lists.remove_entries')}
                    >
                      Confirm removal
                    </Button>
                    <Button variant="quiet" disabled={locked} onClick={() => setRemoving(null)}>
                      Keep
                    </Button>
                  </div>
                ) : (
                  <Button
                    disabled={locked}
                    aria-label={`Remove ${e.value.text}`}
                    onClick={() => setRemoving(e.value.text)}
                  >
                    Remove
                  </Button>
                )
              ) : null}
            </li>
          ))}
        </ul>
      ) : (
        <p className={card + ' text-muted'}>No entries on this list.</p>
      )}
      <Pager
        busy={locked}
        canPrevious={pages.length > 0}
        canNext={!!next}
        onNext={() => {
          if (next) setPages((p) => [...p, next]);
          setRemoving(null);
        }}
        onPrevious={() => {
          setPages((p) => p.slice(0, -1));
          setRemoving(null);
        }}
      />
    </section>
  );
}
