import { type FormEvent, type ReactNode, useState } from 'react';
import { errorCodeOf, identityListItemSchema, pageOf } from '../api.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { Button, ErrorNotice, Field, INPUT, Pager, Text, useApp } from '../ui.js';
import {
  type Item,
  type Scope,
  caption,
  quantity,
  classes,
  decisionSchema,
  historySchema,
  parseIds,
  scopeSchema,
} from './governance-model.js';

interface Actions {
  busy: boolean;
  setBusy: (state: boolean) => void;
  cancel: () => void;
  saved: (message: string) => void;
}

function Footer({
  actions,
  valid,
  title,
}: {
  actions: Actions;
  valid: boolean;
  title: string;
}): ReactNode {
  return (
    <div className="flex flex-wrap justify-end gap-2">
      <Button disabled={actions.busy} onClick={actions.cancel}>
        Cancel
      </Button>
      <Button
        type="submit"
        variant="primary"
        busy={actions.busy}
        busyLabel="Saving..."
        disabled={!valid}
      >
        {title}
      </Button>
    </div>
  );
}

export function ScopeEditor({ scope, actions }: { scope: Scope; actions: Actions }): ReactNode {
  const { api, analytics } = useApp();
  const [text, setText] = useState(scope.identity_ids.join('\n'));
  const [days, setDays] = useState(String(scope.review_days));
  const [identityFilter, setIdentityFilter] = useState('');
  const [error, setError] = useState<string | null>(null);
  const ids = parseIds(text);
  const selectedSet = new Set(ids ?? []);
  const interval = Number(days);
  const validDays = Number.isInteger(interval) && interval >= 1 && interval <= 365;

  const directory = useLoad(
    () => api.call('identities.search', { limit: 100 }, pageOf(identityListItemSchema)),
    'governance-scope-identities'
  );
  const directoryItems = (directory.data?.items ?? []).filter(
    (entry) => entry.kind === 'user' || entry.kind === 'api_key'
  );
  const filterQ = identityFilter.trim().toLowerCase();
  const visibleDirectory = directoryItems.filter((entry) => {
    if (!filterQ) return true;
    return (
      (entry.display_name?.text ?? '').toLowerCase().includes(filterQ) ||
      entry.external_id.text.toLowerCase().includes(filterQ) ||
      entry.id.toLowerCase().includes(filterQ)
    );
  });

  function toggleIdentityId(identityId: string): void {
    const current = parseIds(text) ?? [];
    const next = current.includes(identityId)
      ? current.filter((existing) => existing !== identityId)
      : current.length < 250
        ? [...current, identityId]
        : current;
    setText(next.join('\n'));
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (actions.busy || !validDays || !ids) return;
    setError(null);
    actions.setBusy(true);
    try {
      await api.call(
        'governance.scope_set',
        { version: scope.version, identity_ids: ids, review_days: interval },
        scopeSchema
      );
      actions.saved('Review scope saved.');
    } catch (failure) {
      setError(errorCodeOf(failure));
    } finally {
      actions.setBusy(false);
    }
  }
  return (
    <form className="flex flex-col gap-4" onSubmit={(event) => void save(event)}>
      <p className="text-sm text-muted">
        By saving, you confirm these are internal users or API key records. All reviewers can see
        their listed permissions.
      </p>
      {directoryItems.length > 0 ? (
        <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-line bg-sunken p-3">
          <Field htmlFor="governance-identity-search" label="Pick imported identities">
            <input
              id="governance-identity-search"
              type="search"
              className={INPUT + ' ph-no-capture'}
              placeholder="Filter users or API keys by name or ID"
              value={identityFilter}
              onChange={(event) => setIdentityFilter(event.target.value)}
            />
          </Field>
          <div
            role="group"
            aria-label="Imported identities"
            className="flex max-h-40 flex-col gap-1 overflow-y-auto pr-1 text-xs"
          >
            {visibleDirectory.length === 0 ? (
              <p className="text-muted">No imported identities match this filter.</p>
            ) : (
              visibleDirectory.map((entry) => {
                const checked = selectedSet.has(entry.id);
                const labelText = entry.display_name?.text || entry.external_id.text;
                return (
                  <label
                    key={entry.id}
                    className="ph-no-capture flex min-h-8 cursor-pointer items-center gap-2 rounded px-1.5 py-1 hover:bg-surface"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={!checked && selectedSet.size >= 250}
                      onChange={() => toggleIdentityId(entry.id)}
                    />
                    <span className="min-w-0 flex-1 truncate text-ink">{labelText}</span>
                    <span className="font-mono text-muted">
                      {entry.kind} / {shortId(entry.id)}
                    </span>
                  </label>
                );
              })
            )}
          </div>
        </div>
      ) : null}
      <Field htmlFor="governance-ids" label="Identity record IDs">
        <textarea
          id="governance-ids"
          spellCheck={false}
          autoComplete="off"
          rows={5}
          value={text}
          className={INPUT + ' py-2 font-mono text-xs ph-no-capture'}
          aria-invalid={!ids}
          aria-describedby="governance-ids-help"
          onChange={(event) => setText(event.target.value)}
        />
        <p id="governance-ids-help" className={ids ? 'text-xs text-muted' : 'text-xs text-danger'}>
          {ids
            ? `${ids.length} of 250 selected. Choose identities above or paste UUIDs separated by commas or new lines. An empty list clears the review scope.`
            : 'Use up to 250 unique record UUIDs. Do not enter a key value or email address.'}
        </p>
      </Field>
      <Field htmlFor="governance-days" label="Review interval in days">
        <input
          id="governance-days"
          type="number"
          min={1}
          max={365}
          step={1}
          required
          className={INPUT}
          value={days}
          aria-invalid={!validDays}
          aria-describedby="governance-days-help"
          onChange={(event) => setDays(event.target.value)}
        />
        <p
          id="governance-days-help"
          className={validDays ? 'text-xs text-muted' : 'text-xs text-danger'}
        >
          {validDays
            ? 'The current interval can shorten a review. Its original deadline still applies.'
            : 'Choose a whole number from 1 to 365.'}
        </p>
      </Field>
      {error === 'invalid_input' ? (
        <p role="alert" className="text-sm text-danger">
          Check that every ID belongs to an imported user or API key record.
        </p>
      ) : error ? (
        <ErrorNotice
          surface="form"
          code={error}
          capability="governance.scope_set"
          analytics={analytics}
        />
      ) : null}
      <Footer actions={actions} valid={validDays && !!ids} title="Save scope" />
    </form>
  );
}

function History({ item }: { item: Item }): ReactNode {
  const { api, analytics } = useApp();
  const [pages, setPages] = useState<string[]>([]);
  const cursor = pages.at(-1);
  const request = {
    id: item.id,
    kind: 'identity_id' in item ? 'grant' : 'data',
    limit: 5,
    ...(cursor ? { cursor } : {}),
  };
  const history = useLoad(
    () => api.call('governance.history', request, historySchema),
    JSON.stringify(request)
  );
  const next = history.data?.next_cursor;
  return (
    <section
      className="flex flex-col gap-3 border-t border-line pt-3"
      aria-label="Decision history"
    >
      <h3 className="text-sm font-semibold">Decision history</h3>
      {history.error ? (
        <div className="flex flex-col items-start gap-2">
          <ErrorNotice
            surface="form"
            code={history.error}
            capability="governance.history"
            analytics={analytics}
          />
          <Button onClick={history.reload}>Retry history</Button>
        </div>
      ) : history.loading ? (
        <p role="status" className="text-sm text-muted">
          Loading decisions...
        </p>
      ) : (
        <ol className="flex flex-col gap-3">
          {history.data?.items.map((record) => (
            <li className="flex flex-col gap-1" key={record.id}>
              <div className="flex flex-wrap justify-between gap-1 text-xs">
                <strong>{caption(record.decision)}</strong>
                <span className="text-muted">
                  {formatTime(record.reviewed_at)} / {shortId(record.reviewer_id)}
                </span>
              </div>
              <p className="whitespace-pre-wrap text-sm [overflow-wrap:anywhere]">
                <Text value={record.reason} />
              </p>
            </li>
          ))}
        </ol>
      )}
      <Pager
        canPrevious={pages.length > 0}
        canNext={!!next}
        busy={history.loading}
        onPrevious={() => setPages((list) => list.slice(0, -1))}
        onNext={() => {
          if (next) setPages((list) => [...list, next]);
        }}
      />
    </section>
  );
}

function Attribute({ name, children }: { name: string; children: ReactNode }): ReactNode {
  return (
    <>
      <dt className="text-muted">{name}</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere]">{children}</dd>
    </>
  );
}

function Details({ item }: { item: Item }): ReactNode {
  if ('identity_id' in item)
    return (
      <div className="flex min-w-0 flex-col gap-3">
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-xs">
          <Attribute name={caption(item.kind) + ' record'}>
            <span className="font-mono">{item.identity_id}</span>
          </Attribute>
          <Attribute name="Role">
            {item.role ? <Text value={item.role} /> : 'Unspecified'}
          </Attribute>
          {item.plan ? (
            <Attribute name="Plan">
              <Text value={item.plan} />
            </Attribute>
          ) : null}
          {item.team_admin !== null ? (
            <Attribute name="Team admin">{item.team_admin ? 'Yes' : 'No'}</Attribute>
          ) : null}
          {item.audience ? (
            <Attribute name="Audience">
              <Text value={item.audience} />
            </Attribute>
          ) : null}
          {item.kind === 'api_key' ? (
            <Attribute name="Permissions">
              {item.scopes.length
                ? item.scopes.map((scope) => (
                    <span className="mr-2 inline-block font-mono" key={scope.text}>
                      <Text value={scope} />
                    </span>
                  ))
                : 'None recorded'}
            </Attribute>
          ) : null}
          <Attribute name="Memberships">
            {quantity(item.group_count, 'group')} / {quantity(item.project_count, 'project')}
          </Attribute>
          <Attribute name="Created">{formatTime(item.created_at) || 'Unknown'}</Attribute>
          <Attribute name="Last active">{formatTime(item.last_active_at) || 'Unknown'}</Attribute>
          <Attribute name="Access ends">
            {formatTime(item.expires_at) || 'No end recorded'}
          </Attribute>
          <Attribute name="Review">
            {caption(item.status)}
            {item.status === 'kept' ? ' until ' + formatTime(item.due_at) : ''}
          </Attribute>
        </dl>
        <p className="text-xs text-muted">
          The imported role describes the whole identity. Permissions may differ by project.
        </p>
      </div>
    );
  return (
    <div className="flex min-w-0 flex-col gap-2 text-sm [overflow-wrap:anywhere]">
      <div>
        <p className="font-mono">
          <Text value={item.table} />
          {item.column ? (
            <>
              {' '}
              / <Text value={item.column} />
            </>
          ) : null}
        </p>
        <p className="text-xs text-muted">
          <Text value={item.asset_key} /> / {formatTime(item.observed_at)}
        </p>
      </div>
      {item.column_count !== null ? <p>{quantity(item.column_count, 'declared column')}</p> : null}
      {item.type ? (
        <p>
          Declared type <Text value={item.type} />
        </p>
      ) : null}
      <p>
        <strong>{caption(item.data_class)}</strong> / {caption(item.status)}
      </p>
      <p className="text-muted">
        Suggested class {caption(item.suggested)}. {item.basis}
      </p>
      {item.status === 'changed' ? (
        <p className="text-danger">
          Metadata changed. Review the previous assignment before applying it again.
        </p>
      ) : null}
    </div>
  );
}

export function DecisionEditor({ item, actions }: { item: Item; actions: Actions }): ReactNode {
  const { api, account, analytics } = useApp();
  const [reason, setReason] = useState('');
  const [choice, setChoice] = useState('');
  const [error, setError] = useState<string | null>(null);
  const access = 'identity_id' in item;
  const capability = access ? 'governance.attest' : 'governance.classify';
  const valid = !!choice && !!reason.trim();
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (actions.busy || !valid) return;
    actions.setBusy(true);
    setError(null);
    try {
      await api.call(
        capability,
        { id: item.id, revision: item.revision, decision: choice, reason: reason.trim() },
        decisionSchema
      );
      actions.saved(
        choice === 'remove_requested'
          ? 'Removal requested. Access remains unchanged.'
          : access
            ? 'Access review recorded.'
            : choice === 'automatic'
              ? 'Automatic classification restored.'
              : 'Data class saved.'
      );
    } catch (failure) {
      setError(errorCodeOf(failure));
    } finally {
      actions.setBusy(false);
    }
  };
  return (
    <div className="flex flex-col gap-4 ph-no-capture">
      <Details item={item} />
      {account.role === 'admin' ? (
        <form
          className="flex flex-col gap-3 border-t border-line pt-3"
          onSubmit={(event) => void submit(event)}
        >
          <Field
            htmlFor="governance-decision"
            label={access ? 'Decision' : 'Data class'}
            hint={
              access
                ? 'Requesting removal creates a follow-up record. Your team still needs to change access.'
                : 'Automatic clears the manual label and applies the current rule.'
            }
          >
            <select
              className={INPUT}
              required
              value={choice}
              id="governance-decision"
              onChange={(event) => setChoice(event.target.value)}
            >
              <option value="" disabled>
                {access ? 'Choose a decision' : 'Choose a class'}
              </option>
              {access ? (
                <>
                  <option value="keep">Keep access</option>
                  <option value="remove_requested">Request removal</option>
                </>
              ) : (
                ['automatic', ...classes].map((value) => (
                  <option key={value} value={value}>
                    {caption(value)}
                  </option>
                ))
              )}
            </select>
          </Field>
          <Field
            htmlFor="governance-reason"
            label="Reason"
            hint="Use a business reason. Omit personal details, key values and data samples."
          >
            <textarea
              id="governance-reason"
              className={INPUT + ' py-2'}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              maxLength={1000}
              rows={3}
              required
            />
          </Field>
          {error ? (
            <ErrorNotice
              code={error}
              surface="form"
              capability={capability}
              analytics={analytics}
            />
          ) : null}
          <Footer
            valid={valid}
            actions={actions}
            title={access ? 'Record decision' : 'Save class'}
          />
        </form>
      ) : (
        <Button onClick={actions.cancel}>Close</Button>
      )}
      {item.review ? (
        <History item={item} />
      ) : (
        <p className="text-xs text-muted">No previous decisions.</p>
      )}
    </div>
  );
}
