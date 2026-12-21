import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { z } from 'zod';
import {
  SERVICE_CRITICALITY,
  SERVICE_SENSITIVITY,
  serviceEntry,
  serviceOwner,
  serviceReference,
  serviceWorkspace,
  type ServiceEntry,
  type ServiceOwner,
  type ServiceWorkspace,
} from '@panoptes/core/services';
import { errorCodeOf } from '../api.js';
import { shortId } from '../format.js';
import { errorSentence } from '../errors.js';
import { Button, Dialog, Field, INPUT, useApp } from '../ui.js';
import { bar, column, hint, useRows } from './workflow-ui.js';

export type ServiceTask =
  | { kind: 'register'; workspace?: ServiceWorkspace; suggestedName?: string }
  | { kind: 'edit' | 'restore' | 'archive' | 'add'; service: ServiceEntry }
  | { kind: 'remove'; service: ServiceEntry; workspace: ServiceWorkspace }
  | { kind: 'assign'; workspace: ServiceWorkspace };
export type ServiceSaved = { name: string; id: string; message: string; archived: boolean };
const titles = {
  register: 'Register service',
  edit: 'Edit service',
  restore: 'Restore service',
  archive: 'Archive service',
  add: 'Add workspace',
  assign: 'Assign workspace',
  remove: 'Remove workspace',
};
const success = {
  register: 'Service registered.',
  edit: 'Service updated.',
  restore: 'Service restored. Add workspaces to resume tracking.',
  archive: 'Service archived. Its workspaces are now unassigned.',
  add: 'Workspace added.',
  assign: 'Workspace assigned.',
  remove: 'Workspace removed. CI reports and findings are unchanged.',
};
export const capital = (value: string) => value.charAt(0).toUpperCase() + value.slice(1);
const scope = (item: ServiceWorkspace) => ({
  repository: item.repository.text,
  workspace: item.workspace.text,
});
const workLabel = (item: ServiceWorkspace) => item.repository.text + ' / ' + item.workspace.text;
const ref = (service: ServiceEntry) => ({ id: service.id, revision: service.revision });

// A choice can remain visible while another page of the directory is open.
function Picker<S extends z.ZodType>({
  label,
  method,
  schema,
  params = {},
  idOf,
  describe,
  selection,
  choose,
  empty,
}: {
  label: string;
  method: string;
  schema: S;
  params?: object;
  idOf: (item: z.output<S>) => string;
  describe: (item: z.output<S>) => string;
  selection: z.output<S> | null;
  choose: (next: z.output<S> | null) => void;
  empty: string;
}) {
  const [query, setQuery] = useState('');
  const choices = useRows(method, { ...params, q: query.trim() }, schema);
  const selected = selection === null ? '' : idOf(selection);
  const options =
    selection !== null && !choices.items.some((v) => idOf(v) === selected)
      ? [selection, ...choices.items]
      : choices.items;
  return (
    <div className="flex min-w-0 flex-col gap-2">
      <Field label={'Filter ' + label.toLowerCase() + 's'} htmlFor="service-choice-filter">
        <input
          id="service-choice-filter"
          type="search"
          className={INPUT}
          value={query}
          maxLength={420}
          autoComplete="off"
          onChange={(event) => setQuery(event.target.value)}
        />
      </Field>
      <Field label={label} htmlFor="service-choice">
        <select
          id="service-choice"
          className={INPUT + ' min-w-0 max-w-full'}
          value={selected}
          required
          onChange={(event) => choose(options.find((v) => idOf(v) === event.target.value) ?? null)}
        >
          <option value="">Choose a {label.toLowerCase()}</option>
          {options.map((item) => (
            <option value={idOf(item)} key={idOf(item)}>
              {describe(item)}
            </option>
          ))}
        </select>
      </Field>
      {selection !== null ? <p className="text-xs text-muted">{describe(selection)}</p> : null}
      {choices.state}
      {!choices.busy && choices.empty ? (
        <p role="status" className={hint}>
          {query ? 'No matches. Try a shorter filter.' : empty}
        </p>
      ) : null}
      {choices.pager}
    </div>
  );
}

export function ServiceEditor({
  task,
  cancel,
  created,
  saved,
}: {
  task: ServiceTask;
  cancel: () => void;
  created: (workspace: ServiceWorkspace) => void;
  saved: (result: ServiceSaved) => void;
}) {
  const { api } = useApp();
  const service = 'service' in task ? task.service : null;
  const workspace = 'workspace' in task ? task.workspace : null;
  const [target, setTarget] = useState<ServiceEntry | null>(service);
  const [space, setSpace] = useState<ServiceWorkspace | null>(workspace ?? null);
  const [owner, setOwner] = useState<ServiceOwner | null>(
    service?.owner_active ? service.owner : null
  );
  const [name, setName] = useState(
    service?.name.text ?? ('suggestedName' in task ? (task.suggestedName ?? '') : '')
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [denied, setDenied] = useState(false);
  const exit = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (denied) exit.current?.focus();
  }, [denied]);
  const { kind } = task;
  const edit = kind === 'register' || kind === 'edit' || kind === 'restore';
  const title = titles[kind];
  const complete = edit ? !!owner && !!name.trim() : !!target && (kind === 'archive' || !!space);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!complete || busy) return;
    const fields = new FormData(event.currentTarget);
    const cleanName = name.trim().replace(/\s+/gu, ' ');
    const input =
      edit && owner
        ? {
            ...(service ? ref(service) : {}),
            name: cleanName,
            owner_account_id: owner.id,
            criticality: fields.get('criticality'),
            sensitivity: fields.get('sensitivity'),
            ...(kind === 'register' && space ? { initial_workspace: scope(space) } : {}),
          }
        : kind === 'archive'
          ? ref(task.service)
          : target && space
            ? { ...ref(target), ...scope(space), action: kind === 'remove' ? 'remove' : 'add' }
            : null;
    if (!input) return;
    setBusy(true);
    setError('');
    try {
      const result = await api.call(
        'services.' + (edit || kind === 'archive' ? kind : 'membership'),
        input,
        serviceReference
      );
      saved({
        id: result.id,
        name: edit ? cleanName : (target?.name.text ?? ''),
        message: success[kind],
        archived: kind === 'archive',
      });
    } catch (failure) {
      const code = errorCodeOf(failure);
      if (code === 'forbidden') {
        setDenied(true);
        return;
      }
      setError(
        code === 'invalid_input' && edit
          ? 'Use a unique service name and an active owner. Archived names stay reserved.'
          : code === 'conflict'
            ? 'The service or assignment changed. Cancel, refresh and check the current owner before trying again.'
            : errorSentence(code)
      );
    } finally {
      setBusy(false);
    }
  }
  if (denied) {
    // Retire the directory picker and the stale form together. A concurrent
    // directory failure must not leave a second alert or a retry action.
    return (
      <Dialog title={title} open onClose={cancel}>
        <p role="alert" className="text-sm text-danger">
          You can't change services with your current access. Reload the page to check your
          permissions.
        </p>
        <div className={bar + ' justify-end'}>
          <Button onClick={cancel}>Cancel</Button>
          <Button ref={exit} variant="primary" onClick={() => window.location.reload()}>
            Reload page
          </Button>
        </div>
      </Dialog>
    );
  }
  return (
    <Dialog
      title={title}
      open
      onClose={() => {
        if (!busy) cancel();
      }}
    >
      <form
        className={column + ' ph-no-capture [overflow-wrap:anywhere]'}
        onSubmit={(event) => void submit(event)}
      >
        {service && !edit ? <p className="font-semibold">{service.name.text}</p> : null}
        {workspace ? <p className="font-mono text-sm">{workLabel(workspace)}</p> : null}
        {kind === 'restore' ? (
          <p className={hint}>
            Confirm an active owner. Previously released workspaces stay unassigned or with their
            new service.
          </p>
        ) : null}
        {edit ? (
          <fieldset className={column} disabled={busy}>
            <Field label="Service name" htmlFor="service-name">
              <input
                className={INPUT}
                id="service-name"
                required
                autoComplete="off"
                maxLength={80}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
            {service && !service.owner_active ? (
              <p className="text-sm text-danger">
                The current owner is inactive. Choose a new owner.
              </p>
            ) : null}
            <Picker
              label="Service owner"
              method="services.owners"
              schema={serviceOwner}
              idOf={(v) => v.id}
              describe={(v) => v.name.text + ' / ' + capital(v.role) + ' / ' + shortId(v.id)}
              selection={owner}
              choose={setOwner}
              empty="No active owners are available."
            />
            <div className="grid min-w-0 gap-3 sm:grid-cols-2">
              <Field label="Business criticality" htmlFor="service-impact">
                <select
                  className={INPUT}
                  id="service-impact"
                  name="criticality"
                  defaultValue={service?.criticality ?? 'unassessed'}
                >
                  {SERVICE_CRITICALITY.map((v) => (
                    <option key={v} value={v}>
                      {capital(v)}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Data sensitivity" htmlFor="service-sensitivity">
                <select
                  className={INPUT}
                  id="service-sensitivity"
                  name="sensitivity"
                  defaultValue={service?.sensitivity ?? 'unassessed'}
                >
                  {SERVICE_SENSITIVITY.map((v) => (
                    <option key={v} value={v}>
                      {capital(v)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <p className={hint}>
              These labels describe the service. They leave finding owners, severities and deadlines
              unchanged.
            </p>
          </fieldset>
        ) : null}
        {kind === 'archive' ? (
          <p className={hint}>
            This releases every workspace for reassignment. Reports and findings stay available. You
            can restore the service later.
          </p>
        ) : null}
        {kind === 'remove' ? (
          <p className={hint}>
            This workspace becomes available for reassignment. Its reports and findings stay
            available.
          </p>
        ) : null}
        {kind === 'add' ? (
          <fieldset disabled={busy} className={column}>
            <Picker
              label="Workspace"
              method="services.workspaces"
              schema={serviceWorkspace}
              idOf={(v) => v.report_id}
              describe={workLabel}
              selection={space}
              choose={setSpace}
              empty="No unassigned workspaces. Import a CI report or remove an existing assignment first."
            />
          </fieldset>
        ) : null}
        {kind === 'assign' ? (
          <fieldset disabled={busy} className={column}>
            <Picker
              label="Service"
              method="services.list"
              params={{ filter: 'assignable' }}
              schema={serviceEntry}
              idOf={(v) => v.id}
              describe={(v) => v.name.text + ' / ' + v.owner.name.text}
              selection={target}
              choose={setTarget}
              empty="No services with active owners. Register one to continue."
            />
            <Button className="self-start" onClick={() => created(task.workspace)}>
              Register a new service
            </Button>
          </fieldset>
        ) : null}
        {error ? (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        ) : null}
        <div className={bar + ' justify-end'}>
          <Button disabled={busy} onClick={cancel}>
            Cancel
          </Button>
          <Button
            type="submit"
            busy={busy}
            busyLabel="Saving..."
            disabled={!complete}
            variant={kind === 'remove' || kind === 'archive' ? 'danger' : 'primary'}
          >
            {kind === 'edit' ? 'Save changes' : title}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
