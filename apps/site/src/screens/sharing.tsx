import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import {
  TICKET_PROVIDERS,
  TICKET_STATES,
  ticketKey,
  type TicketProvider,
  type TicketState,
} from '@panoptes/core/sharing';
import { z } from 'zod';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, Field, INPUT, Text, useApp } from '../ui.js';
import {
  ErrorLine,
  ack,
  bar,
  column,
  field,
  form,
  hint,
  outside,
  rows,
  useAction,
  useRows,
} from './workflow-ui.js';

const ticket = z.object({
  id: z.guid(),
  link_id: z.guid(),
  provider: z.enum(TICKET_PROVIDERS),
  reference: outside,
  state: z.enum(TICKET_STATES),
  action: z.enum(['linked', 'updated', 'removed']),
  operator: outside,
  at: z.string(),
});
type Ticket = z.output<typeof ticket>;
const preview = z.object({
  revision: z.string(),
  limit: z.int(),
  links: z.array(ticket),
  draft: z.object({ markdown: outside, json: outside }).nullable(),
});
const names = { github: 'GitHub', jira: 'Jira', linear: 'Linear' };
const examples = { github: 'owner/project#123', jira: 'TEAM-123', linear: 'APP-123' };
const formats = { markdown: 'Markdown', json: 'JSON' };
type Format = keyof typeof formats;
type Tab = 'draft' | 'links' | 'history';
type Edit = { action: 'linked' } | { action: 'updated' | 'removed'; item: Ticket };

function download(id: string, format: Format, body: string) {
  const markdown = format === 'markdown';
  const file = new Blob([body], {
    type: markdown ? 'text/markdown;charset=utf-8' : 'application/json',
  });
  const url = URL.createObjectURL(file);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = 'issue-' + id.slice(0, 8) + (markdown ? '.md' : '.json');
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 30000);
}

export function Sharing({ id }: { id: string }): ReactNode {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button onClick={() => setOpen(true)}>Developer handoff</Button>
      <Dialog title="Developer handoff" open={open} onClose={() => setOpen(false)}>
        {open ? <Handoff id={id} close={() => setOpen(false)} /> : null}
      </Dialog>
    </>
  );
}

function Handoff({ id, close }: { id: string; close: () => void }): ReactNode {
  const { api } = useApp();
  const info = useLoad(() => api.call('sharing.preview', { finding_id: id }, preview), id);
  const [tab, setTab] = useState<Tab>('draft');
  const [format, setFormat] = useState<Format>('markdown');
  const [edit, setEdit] = useState<Edit | null>(null);
  const [problem, setProblem] = useState('');
  const write = useAction();
  const active = useRef(false);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  const data = info.data;
  const draft = data?.draft;
  const selected = tab === 'draft' && !draft ? 'links' : tab;
  const stale = write.error === 'conflict' || write.error === 'forbidden';
  function clear(): void {
    write.reset();
    setProblem('');
    setEdit(null);
  }
  function refresh(): void {
    clear();
    info.reload();
  }
  function prepare(method: 'copy' | 'file'): void {
    if (!data || !draft) return;
    setProblem('');
    write.run(async () => {
      const { content } = await api.call(
        'sharing.prepare',
        { finding_id: id, revision: data.revision, format, method },
        z.object({ content: outside })
      );
      if (!active.current) return;
      if (content.text !== draft[format].text) {
        setProblem('The draft changed. Refresh before continuing.');
        return;
      }
      if (method === 'copy') {
        try {
          await navigator.clipboard.writeText(content.text);
          return 'Copied ' + formats[format] + '.';
        } catch {
          setProblem('Clipboard access is unavailable. Save the issue file instead.');
          return;
        }
      }
      download(id, format, content.text);
      return formats[format] + ' file prepared.';
    });
  }
  function record(change: object, message: string): void {
    if (!data || !draft) return;
    write.run(async () => {
      await api.call('sharing.record', { finding_id: id, revision: data.revision, change }, ack);
      setEdit(null);
      info.reload();
      return message;
    });
  }
  function nav(view: Tab, title: string) {
    return (
      <Button
        aria-pressed={selected === view}
        disabled={write.busy}
        variant={selected === view ? 'primary' : 'secondary'}
        onClick={() => {
          clear();
          setTab(view);
        }}
      >
        {title}
      </Button>
    );
  }
  return (
    <div className={column + ' ph-no-capture text-sm [overflow-wrap:anywhere]'}>
      {info.loading ? (
        <p role="status" className={hint}>
          Loading handoff...
        </p>
      ) : null}
      <ErrorLine error={info.error} retry={refresh} />
      {stale ? (
        <p className={hint} role="alert">
          {write.error === 'forbidden'
            ? 'Your access changed. Refresh to check the current permissions.'
            : 'The finding or its linked tickets changed. Refresh and review them before continuing.'}
        </p>
      ) : null}
      {data && !info.loading && !stale ? (
        <div className={column}>
          {!draft ? (
            <p className={hint}>
              Only the current assignee or an administrator can prepare an issue or edit links.
            </p>
          ) : null}
          <div className={bar}>
            {draft ? nav('draft', 'Issue draft') : null}
            {nav('links', 'Tickets (' + data.links.length + ')')}
            {nav('history', 'History')}
          </div>
          {selected === 'draft' && draft ? (
            <div className={column}>
              <p className={hint}>
                Check the details before sharing. This local draft excludes comments, evidence and
                the original title. Nothing is sent to a tracker.
              </p>
              <Field label="Issue format" htmlFor="handoff-format">
                <select
                  id="handoff-format"
                  className={INPUT}
                  value={format}
                  disabled={write.busy}
                  onChange={(e) => {
                    clear();
                    setFormat(e.target.value === 'json' ? 'json' : 'markdown');
                  }}
                >
                  <option value="markdown">Markdown</option>
                  <option value="json">JSON</option>
                </select>
              </Field>
              <pre
                aria-label="Issue preview"
                tabIndex={0}
                className="max-h-64 overflow-y-auto rounded-lg border border-line bg-sunken p-3 text-xs leading-5 whitespace-pre-wrap"
              >
                <Text value={draft[format]} />
              </pre>
              <div className={bar}>
                <Button variant="primary" disabled={write.busy} onClick={() => prepare('copy')}>
                  Copy {formats[format]}
                </Button>
                <Button disabled={write.busy} onClick={() => prepare('file')}>
                  Save issue file
                </Button>
              </div>
              <p className={hint}>Keep downloaded files and clipboard contents private.</p>
            </div>
          ) : null}
          {selected === 'links' ? (
            <div className={column}>
              <p className={hint}>
                Track existing tickets here. These changes stay in this desk and leave the finding
                and external tickets unchanged.
              </p>
              {edit && draft ? (
                <EditTicket
                  links={data.links}
                  edit={edit}
                  cancel={clear}
                  busy={write.busy}
                  onSave={record}
                />
              ) : (
                <>
                  {data.links.length ? (
                    <ul className={rows}>
                      {data.links.map((item) => (
                        <li key={item.id} className={column + ' gap-2 p-3'}>
                          <Reference item={item} />
                          <span className={hint}>
                            Last updated by <Text value={item.operator} /> on {formatTime(item.at)}
                          </span>
                          {draft ? (
                            <div className={bar}>
                              <Button
                                onClick={() => {
                                  clear();
                                  setEdit({ action: 'updated', item });
                                }}
                              >
                                Edit status
                              </Button>
                              <Button
                                variant="quiet"
                                onClick={() => {
                                  clear();
                                  setEdit({ action: 'removed', item });
                                }}
                              >
                                Remove link
                              </Button>
                            </div>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className={hint}>No linked tickets.</p>
                  )}
                  {draft ? (
                    data.links.length >= data.limit ? (
                      <p className={hint}>
                        Remove a link before adding another. A finding can track {data.limit} active
                        tickets.
                      </p>
                    ) : (
                      <Button
                        className="self-start"
                        variant="primary"
                        onClick={() => {
                          clear();
                          setEdit({ action: 'linked' });
                        }}
                      >
                        Link existing ticket
                      </Button>
                    )
                  ) : null}
                </>
              )}
            </div>
          ) : null}
          {selected === 'history' ? <History id={id} /> : null}
        </div>
      ) : null}
      {write.busy ? (
        <p role="status" className={hint}>
          Checking the latest record...
        </p>
      ) : null}
      {problem ? (
        <p role="alert" className="text-danger">
          {problem}
        </p>
      ) : null}
      {!stale ? write.feedback : null}
      <div className={bar + ' justify-between border-t border-line pt-3'}>
        <Button variant="quiet" disabled={write.busy || info.loading} onClick={refresh}>
          Refresh handoff
        </Button>
        <Button disabled={write.busy} onClick={close}>
          Close
        </Button>
      </div>
    </div>
  );
}

function Reference({ item }: { item: Ticket }): ReactNode {
  return (
    <div className={bar + ' justify-between'}>
      <strong className="font-semibold">
        {names[item.provider]} <Text value={item.reference} />
      </strong>
      <span>{label(item.state)}</span>
    </div>
  );
}

function EditTicket({
  links,
  edit,
  busy,
  cancel,
  onSave,
}: {
  links: Ticket[];
  edit: Edit;
  busy: boolean;
  cancel: () => void;
  onSave: (change: object, message: string) => void;
}): ReactNode {
  const [provider, setProvider] = useState<TicketProvider>('github');
  const [problem, setProblem] = useState('');
  const original = edit.action === 'linked' ? null : edit.item;
  const [state, setState] = useState<TicketState>(original?.state ?? 'open');
  const remove = edit.action === 'removed';
  function submit(e: FormEvent<HTMLFormElement>): void {
    const data = form(e);
    const action = edit.action;
    if (action === 'linked') {
      const reference = ticketKey(provider, field(data, 'reference'));
      if (!reference) {
        setProblem('Enter a ticket key like ' + examples[provider] + '.');
        return;
      }
      if (links.some((item) => item.provider === provider && item.reference.text === reference)) {
        setProblem('This ticket is already linked to the finding.');
        return;
      }
      onSave({ action, provider, reference, state }, 'Ticket linked.');
    } else if (edit.action === 'removed') {
      onSave(
        { action, link_id: edit.item.link_id },
        'Link removed. The ticket remains in the history.'
      );
    } else {
      onSave({ action, link_id: edit.item.link_id, state }, 'Ticket status updated.');
    }
  }
  return (
    <form onSubmit={submit} onChange={() => setProblem('')} className={column}>
      <fieldset className={column} disabled={busy}>
        {original ? (
          <Reference item={original} />
        ) : (
          <>
            <Field htmlFor="ticket-provider" label="Tracker">
              <select
                id="ticket-provider"
                value={provider}
                onChange={(e) => setProvider(z.enum(TICKET_PROVIDERS).parse(e.target.value))}
                className={INPUT}
              >
                {TICKET_PROVIDERS.map((p) => (
                  <option key={p} value={p}>
                    {names[p]}
                  </option>
                ))}
              </select>
            </Field>
            <Field
              htmlFor="ticket-key"
              label="Ticket key"
              hint={'Use a key like ' + examples[provider] + '. Links are not accepted.'}
            >
              <input
                key={provider}
                id="ticket-key"
                name="reference"
                className={INPUT}
                placeholder={examples[provider]}
                required
                maxLength={153}
                autoComplete="off"
              />
            </Field>
          </>
        )}
        {remove ? (
          <p>Remove this local link? The history will still include the ticket key.</p>
        ) : (
          <Field htmlFor="ticket-state" label="Ticket status">
            <select
              className={INPUT}
              value={state}
              id="ticket-state"
              onChange={(e) => setState(z.enum(TICKET_STATES).parse(e.target.value))}
            >
              {TICKET_STATES.map((s) => (
                <option key={s} value={s}>
                  {label(s)}
                </option>
              ))}
            </select>
          </Field>
        )}
      </fieldset>
      {problem ? (
        <p role="alert" className="text-danger">
          {problem}
        </p>
      ) : null}
      <div className={bar}>
        <Button
          type="submit"
          variant={remove ? 'danger' : 'primary'}
          disabled={busy || (!remove && original?.state === state)}
        >
          {remove ? 'Confirm removal' : original ? 'Save ticket status' : 'Link ticket'}
        </Button>
        <Button disabled={busy} onClick={cancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function History({ id }: { id: string }): ReactNode {
  const history = useRows('sharing.history', { finding_id: id }, ticket);
  return (
    <>
      {history.state ??
        (history.empty ? (
          <p className={hint}>No ticket changes yet.</p>
        ) : (
          <ol className={rows}>
            {history.items.map((item) => (
              <li key={item.id} className="space-y-1 p-3">
                <Reference item={item} />
                <p className={hint}>
                  {label(item.action)} by <Text value={item.operator} /> on {formatTime(item.at)}
                </p>
              </li>
            ))}
          </ol>
        ))}
      {history.pager}
    </>
  );
}
