import { useId, useRef, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf } from '../api.js';
import { ACTOR_KINDS, label } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { navigate } from '../navigation.js';
import {
  Button,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Pager,
  ScreenHeader,
  Text,
  useApp,
} from '../ui.js';

const card = 'min-w-0 rounded-[var(--radius-control)] border border-line bg-surface';
const link = 'text-accent underline-offset-2 hover:underline';
const book = z.object({
  key: z.string(),
  title: z.string(),
  version: z.number(),
  trigger: z.enum(['alert', 'manual']),
  detection_enabled: z.boolean().nullable(),
  steps: z.array(z.string()),
  tasks: z.array(z.string()),
});
const historySchema = z.object({
  items: z.array(
    book.pick({ key: true, title: true, version: true }).extend({
      id: z.guid(),
      case_id: z.guid(),
      created_at: z.string(),
      mode: z.string(),
      steps: z.array(z.object({ message: z.string(), outcome: z.enum(['done', 'skipped']) })),
      context: z.object({
        alerts: z.int(),
        events: z.int(),
        truncated: z.boolean(),
        sources: z.int(),
        identities: z.int(),
        known_identities: z.int(),
        admins: z.int(),
        projects: z.int(),
        organisations: z.int(),
        recent_events: z.int(),
        sign_ins: z.int(),
      }),
    })
  ),
  next_cursor: z.string().nullable(),
  case_status: z.enum(['open', 'closed']).nullable(),
  can_start: z.boolean(),
  tasks: z.array(
    z.object({
      id: z.guid(),
      revision: z.int(),
      done: z.boolean(),
      title: z.object({ untrusted: z.literal(true), text: z.string() }),
      updated_by_kind: z.enum(ACTOR_KINDS),
      updated_by_id: z.guid().nullable(),
      updated_at: z.string(),
    })
  ),
});
function useHistory(caseId?: string, status?: string) {
  const { api } = useApp();
  const [pages, setPages] = useState<string[]>([]);
  const cursor = pages.at(-1);
  const input = { limit: 5, ...(caseId ? { case_id: caseId } : {}), ...(cursor ? { cursor } : {}) };
  const state = useLoad(
    () => api.call('playbooks.runs', input, historySchema),
    JSON.stringify([status, input])
  );
  const next = state.data?.next_cursor;
  return {
    ...state,
    reset: () => {
      setPages([]);
      state.reload();
    },
    pager: (
      <Pager
        busy={state.loading}
        canPrevious={pages.length > 0}
        canNext={!!next}
        onPrevious={() => setPages((a) => a.slice(0, -1))}
        onNext={() => {
          if (next) setPages((a) => [...a, next]);
        }}
      />
    ),
  };
}
function History({
  state,
  caseView = false,
}: {
  state: ReturnType<typeof useHistory>;
  caseView?: boolean;
}) {
  const { analytics } = useApp();
  if (state.error)
    return (
      <ErrorNotice
        code={state.error}
        capability="playbooks.runs"
        surface="page"
        analytics={analytics}
      />
    );
  if (!state.data) return <p className="text-sm text-muted">Loading run history...</p>;
  if (!state.data.items.length)
    return (
      <p className="text-sm text-muted">
        No playbook has run{caseView ? ' on this case' : ''} yet.
      </p>
    );
  return (
    <div className="min-w-0 space-y-2" aria-busy={state.loading}>
      <ol aria-label="Playbook run history" className={card + ' divide-y divide-line text-sm'}>
        {state.data.items.map((row) => {
          const c = row.context;
          return (
            <li key={row.id} className="space-y-1 p-3">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <span className="font-semibold">
                  {row.title} <span className="text-xs font-normal text-muted">v{row.version}</span>
                </span>
                {!caseView ? (
                  <Link to={'/cases/' + row.case_id} className={link}>
                    Case {shortId(row.case_id)}
                  </Link>
                ) : null}
              </div>
              <p className="text-xs text-muted">
                {label(row.mode)} &middot; {formatTime(row.created_at)}
              </p>
              <details>
                <summary className="cursor-pointer py-1 text-accent">
                  {row.steps.length} steps and context
                </summary>
                <ol className="ml-5 list-decimal space-y-1 py-2">
                  {row.steps.map((s, i) => (
                    <li key={i}>
                      {s.outcome === 'skipped' ? <strong>Skipped. </strong> : null}
                      {s.message}
                    </li>
                  ))}
                </ol>
                <div className="space-y-1 rounded-[var(--radius-control)] bg-sunken p-3 text-xs leading-relaxed text-muted">
                  <p className="font-semibold text-ink">At the time of the run</p>
                  <p>
                    Alerts {c.alerts} &middot; Events {c.events}
                    {c.truncated ? ' (partial)' : ''} &middot; Sources {c.sources}
                  </p>
                  <p>
                    Known identities {c.known_identities} of {c.identities} &middot; Team admins{' '}
                    {c.admins}
                  </p>
                  <p>
                    Organisations {c.organisations} &middot; Projects {c.projects}
                  </p>
                  <p>
                    Related activity in the prior 24 hours included {c.recent_events} recorded
                    events and {c.sign_ins} successful sign-ins.
                  </p>
                </div>
              </details>
            </li>
          );
        })}
      </ol>
      {state.pager}
    </div>
  );
}
const stepNames: Record<string, string> = {
  gather: 'Gather context',
  checklist: 'Add tasks',
  analysis: 'Check analysis queue',
  due: 'Set deadline',
  notify: 'Notify',
};
export function PlaybooksScreen() {
  const { api, analytics } = useApp();
  const library = useLoad(
    () => api.call('playbooks.list', {}, z.object({ items: z.array(book) })),
    'library'
  );
  const history = useHistory();
  const items = library.data?.items ?? [];
  const active = items.filter((b) => b.detection_enabled === true).length;
  return (
    <div className="flex min-w-0 flex-col gap-5">
      <ScreenHeader title="Playbooks">
        <Link className={link + ' mr-2 text-sm'} to="/cases">
          Open cases
        </Link>
        <Button
          onClick={() => {
            library.reload();
            history.reset();
          }}
          busy={library.loading || history.loading}
          busyLabel="Refreshing..."
        >
          Refresh
        </Button>
      </ScreenHeader>
      <p className="max-w-[75ch] text-sm text-muted">
        Matching alerts add a checklist to their case. You can also start a review on an open case.
        A person decides whether to propose a response.
      </p>
      <div className="grid min-w-0 grid-cols-1 items-start gap-5 xl:grid-cols-[minmax(0,3fr)_minmax(20rem,2fr)]">
        <section
          aria-labelledby="playbook-recent"
          className="min-w-0 space-y-3 xl:col-start-2 xl:row-start-1"
        >
          <h2 id="playbook-recent" className="text-sm font-semibold">
            Recent runs
          </h2>
          <History state={history} />
        </section>
        <section
          aria-labelledby="playbook-library"
          className="min-w-0 space-y-3 xl:col-start-1 xl:row-start-1"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 id="playbook-library" className="text-sm font-semibold">
              Library
            </h2>
            {library.data ? (
              <Link className={link + ' text-xs'} to="/detections">
                {active} of {items.filter((b) => b.trigger === 'alert').length} alert rules enabled
              </Link>
            ) : null}
          </div>
          {library.error ? (
            <ErrorNotice
              code={library.error}
              capability="playbooks.list"
              surface="page"
              analytics={analytics}
            />
          ) : !library.data ? (
            <p className="text-sm text-muted">Loading playbooks...</p>
          ) : (
            <ul className={card + ' divide-y divide-line text-sm'}>
              {[...items]
                .sort(
                  (a, b) =>
                    Number(b.trigger === 'manual') - Number(a.trigger === 'manual') ||
                    Number(b.detection_enabled) - Number(a.detection_enabled)
                )
                .map((b) => (
                  <li key={b.key} className="space-y-2 p-4">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <h3 className="font-semibold">
                        {b.title}{' '}
                        <span className="text-xs font-normal text-muted">v{b.version}</span>
                      </h3>
                      <span className="text-xs text-muted">
                        {b.trigger === 'manual'
                          ? 'Case or workflow'
                          : b.detection_enabled === null
                            ? 'Rule unavailable'
                            : b.detection_enabled
                              ? 'Automatic'
                              : 'Rule off'}
                      </span>
                    </div>
                    <ol className="ml-5 list-decimal space-y-1 marker:text-muted">
                      {b.tasks.map((t) => (
                        <li key={t}>{t}</li>
                      ))}
                    </ol>
                    <p className="text-xs text-muted">
                      {b.steps.map((s) => stepNames[s] ?? label(s)).join(' / ')}
                    </p>
                  </li>
                ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}

type Action = 'playbooks.run' | 'playbooks.task_add' | 'playbooks.task_update';
export function PlaybookPanel({
  caseId,
  status,
  onChange,
}: {
  caseId: string;
  status?: 'open' | 'closed';
  onChange?: () => void;
}) {
  const { api, analytics, account } = useApp();
  const history = useHistory(caseId, status);
  const id = useId();
  const input = useRef<HTMLInputElement>(null),
    heading = useRef<HTMLHeadingElement>(null);
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState<Action | null>(null);
  const [error, setError] = useState<{ code: string; capability: Action } | null>(null);
  const [notice, setNotice] = useState('');
  const tasks = history.data?.tasks ?? [];
  const duplicate = tasks.some((task) => task.title.text === draft.trim());
  const locked = status === 'closed' || history.data?.case_status === 'closed';
  const full = tasks.length >= 200;
  const ready = !busy && !history.loading && !locked;
  const valid = !!draft.trim() && !duplicate && !full;
  async function change(name: Action, fields: object, message: string) {
    if (!ready) return;
    setBusy(name);
    setError(null);
    setNotice('');
    try {
      await api.call(name, { case_id: caseId, ...fields }, z.object({ id: z.guid() }));
      if (name === 'playbooks.task_add') {
        setDraft('');
        input.current?.focus();
      }
      if (name === 'playbooks.run') {
        history.reset();
        heading.current?.focus();
      } else history.reload();
      onChange?.();
      setNotice(message);
    } catch (caught) {
      const code = errorCodeOf(caught);
      setError({ code, capability: name });
      if (code === 'conflict') {
        history.reload();
        onChange?.();
      }
    } finally {
      setBusy(null);
    }
  }
  return (
    <section className="flex min-w-0 flex-col gap-3" aria-labelledby="case-tasks">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="case-tasks" ref={heading} tabIndex={-1} className="text-sm font-semibold">
          Case tasks{' '}
          {tasks.length ? (
            <span className="font-normal text-muted">
              {tasks.filter((t) => t.done).length} of {tasks.length} complete
            </span>
          ) : null}
        </h2>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="quiet"
            disabled={!!busy}
            busy={history.loading}
            busyLabel="Refreshing..."
            onClick={() => {
              setError(null);
              setNotice('');
              history.reset();
              onChange?.();
            }}
          >
            Refresh tasks
          </Button>
          {history.data?.can_start && !locked ? (
            <Button
              disabled={!ready}
              busy={busy === 'playbooks.run'}
              busyLabel="Starting..."
              onClick={() =>
                void change('playbooks.run', { key: 'case_review' }, 'Case review started.')
              }
            >
              Start case review
            </Button>
          ) : null}
        </div>
      </div>
      {history.data ? (
        <div className={card + ' space-y-3 p-4 text-sm'}>
          {tasks.length === 0 ? (
            <p className="text-muted">
              {locked
                ? 'This case has no tasks.'
                : 'Start a review to add a checklist, or add your own task.'}
            </p>
          ) : (
            <ul className="ph-no-capture divide-y divide-line" aria-label="Case checklist">
              {tasks.map((t) => (
                <li key={t.id}>
                  <label className="flex min-h-10 min-w-0 cursor-pointer items-start gap-3 py-2">
                    <input
                      type="checkbox"
                      className="mt-0.5 size-4 shrink-0 accent-accent"
                      checked={t.done}
                      disabled={locked}
                      aria-disabled={!ready}
                      aria-labelledby={id + t.id}
                      onChange={() =>
                        void change(
                          'playbooks.task_update',
                          { id: t.id, revision: t.revision, done: !t.done },
                          t.done ? 'Task reopened.' : 'Task completed.'
                        )
                      }
                    />
                    <span className="min-w-0 [overflow-wrap:anywhere]">
                      <span id={id + t.id} className={t.done ? 'text-muted line-through' : ''}>
                        <Text value={t.title} />
                      </span>
                      {t.revision > 1 ? (
                        <span className="mt-1 block text-xs text-muted">
                          {t.done ? 'Completed' : 'Reopened'} by{' '}
                          {t.updated_by_kind === 'account' && t.updated_by_id === account.id
                            ? 'you'
                            : t.updated_by_kind}{' '}
                          &middot; {formatTime(t.updated_at)}
                        </span>
                      ) : null}
                    </span>
                  </label>
                </li>
              ))}
            </ul>
          )}
          {locked ? (
            <p className="text-xs text-muted">Reopen the case to change tasks.</p>
          ) : full ? (
            <p className="text-xs text-muted">This case holds the maximum of 200 tasks.</p>
          ) : (
            <form
              className="flex flex-wrap items-end gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (valid)
                  void change('playbooks.task_add', { title: draft.trim() }, 'Task added.');
              }}
            >
              <div className="min-w-0 flex-[1_1_18rem]">
                <Field label="New task" htmlFor={id + '-draft'}>
                  <input
                    ref={input}
                    type="text"
                    id={id + '-draft'}
                    className={INPUT + ' ph-no-capture'}
                    maxLength={240}
                    autoComplete="off"
                    value={draft}
                    readOnly={busy === 'playbooks.task_add'}
                    onChange={(e) => setDraft(e.target.value)}
                    aria-invalid={duplicate}
                    aria-describedby={duplicate ? id + '-duplicate' : undefined}
                  />
                </Field>
              </div>
              <Button
                type="submit"
                disabled={!valid || !ready}
                busy={busy === 'playbooks.task_add'}
                busyLabel="Adding..."
              >
                Add task
              </Button>
              {duplicate ? (
                <p role="alert" id={id + '-duplicate'} className="basis-full text-xs text-danger">
                  This task is already on the case.
                </p>
              ) : null}
            </form>
          )}
          {error ? (
            error.code === 'conflict' ? (
              <p role="alert" className="text-danger">
                The case changed. Check the latest tasks before trying again.
              </p>
            ) : (
              <ErrorNotice
                code={error.code}
                surface="form"
                capability={error.capability}
                analytics={analytics}
              />
            )
          ) : null}
          <p role="status" className="text-xs text-muted empty:hidden">
            {busy === 'playbooks.task_update' ? 'Updating task...' : notice}
          </p>
          {!locked && account.role === 'admin' ? (
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
              <p className="max-w-[58ch] text-xs text-muted">
                If a response is needed, open the form with this case attached. Nothing is submitted
                automatically.
              </p>
              <Button
                disabled={!ready}
                onClick={() => navigate('/response', { state: { caseId } })}
              >
                Prepare response
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}
      <h3 className="text-sm font-medium">Playbook activity</h3>
      <History state={history} caseView />
    </section>
  );
}
