import { type FormEvent, type ReactNode, useEffect, useState } from 'react';
import { z } from 'zod';
import { caseListItemSchema, errorCodeOf, pageOf } from '../api.js';
import { label } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { navigate, useHistoryState } from '../navigation.js';
import {
  Button,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Pager,
  ScreenHeader,
  Text,
  useApp,
} from '../ui.js';

const outside = z.object({ untrusted: z.literal(true), text: z.string() });
const catalog = z.object({
  sources: z.array(z.string()),
  outcomes: z.array(z.string()),
  actions: z.array(
    z.object({
      action: z.string(),
      title: z.string(),
      guidance: z.string(),
      target_kind: z.string(),
    })
  ),
  proposal_minutes: z.number(),
  approval_minutes: z.number(),
});
const item = z.object({
  id: z.guid(),
  source: z.string(),
  state: z.string(),
  action: z.string(),
  target_kind: z.string(),
  target_id: z.string(),
  reason: outside,
  proposer: outside.nullable(),
  proposed_by_id: z.guid(),
  case_id: z.guid().nullable(),
  alert_id: z.guid().nullable(),
  created_at: z.string(),
  review_until: z.string(),
  valid: z.boolean(),
  digest: z.string(),
  approved_by_account_id: z.guid().nullable(),
  approved_at: z.string().nullable(),
  rejected_by_account_id: z.guid().nullable(),
  finished_at: z.string().nullable(),
  outcome_note: outside.nullable(),
});
const receipt = z.object({ id: z.guid(), state: z.string(), created: z.boolean().optional() });
type Item = z.infer<typeof item>;
type Catalog = z.infer<typeof catalog>;
type Mutation = 'propose' | 'approve' | 'reject' | 'record';
type Editor = {
  menu: Catalog;
  submitting: Mutation | null;
  save: (operation: Mutation, body: Record<string, unknown>) => void;
  cancel: () => void;
  error: ReactNode;
};

const status = (state: string) =>
  state === 'proposed'
    ? 'Awaiting approval'
    : state === 'approved'
      ? 'Awaiting outcome'
      : label(state);
const linkStyle = 'text-sm font-medium text-accent hover:underline';
const pending = (entry: Item) => entry.state === 'proposed' || entry.state === 'approved';

function historyCase(encoded: string) {
  try {
    const parsed = z.object({ caseId: z.guid() }).safeParse(JSON.parse(encoded));
    return parsed.success ? parsed.data.caseId : null;
  } catch {
    return null;
  }
}

export function ResponseScreen({
  responseId = null,
}: { responseId?: string | null } = {}): ReactNode {
  const history = useHistoryState();
  const caseId = responseId ? null : historyCase(history);
  return <Queue id={responseId} caseId={caseId} key={responseId ?? caseId ?? 'queue'} />;
}

function Queue({ id, caseId }: { id: string | null; caseId: string | null }): ReactNode {
  const { api, analytics, account } = useApp();
  const [filter, setFilter] = useState('');
  const [pages, setPages] = useState<(string | null)[]>([null]);
  const [active, setActive] = useState<Item | 'new' | null>(
    caseId && account.role === 'admin' ? 'new' : null
  );
  const [submitting, setSubmitting] = useState<Mutation | null>(null);
  const [failure, setFailure] = useState<{ operation: Mutation; code: string } | null>(null);
  const [message, setMessage] = useState<{ text: string; existing?: string } | null>(null);
  const menu = useLoad(() => api.call('response.catalog', {}, catalog), 'handoff-options');
  const cursor = pages.at(-1);
  const args = {
    ...(filter ? { state: filter } : {}),
    ...(cursor ? { cursor } : {}),
    ...(id ? { id } : {}),
    ...(caseId ? { case_id: caseId } : {}),
    limit: 25,
  };
  const rows = useLoad(() => api.call('response.list', args, pageOf(item)), JSON.stringify(args));
  const loading = menu.loading || rows.loading;
  const ready = menu.data;
  const items = rows.data?.items ?? [];
  const next = rows.data?.next_cursor;
  const admin = account.role === 'admin';

  function open(target: Item | 'new' | null) {
    if (submitting) return;
    setActive(target);
    setFailure(null);
    setMessage(null);
  }
  function refresh() {
    menu.reload();
    rows.reload();
  }
  async function save(operation: Mutation, body: Record<string, unknown>) {
    if (!admin || submitting) return;
    setSubmitting(operation);
    setFailure(null);
    try {
      const result = await api.call('response.' + operation, body, receipt);
      const text = {
        propose: 'Proposal saved. An administrator must review it before any work begins.',
        approve: 'Approved for one manual task. Record what you observe before it expires.',
        reject: 'Proposal rejected. No work was authorized.',
        record: 'Outcome recorded.',
      }[operation];
      if (operation === 'propose' && caseId && body.case_id !== caseId) {
        navigate('/response/' + result.id, { replace: true });
        return;
      }
      setMessage(
        result.created === false
          ? { text: 'This task already has an open proposal.', existing: result.id }
          : { text }
      );
      setActive(null);
      setFilter('');
      setPages([null]);
      refresh();
    } catch (error) {
      setFailure({ operation, code: errorCodeOf(error) });
    } finally {
      setSubmitting(null);
    }
  }

  const error = failure ? (
    <ErrorNotice
      surface="form"
      code={failure.code}
      capability={'response.' + failure.operation}
      analytics={analytics}
    />
  ) : null;
  function actionFor(row: Item) {
    if (!admin || !row.valid || Date.parse(row.review_until) <= Date.now()) return 'Details';
    if (row.state === 'proposed') return 'Review';
    if (row.state === 'approved' && row.approved_by_account_id === account.id)
      return 'Record outcome';
    return 'Details';
  }
  const title =
    active === 'new'
      ? 'New proposal'
      : active && actionFor(active) === 'Review'
        ? 'Review proposal'
        : active && actionFor(active) === 'Record outcome'
          ? 'Record outcome'
          : 'Response details';
  const editor = ready
    ? {
        menu: ready,
        submitting,
        cancel: () => open(null),
        save: (op: Mutation, b: Record<string, unknown>) => void save(op, b),
        error,
      }
    : null;
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <ScreenHeader title="Response">
        <Button
          busy={loading}
          busyLabel="Refreshing..."
          onClick={() => {
            setMessage(null);
            refresh();
          }}
        >
          Refresh
        </Button>
        {!id && admin ? (
          <Button variant="primary" disabled={!ready || loading} onClick={() => open('new')}>
            New proposal
          </Button>
        ) : null}
      </ScreenHeader>
      <p className="max-w-[76ch] text-sm text-muted">
        {admin
          ? 'Each proposal covers one manual task. The approving operator performs it outside the desk and records the outcome here.'
          : 'You can inspect the handoffs. Only signed-in administrators can propose work, decide or record an outcome.'}
      </p>
      {id ? (
        <Link to="/response" className={linkStyle}>
          All responses
        </Link>
      ) : null}
      {caseId ? (
        <div className="flex flex-wrap items-center gap-3">
          <Link to={'/cases/' + caseId} className={linkStyle}>
            Case {caseId.slice(0, 8)}
          </Link>
          <Button onClick={() => navigate('/response', { state: {} })}>All responses</Button>
        </div>
      ) : null}
      <div className="flex flex-wrap items-end justify-between gap-3">
        {id ? (
          <h2 className="text-sm font-semibold">Response {id.slice(0, 8)}</h2>
        ) : (
          <Field htmlFor="handoff-status" label="Response status">
            <select
              id="handoff-status"
              className={INPUT}
              value={filter}
              onChange={(e) => {
                setFilter(e.target.value);
                setPages([null]);
                setMessage(null);
              }}
            >
              <option value="">All statuses</option>
              {['proposed', 'approved', 'rejected', 'expired', ...(ready?.outcomes ?? [])].map(
                (value) => (
                  <option key={value} value={value}>
                    {status(value)}
                  </option>
                )
              )}
            </select>
          </Field>
        )}
        {message ? (
          <p role="status" className="max-w-[55ch] text-sm text-success">
            {message.text}{' '}
            {message.existing ? (
              <Link to={'/response/' + message.existing} className={linkStyle}>
                View existing
              </Link>
            ) : null}
          </p>
        ) : ready && admin ? (
          <p className="text-xs text-muted">
            {ready.proposal_minutes / 60} hours to review / {ready.approval_minutes} minutes to
            record
          </p>
        ) : null}
      </div>
      {menu.error || rows.error ? (
        <ErrorNotice
          surface="page"
          capability={menu.error ? 'response.catalog' : 'response.list'}
          code={menu.error ?? rows.error ?? 'internal'}
          analytics={analytics}
        />
      ) : loading ? (
        <p role="status" className="py-3 text-sm text-muted">
          Loading responses...
        </p>
      ) : !items.length ? (
        <p className="rounded-[var(--radius-control)] border border-line bg-surface p-5 text-sm text-muted">
          {id
            ? 'No response was found for this ID.'
            : filter
              ? 'No responses have this status.'
              : caseId
                ? 'No proposals are linked to this case.'
                : 'No responses have been proposed.'}
        </p>
      ) : (
        <ul
          aria-label="Responses"
          className="divide-y divide-line rounded-[var(--radius-control)] border border-line bg-surface"
        >
          {items.map((row) => {
            const task = ready?.actions.find((a) => a.action === row.action);
            return (
              <li
                key={row.id}
                className="grid min-w-0 grid-cols-[minmax(0,1fr)_auto] items-center gap-3 p-4 text-sm [overflow-wrap:anywhere] lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)_minmax(11rem,auto)_9rem]"
              >
                <div>
                  <p className="font-semibold">{task?.title ?? label(row.action)}</p>
                  <p className="text-xs text-muted">{row.source}</p>
                </div>
                <div className="ph-no-capture col-span-2 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-xs lg:col-span-1">
                  <span className="text-muted">{label(row.target_kind)}</span>
                  <span className="font-mono">{row.target_id}</span>
                  {row.case_id ? (
                    <Link to={'/cases/' + row.case_id} className={linkStyle}>
                      Case {row.case_id.slice(0, 8)}
                    </Link>
                  ) : null}
                </div>
                <div className="col-span-2 text-xs lg:col-span-1">
                  <p
                    className={
                      ['failed', 'refused'].includes(row.state)
                        ? 'font-semibold text-danger'
                        : 'font-semibold'
                    }
                  >
                    {status(row.state)}
                  </p>
                  <p className="text-muted">
                    {pending(row)
                      ? 'Expires ' + formatTime(row.review_until)
                      : formatTime(row.finished_at ?? row.review_until)}
                  </p>
                </div>
                <Button
                  className="col-start-2 row-start-1 justify-self-end lg:col-start-4"
                  onClick={() => open(row)}
                >
                  {actionFor(row)}
                  <span className="sr-only"> {row.id.slice(0, 8)}</span>
                </Button>
              </li>
            );
          })}
        </ul>
      )}
      <Pager
        busy={loading}
        canPrevious={pages.length > 1}
        canNext={!!next}
        onNext={() => {
          if (next) setPages([...pages, next]);
        }}
        onPrevious={() => setPages(pages.slice(0, -1))}
      />
      <Dialog title={title} open={active !== null && editor !== null} onClose={() => open(null)}>
        {editor && active === 'new' ? (
          <Proposal {...editor} initialCase={caseId ?? ''} />
        ) : editor && active && active !== 'new' ? (
          <Decision {...editor} row={active} />
        ) : null}
      </Dialog>
    </div>
  );
}

function Proposal({
  menu,
  save,
  cancel,
  submitting,
  error,
  initialCase,
}: Editor & { initialCase: string }) {
  const { api } = useApp();
  const [source, setSource] = useState('');
  const [action, setAction] = useState('');
  const [target, setTarget] = useState('');
  const [reason, setReason] = useState('');
  const [caseId, setCaseId] = useState(initialCase);
  const casesLoad = useLoad(
    () => api.call('cases.search', { limit: 50 }, pageOf(caseListItemSchema)),
    'proposal-cases'
  );
  const caseItems = casesLoad.data?.items ?? [];
  const task = menu.actions.find((a) => a.action === action);
  const id = target.trim();
  const validTarget = /^[A-Za-z0-9._:/@+#~=-]{1,300}$/.test(id) && !id.includes('://');
  const validCase = !caseId.trim() || z.guid().safeParse(caseId.trim()).success;
  const enabled = !!source && !!task && validTarget && validCase && !!reason.trim();
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (enabled)
      save('propose', {
        source,
        action,
        target_id: id,
        reason: reason.trim(),
        ...(caseId.trim() ? { case_id: caseId.trim() } : {}),
      });
  }
  return (
    <form onSubmit={submit} className="ph-no-capture">
      <fieldset className="flex min-w-0 flex-col gap-3" disabled={!!submitting}>
        <Field
          htmlFor="handoff-source"
          label="Source"
          hint="A manual queue. The desk never contacts this environment."
        >
          <select
            id="handoff-source"
            className={INPUT}
            value={source}
            onChange={(e) => setSource(e.target.value)}
            required
          >
            <option value="">Choose a source</option>
            {menu.sources.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </select>
        </Field>
        <Field htmlFor="handoff-action" label="Action">
          <select
            id="handoff-action"
            className={INPUT}
            value={action}
            onChange={(e) => {
              setAction(e.target.value);
              setTarget('');
            }}
            required
          >
            <option value="">Choose a task</option>
            {menu.actions.map((entry) => (
              <option key={entry.action} value={entry.action}>
                {entry.title}
              </option>
            ))}
          </select>
        </Field>
        {task ? <p className="text-xs text-muted">{task.guidance}</p> : null}
        <Field
          htmlFor="handoff-target"
          label="Target ID"
          hint={
            'Enter the ' +
            (task?.target_kind ?? 'record') +
            ' identifier only. Omit links and secrets.'
          }
        >
          <input
            id="handoff-target"
            className={INPUT}
            autoComplete="off"
            value={target}
            maxLength={300}
            onChange={(e) => setTarget(e.target.value)}
            required
            aria-invalid={!!target && !validTarget}
          />
          {target && !validTarget ? (
            <p className="text-xs text-danger">Use one identifier without spaces or links.</p>
          ) : null}
        </Field>
        <Field
          htmlFor="handoff-case"
          label="Case (optional)"
          hint="Link this proposal to an open or recent investigation case."
        >
          <select
            id="handoff-case"
            className={INPUT + ' ph-no-capture'}
            value={caseId}
            onChange={(e) => setCaseId(e.target.value)}
            aria-invalid={!validCase}
          >
            <option value="">No linked case</option>
            {initialCase && !caseItems.some((c) => c.id === initialCase) ? (
              <option value={initialCase}>Case {shortId(initialCase)}</option>
            ) : null}
            {caseItems.map((c) => (
              <option key={c.id} value={c.id}>
                [{label(c.severity)}] {c.title.text.trim() || 'Untitled case'} ({shortId(c.id)})
              </option>
            ))}
          </select>
        </Field>
        <Field
          htmlFor="handoff-reason"
          label="Reason"
          hint="The audit trail stores this text. Leave out private content."
        >
          <textarea
            id="handoff-reason"
            className={INPUT + ' min-h-20 py-2'}
            maxLength={2000}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            required
          />
        </Field>
        {error}
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={cancel}>Cancel</Button>
          <Button
            type="submit"
            disabled={!enabled}
            variant="primary"
            busy={!!submitting}
            busyLabel="Saving..."
          >
            Save proposal
          </Button>
        </div>
      </fieldset>
    </form>
  );
}

function Decision({ menu, row, save, cancel, submitting, error }: Editor & { row: Item }) {
  const { account } = useApp();
  const [confirmation, setConfirmation] = useState('');
  const [outcome, setOutcome] = useState('');
  const [note, setNote] = useState('');
  const deadline = Date.parse(row.review_until);
  const [expired, setExpired] = useState(() => deadline <= Date.now());
  useEffect(() => {
    if (!pending(row)) return;
    const timer = setTimeout(() => setExpired(true), Math.max(0, deadline - Date.now()));
    return () => clearTimeout(timer);
  }, [deadline, row]);
  const task = menu.actions.find((op) => op.action === row.action);
  const enabled = account.role === 'admin' && row.valid && !expired;
  const review = enabled && row.state === 'proposed';
  const record = enabled && row.state === 'approved' && row.approved_by_account_id === account.id;
  const production = row.source === 'manual-production';
  const decision = { id: row.id, digest: row.digest };
  return (
    <div className="ph-no-capture flex min-w-0 flex-col gap-4 text-sm [overflow-wrap:anywhere]">
      <div>
        <p className="font-semibold">{task?.title ?? label(row.action)}</p>
        <p className="mt-1 text-muted">{task?.guidance}</p>
      </div>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-2 rounded-[var(--radius-control)] border border-line bg-sunken p-3 text-xs">
        <dt className="text-muted">Source</dt>
        <dd className="font-semibold">
          {production ? 'Production' : 'Staging'} / {row.source}
        </dd>
        <dt className="text-muted">Target</dt>
        <dd>
          {label(row.target_kind)} <span className="font-mono">{row.target_id}</span>
        </dd>
        <dt className="text-muted">Proposed by</dt>
        <dd>{row.proposer ? <Text value={row.proposer} /> : row.proposed_by_id}</dd>
        <dt className="text-muted">Proposed</dt>
        <dd>{formatTime(row.created_at)}</dd>
        <dt className="text-muted">Status</dt>
        <dd>{pending(row) && expired ? 'Expired' : status(row.state)}</dd>
        {row.case_id ? (
          <>
            <dt className="text-muted">Case</dt>
            <dd>
              <Link to={'/cases/' + row.case_id} className={linkStyle}>
                {row.case_id}
              </Link>
            </dd>
          </>
        ) : null}
        {row.alert_id ? (
          <>
            <dt className="text-muted">Alert</dt>
            <dd>{row.alert_id}</dd>
          </>
        ) : null}
        {pending(row) ? (
          <>
            <dt className="text-muted">Expires</dt>
            <dd>{formatTime(row.review_until)}</dd>
          </>
        ) : null}
        {row.approved_at ? (
          <>
            <dt className="text-muted">Approved</dt>
            <dd>
              {formatTime(row.approved_at)} by {row.approved_by_account_id}
            </dd>
          </>
        ) : null}
        {row.rejected_by_account_id ? (
          <>
            <dt className="text-muted">Rejected by</dt>
            <dd>{row.rejected_by_account_id}</dd>
          </>
        ) : null}
        {row.finished_at ? (
          <>
            <dt className="text-muted">Closed</dt>
            <dd>{formatTime(row.finished_at)}</dd>
          </>
        ) : null}
        <dt className="text-muted">Response ID</dt>
        <dd className="font-mono">{row.id}</dd>
      </dl>
      <div>
        <p className="text-xs font-semibold text-muted">Reason</p>
        <p className="mt-1 whitespace-pre-wrap">
          <Text value={row.reason} />
        </p>
      </div>
      {row.outcome_note ? (
        <div>
          <p className="text-xs font-semibold text-muted">Operator evidence</p>
          <p className="mt-1 whitespace-pre-wrap">
            <Text value={row.outcome_note} />
          </p>
        </div>
      ) : null}
      {pending(row) && (!row.valid || expired) ? (
        <p role="status" className="text-danger">
          This response is no longer actionable. Close and refresh the list.
        </p>
      ) : null}
      {review ? (
        <p className="text-muted">
          You are approving one manual task. You will have {menu.approval_minutes} minutes to
          complete it and record the outcome.
        </p>
      ) : null}
      {review && production ? (
        <Field label={'Type ' + row.source + ' to approve'} htmlFor="handoff-confirm">
          <input
            id="handoff-confirm"
            className={INPUT}
            value={confirmation}
            onChange={(e) => setConfirmation(e.target.value)}
            autoComplete="off"
            disabled={!!submitting}
          />
        </Field>
      ) : null}
      {row.state === 'approved' && !record && !expired ? (
        <p className="text-muted">Only the approving administrator can record the outcome.</p>
      ) : null}
      {record ? (
        <>
          <Field label="Outcome" htmlFor="handoff-outcome">
            <select
              id="handoff-outcome"
              className={INPUT}
              disabled={!!submitting}
              value={outcome}
              onChange={(e) => setOutcome(e.target.value)}
            >
              <option value="">Choose the observed outcome</option>
              {menu.outcomes.map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </select>
          </Field>
          <Field
            label="Operator evidence"
            htmlFor="handoff-evidence"
            hint="Describe what you verified. Omit secrets and private content."
          >
            <textarea
              id="handoff-evidence"
              disabled={!!submitting}
              className={INPUT + ' min-h-20 py-2'}
              value={note}
              maxLength={2000}
              onChange={(e) => setNote(e.target.value)}
            />
          </Field>
        </>
      ) : null}
      {error}
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={cancel} disabled={!!submitting}>
          {review || record ? 'Cancel' : 'Close'}
        </Button>
        {review ? (
          <>
            <Button
              disabled={!!submitting}
              busy={submitting === 'reject'}
              busyLabel="Rejecting..."
              onClick={() => save('reject', decision)}
            >
              Reject
            </Button>
            <Button
              variant={production ? 'danger' : 'primary'}
              disabled={!!submitting || (production && confirmation !== row.source)}
              busy={submitting === 'approve'}
              busyLabel="Approving..."
              onClick={() =>
                save('approve', { ...decision, ...(production ? { confirmation } : {}) })
              }
            >
              Approve once
            </Button>
          </>
        ) : null}
        {record ? (
          <Button
            variant="primary"
            disabled={!!submitting || !outcome || !note.trim()}
            busy={submitting === 'record'}
            busyLabel="Recording..."
            onClick={() => save('record', { ...decision, outcome, note: note.trim() })}
          >
            Record outcome
          </Button>
        ) : null}
      </div>
    </div>
  );
}
