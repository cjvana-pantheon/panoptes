import {
  CONTROL_DRILL_OUTCOMES,
  CONTROL_EVIDENCE_KINDS,
  REFERENCE_PATTERN,
  type ControlDrillOutcome,
  type ControlEvidenceKind,
  controlChange,
  controlOwners,
  controlRegister,
  controlSaved,
} from '@panoptes/core/controls';
import { type FormEvent, useState } from 'react';
import { z } from 'zod';
import { pageOf, errorCodeOf } from '../api.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, ErrorNotice, Field, INPUT, Pager, Text, useApp } from '../ui.js';

export const registerView = controlRegister(z.iso.datetime());
type Register = z.output<typeof registerView>;
export type Control = Register['controls'][number];
type Evidence = Control['evidence'][number];
export type Action = (
  | { kind: 'history' | 'assign' | 'submit' }
  | { kind: 'correct' | 'review' | 'expire'; item: Evidence }
) & { row: Control };
const history = pageOf(controlChange(z.iso.datetime()));
const bar = 'flex flex-wrap items-center gap-2';
const day = 86_400_000;
function date(instant: string, delta = 0) {
  return new Date(Date.parse(instant) + delta * day).toISOString().slice(0, 10);
}
export const actions = {
  assign: 'Changed owner',
  submit: 'Added evidence',
  correct: 'Corrected evidence',
  approve: 'Approved evidence',
  return: 'Requested changes',
  expire: 'Expired evidence',
} as const;

export const evidenceKindLabels: Record<ControlEvidenceKind, string> = {
  document: 'Document',
  check: 'Automated check',
  drill: 'Operational drill',
  policy: 'Policy',
  ticket: 'Ticket',
};

export const drillOutcomeLabels: Record<ControlDrillOutcome, string> = {
  passed: 'Passed',
  issues_found: 'Issues found',
  scheduled: 'Scheduled',
};

function History({
  framework,
  serviceId,
  row,
  close,
}: {
  framework: string;
  serviceId: string | null;
  row: Control;
  close: () => void;
}) {
  const { api, analytics } = useApp();
  const [trail, setTrail] = useState<string[]>([]);
  const cursor = trail.at(-1);
  const key = `${cursor ?? ''}|${serviceId ?? ''}`;
  const read = useLoad(
    async () => ({
      key,
      page: await api.call(
        'controls.history',
        {
          framework,
          control_id: row.id,
          ...(serviceId ? { service_id: serviceId } : {}),
          cursor,
          limit: 5,
        },
        history
      ),
    }),
    key
  );
  const page = read.data?.key === key && !read.loading ? read.data.page : null;
  const next = page?.next_cursor;
  return (
    <>
      <p className="text-sm text-muted">
        {row.id} &middot; {row.title}
      </p>
      {read.error ? (
        <div className={bar}>
          <ErrorNotice
            code={read.error}
            surface="page"
            capability="controls.history"
            analytics={analytics}
          />
          <Button onClick={read.reload}>Retry</Button>
        </div>
      ) : !page ? (
        <p role="status" className="text-sm text-muted">
          Loading history...
        </p>
      ) : page.items.length ? (
        <ol className="ph-no-capture divide-y divide-line text-sm [overflow-wrap:anywhere]">
          {page.items.map((r) => (
            <li key={r.revision} className="space-y-1 py-3 first:pt-0">
              <p className="font-semibold">
                {actions[r.action]} &middot; Revision {r.revision}
              </p>
              <p className="text-xs text-muted">
                <bdi>
                  <Text value={r.actor} />
                </bdi>{' '}
                &middot; {formatTime(r.at)}
              </p>
              {r.action === 'assign' ? (
                <p>
                  {r.owner ? (
                    <>
                      Assigned to{' '}
                      <bdi>
                        <Text value={r.owner} />
                      </bdi>
                    </>
                  ) : (
                    'Unassigned'
                  )}
                </p>
              ) : (
                <>
                  <p className="font-medium">
                    <bdi>
                      <Text value={r.reference} />
                    </bdi>
                  </p>
                  <p>
                    <bdi>
                      <Text value={r.summary} />
                    </bdi>
                  </p>
                  {r.review_note ? (
                    <p>
                      Review note &middot;{' '}
                      <bdi>
                        <Text value={r.review_note} />
                      </bdi>
                    </p>
                  ) : null}
                  <p className="text-xs text-muted">
                    {r.evidence_kind ? `${evidenceKindLabels[r.evidence_kind]} | ` : ''}
                    {r.drill_outcome ? `Outcome: ${drillOutcomeLabels[r.drill_outcome]} | ` : ''}
                    Expiry {formatTime(r.expires_at)}
                    {r.reviewed_at ? ` | Reviewed ${formatTime(r.reviewed_at)}` : ''}
                    {r.next_due_at ? ` | Next due ${formatTime(r.next_due_at)}` : ''}
                  </p>
                </>
              )}
            </li>
          ))}
        </ol>
      ) : (
        <p className="text-sm text-muted">No changes recorded yet.</p>
      )}
      <div className={bar + ' justify-between'}>
        <Button onClick={close}>Close</Button>
        <Pager
          canPrevious={trail.length > 0}
          canNext={!!next}
          onPrevious={() => setTrail(trail.slice(0, -1))}
          onNext={() => {
            if (next) setTrail([...trail, next]);
          }}
          busy={read.loading}
        />
      </div>
    </>
  );
}

function Owner({
  row,
  select,
  busy,
  selected,
}: {
  row: Control;
  select: (id: string) => void;
  busy: boolean;
  selected: string;
}) {
  const { api, analytics } = useApp();
  const [search, setSearch] = useState('');
  const results = useLoad(
    async () => ({ search, data: await api.call('controls.owners', { search }, controlOwners) }),
    search
  );
  const options = results.data?.search === search && !results.loading ? results.data.data : null;
  return (
    <>
      <Field label="Find a team member" htmlFor="owner-search">
        <input
          id="owner-search"
          type="search"
          className={INPUT}
          autoComplete="off"
          value={search}
          placeholder="Search active accounts"
          maxLength={120}
          disabled={busy}
          onChange={(e) => {
            setSearch(e.target.value);
            select('');
          }}
        />
      </Field>
      {results.error ? (
        <div className={bar}>
          <ErrorNotice
            code={results.error}
            surface="form"
            capability="controls.owners"
            analytics={analytics}
          />
          <Button onClick={results.reload}>Retry</Button>
        </div>
      ) : !options ? (
        <p role="status" className="text-sm text-muted">
          Loading accounts...
        </p>
      ) : (
        <>
          <Field label="Control owner" htmlFor="control-owner">
            <select
              id="control-owner"
              className={INPUT}
              value={selected}
              required
              disabled={busy}
              onChange={(e) => select(e.target.value)}
            >
              <option value="">Choose an owner</option>
              {row.owner ? <option value="none">Unassigned</option> : null}
              {options.items.map((person) => (
                <option key={person.id} value={person.id} disabled={person.id === row.owner_id}>
                  {person.name.text}
                  {options.items.filter((o) => o.name.text === person.name.text).length > 1
                    ? ' (' + shortId(person.id) + ')'
                    : ''}
                  {row.owner_id === person.id ? ' (current)' : ''}
                </option>
              ))}
            </select>
          </Field>
          {options.more ? (
            <p className="text-xs text-muted">Showing 25 matches. Narrow your search for more.</p>
          ) : null}
          {!options.items.length ? (
            <p className="text-sm text-muted" role="status">
              No active accounts match.
            </p>
          ) : null}
        </>
      )}
    </>
  );
}

function Editor({
  action,
  framework,
  serviceId,
  now,
  close,
  complete,
}: {
  action: Action;
  framework: string;
  serviceId: string | null;
  now: string;
  close: () => void;
  complete: (message: string) => void;
}) {
  const { api, analytics } = useApp();
  const { row, kind } = action;
  const item = 'item' in action ? action.item : null;
  const [owner, setOwner] = useState('');
  const [reference, setReference] = useState(item?.reference.text ?? '');
  const [note, setNote] = useState(kind === 'correct' ? (item?.summary.text ?? '') : '');
  const [until, setUntil] = useState(
    item && item.status !== 'expired' ? date(item.expires_at, -1) : date(now, 89)
  );
  const [evidenceKind, setEvidenceKind] = useState<ControlEvidenceKind>(
    item?.evidence_kind ?? 'document'
  );
  const [drillOutcome, setDrillOutcome] = useState<ControlDrillOutcome>(
    item?.drill_outcome ?? 'passed'
  );
  const [nextDue, setNextDue] = useState(item?.next_due_at ? date(item.next_due_at, -1) : '');
  const [decision, setDecision] = useState(item?.status === 'approved' ? 'return' : 'approve');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const adding = kind === 'submit' || kind === 'correct';
  const duplicate =
    adding &&
    row.evidence.some(
      (entry) =>
        entry.slot !== item?.slot &&
        entry.reference.text.toLowerCase() === reference.trim().toLowerCase()
    );
  const invalid = adding && !!reference && !REFERENCE_PATTERN.test(reference.trim());
  const unchanged =
    kind === 'correct' &&
    item?.reference.text === reference.trim() &&
    item.summary.text === note.trim() &&
    until === date(item.expires_at, -1) &&
    evidenceKind === item.evidence_kind &&
    (evidenceKind !== 'drill' || drillOutcome === item.drill_outcome) &&
    nextDue === (item.next_due_at ? date(item.next_due_at, -1) : '');
  const disabled =
    kind === 'assign'
      ? !owner
      : !note.trim() ||
        (adding && (!reference.trim() || invalid || duplicate || !until || unchanged));
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (disabled || busy) return;
    setError(null);
    setBusy(true);
    const operation = kind === 'review' ? decision : kind;
    const details =
      kind === 'assign'
        ? { owner_account_id: owner === 'none' ? null : owner }
        : adding
          ? {
              reference: reference.trim(),
              summary: note.trim(),
              valid_through: until,
              evidence_kind: evidenceKind,
              ...(evidenceKind === 'drill' ? { drill_outcome: drillOutcome } : {}),
              ...(nextDue ? { next_due_date: nextDue } : {}),
            }
          : { review_note: note.trim() };
    try {
      await api.call(
        'controls.update',
        {
          framework,
          control_id: row.id,
          ...(serviceId ? { service_id: serviceId } : {}),
          revision: row.revision,
          action: operation,
          ...(item ? { slot: item.slot } : {}),
          ...details,
        },
        controlSaved
      );
      complete(
        kind === 'assign'
          ? owner === 'none'
            ? 'Owner cleared.'
            : 'Owner assigned.'
          : adding
            ? 'Evidence saved for review.'
            : kind === 'expire'
              ? 'Evidence expired.'
              : decision === 'approve'
                ? 'Evidence approved.'
                : 'Changes requested.'
      );
    } catch (err) {
      setError(errorCodeOf(err));
      setBusy(false);
    }
  };
  const title =
    kind === 'assign'
      ? 'Set control owner'
      : kind === 'submit'
        ? 'Add evidence'
        : kind === 'correct'
          ? 'Correct evidence'
          : kind === 'expire'
            ? 'Expire evidence'
            : 'Review evidence';
  const save =
    kind === 'assign'
      ? 'Save owner'
      : kind === 'submit'
        ? 'Save evidence'
        : kind === 'correct'
          ? 'Save correction'
          : kind === 'expire'
            ? 'Expire now'
            : decision === 'approve'
              ? 'Approve evidence'
              : 'Request changes';
  return (
    <Dialog
      open
      title={title}
      onClose={() => {
        if (!busy) close();
      }}
    >
      <form className="ph-no-capture space-y-4" onSubmit={(e) => void submit(e)}>
        <p className="text-sm text-muted">
          {row.id} &middot; {row.title}
        </p>
        {kind === 'assign' ? (
          <Owner row={row} busy={busy} selected={owner} select={setOwner} />
        ) : (
          <>
            {adding ? (
              <>
                <Field
                  label="Evidence reference"
                  htmlFor="control-ref"
                  hint="Use a short internal reference, such as Review 14. No URLs or files."
                >
                  <input
                    id="control-ref"
                    className={INPUT}
                    autoComplete="off"
                    value={reference}
                    maxLength={96}
                    disabled={busy}
                    required
                    onChange={(e) => setReference(e.target.value)}
                  />
                </Field>
                {invalid || duplicate ? (
                  <p role="alert" className="text-sm text-danger">
                    {duplicate
                      ? 'This control already has that reference.'
                      : 'Start with a letter or number. Use letters, digits, spaces, periods, underscores, slashes, # or hyphens.'}
                  </p>
                ) : null}
                <Field
                  label="Valid through (UTC)"
                  htmlFor="control-valid"
                  hint="Choose today or one of the next 364 days."
                >
                  <input
                    type="date"
                    id="control-valid"
                    className={INPUT}
                    min={date(now)}
                    max={date(now, 364)}
                    required
                    value={until}
                    disabled={busy}
                    onChange={(e) => setUntil(e.target.value)}
                  />
                </Field>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Field label="Evidence kind" htmlFor="control-kind">
                    <select
                      id="control-kind"
                      className={INPUT}
                      value={evidenceKind}
                      disabled={busy}
                      onChange={(e) => setEvidenceKind(e.target.value as ControlEvidenceKind)}
                    >
                      {CONTROL_EVIDENCE_KINDS.map((k) => (
                        <option key={k} value={k}>
                          {evidenceKindLabels[k]}
                        </option>
                      ))}
                    </select>
                  </Field>
                  {evidenceKind === 'drill' ? (
                    <Field label="Drill outcome" htmlFor="control-drill-outcome">
                      <select
                        id="control-drill-outcome"
                        className={INPUT}
                        value={drillOutcome}
                        disabled={busy}
                        onChange={(e) => setDrillOutcome(e.target.value as ControlDrillOutcome)}
                      >
                        {CONTROL_DRILL_OUTCOMES.map((o) => (
                          <option key={o} value={o}>
                            {drillOutcomeLabels[o]}
                          </option>
                        ))}
                      </select>
                    </Field>
                  ) : (
                    <Field label="Next review due (UTC, optional)" htmlFor="control-next-due">
                      <input
                        type="date"
                        id="control-next-due"
                        className={INPUT}
                        min={date(now)}
                        value={nextDue}
                        disabled={busy}
                        onChange={(e) => setNextDue(e.target.value)}
                      />
                    </Field>
                  )}
                </div>
                {evidenceKind === 'drill' ? (
                  <Field label="Next drill due (UTC, optional)" htmlFor="control-next-due">
                    <input
                      type="date"
                      id="control-next-due"
                      className={INPUT}
                      min={date(now)}
                      value={nextDue}
                      disabled={busy}
                      onChange={(e) => setNextDue(e.target.value)}
                    />
                  </Field>
                ) : null}
              </>
            ) : item ? (
              <div className="space-y-1 rounded-lg bg-sunken p-3 text-sm [overflow-wrap:anywhere]">
                <p className="font-semibold">
                  <bdi>
                    <Text value={item.reference} />
                  </bdi>
                </p>
                <p>
                  <bdi>
                    <Text value={item.summary} />
                  </bdi>
                </p>
                <p className="text-xs text-muted">Valid through {date(item.expires_at, -1)} UTC</p>
              </div>
            ) : null}
            {kind === 'review' && item?.status === 'pending' ? (
              <Field label="Decision" htmlFor="control-decision">
                <select
                  id="control-decision"
                  className={INPUT}
                  value={decision}
                  disabled={busy}
                  onChange={(e) => setDecision(e.target.value)}
                >
                  <option value="approve">Approve</option>
                  <option value="return">Request changes</option>
                </select>
              </Field>
            ) : null}
            <Field
              label={adding ? 'What does this show?' : 'Review note'}
              htmlFor="control-note"
              hint="Up to 300 characters. Leave out personal details and secrets."
            >
              <textarea
                id="control-note"
                className={INPUT + ' py-2'}
                maxLength={300}
                disabled={busy}
                required
                rows={3}
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
            </Field>
            {kind === 'correct' ? (
              <p className="text-sm text-muted">
                Saving a correction starts a new review. The prior revision stays in history.
              </p>
            ) : null}
            {kind === 'expire' ? (
              <p className="text-sm text-muted">
                This reference will expire immediately. Its history stays available.
              </p>
            ) : null}
          </>
        )}
        {error ? (
          <ErrorNotice
            code={error}
            surface="form"
            capability="controls.update"
            analytics={analytics}
          />
        ) : null}
        <div className={bar + ' justify-end'}>
          <Button disabled={busy} onClick={close}>
            Cancel
          </Button>
          {error === 'conflict' || error === 'forbidden' ? (
            <Button onClick={() => complete('')}>Reload control</Button>
          ) : (
            <Button
              type="submit"
              variant={kind === 'expire' ? 'danger' : 'primary'}
              disabled={disabled}
              busy={busy}
              busyLabel="Saving..."
            >
              {save}
            </Button>
          )}
        </div>
      </form>
    </Dialog>
  );
}

export function ControlDialog({
  action,
  data,
  close,
  complete,
}: {
  action: Action;
  data: Register;
  close: () => void;
  complete: (message: string) => void;
}) {
  const serviceId = data.service_scope.service_id;
  if (action.kind === 'history')
    return (
      <Dialog open title="Control history" onClose={close}>
        <History framework={data.framework} serviceId={serviceId} row={action.row} close={close} />
      </Dialog>
    );
  return (
    <Editor
      action={action}
      framework={data.framework}
      serviceId={serviceId}
      now={data.as_of}
      close={close}
      complete={complete}
    />
  );
}
