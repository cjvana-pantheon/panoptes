import { type FormEvent, type ReactNode, useState } from 'react';
import { z } from 'zod';
import { SEVERITIES, label } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { navigate } from '../navigation.js';
import { Button, Dialog, Link, Mark, Text, useApp } from '../ui.js';
import {
  Days,
  ErrorLine,
  Select,
  TextArea,
  ack,
  actionLink,
  bar,
  card,
  check,
  column,
  field,
  form,
  hint,
  outside,
  rows,
  useAction,
  useRows,
} from './workflow-ui.js';

const levels = ['critical', 'high', 'medium', 'low'] as const;
const policy = z.object({
  critical: z.int(),
  high: z.int(),
  medium: z.int(),
  low: z.int(),
  revision: z.guid(),
  require_review: z.boolean(),
  clock_policy: z
    .object({
      critical_at_risk_after_hours: z.number().optional(),
      escalate_at_pct: z.int().optional(),
      work_queue_week_window_days: z.int().optional(),
      at_risk_vs_due_soon_note: z.string().optional(),
    })
    .optional(),
});

export function Deadlines(): ReactNode {
  const { api, account } = useApp();
  const read = useLoad(() => api.call('workflow.due_get', {}, policy), 'deadlines');
  const save = useAction();
  const values = read.data;
  const editable = account.role === 'admin';
  function submit(e: FormEvent<HTMLFormElement>): void {
    const data = form(e);
    if (!values) return;
    const days = Object.fromEntries(levels.map((level) => [level, Number(field(data, level))]));
    const request = {
      revision: values.revision,
      ...days,
      require_review: data.has('require_review'),
    };
    save.run(async () => {
      await api.call('workflow.due_set', request, policy);
      read.reload();
      return 'Deadline policy saved.';
    });
  }
  return (
    <section className={card}>
      <h2 className="font-semibold">Resolution deadlines</h2>
      <p className={hint + ' max-w-prose'}>
        Count from the first report or the day a case opened. Changes affect active tickets. Rules
        can override these defaults. Informational tickets have no default deadline.
      </p>
      {values?.clock_policy?.at_risk_vs_due_soon_note ? (
        <p className="max-w-prose rounded-[var(--radius-control)] border border-line bg-page px-3 py-2 text-xs leading-5 text-muted">
          {values.clock_policy.at_risk_vs_due_soon_note}
        </p>
      ) : null}
      {read.loading ? (
        <p role="status" className={hint}>
          Loading...
        </p>
      ) : null}
      <ErrorLine error={read.error} retry={read.reload} />
      {values ? (
        <form
          className={column}
          key={values.revision}
          onSubmit={submit}
          onChange={() => {
            save.reset();
          }}
        >
          <fieldset className={column} disabled={!editable || read.loading || save.busy}>
            <div className="work-days">
              {levels.map((level) => (
                <Days
                  key={level}
                  title={label(level) + ' days'}
                  name={level}
                  initial={values[level]}
                  max={3650}
                  required
                />
              ))}
            </div>
            <p className={hint}>Enter 1 to 3,650 days for each severity.</p>
            <div className="border-t border-line pt-3">
              <label className={check}>
                <input
                  type="checkbox"
                  name="require_review"
                  defaultChecked={values.require_review}
                />
                Require a different administrator to approve a request
              </label>
              <p className={hint}>
                Enabling this option requires two active administrators. Every exception needs a
                signed-in administrator to record a decision.
              </p>
            </div>
          </fieldset>
          {editable ? (
            <div className={bar}>
              <Button
                type="submit"
                variant="primary"
                busy={save.busy}
                busyLabel="Saving..."
                disabled={read.loading}
              >
                Save policy
              </Button>
              {save.error ? (
                <Button
                  disabled={read.loading}
                  onClick={() => {
                    save.reset();
                    read.reload();
                  }}
                >
                  Reload policy
                </Button>
              ) : null}
            </div>
          ) : (
            <p className={hint}>Administrators manage this policy.</p>
          )}
        </form>
      ) : null}
      {save.error === 'invalid_input' ? (
        <p className="text-sm text-danger" role="alert">
          This policy is not valid. Check each deadline and make sure two administrators are active
          before requiring a different reviewer.
        </p>
      ) : (
        save.feedback
      )}
    </section>
  );
}

const states = ['pending', 'approved', 'declined', 'expired', 'superseded'] as const;
const request = z.object({
  id: z.guid(),
  finding_id: z.guid(),
  state: z.enum(states),
  title: outside,
  severity: z.enum(SEVERITIES),
  requester: outside,
  rule_id: z.guid().nullable(),
  reviewer: outside.nullable(),
  requested_at: z.string(),
  reason: outside,
  days: z.int(),
  decision_by: z.string(),
  can_approve: z.boolean(),
  can_decline: z.boolean(),
  review_note: outside.nullable(),
  expires_at: z.string().nullable(),
  decided_at: z.string().nullable(),
});
type Decision = { item: z.output<typeof request>; decision: 'approve' | 'decline' };

export function Exceptions({ findingId }: { findingId: string | null }): ReactNode {
  const { api, account } = useApp();
  const [state, setState] = useState('');
  const [chosen, setChosen] = useState<Decision | null>(null);
  const [problem, setProblem] = useState('');
  const save = useAction({ focusSuccess: true });
  const page = useRows(
    'workflow.exceptions_list',
    { ...(state ? { state } : {}), ...(findingId ? { finding_id: findingId } : {}) },
    request
  );
  function choose(value: Decision | null): void {
    if (save.busy) return;
    setChosen(value);
    setProblem('');
    save.reset();
  }
  function submit(e: FormEvent<HTMLFormElement>): void {
    const note = field(form(e), 'note');
    if (!chosen) return;
    if (!note) {
      setProblem('Enter a decision note.');
      e.currentTarget.querySelector('textarea')?.focus();
      return;
    }
    save.run(async () => {
      await api.call(
        'workflow.exceptions_decide',
        { id: chosen.item.id, decision: chosen.decision, note },
        ack
      );
      setChosen(null);
      page.reload();
      return chosen.decision === 'approve' ? 'Exception approved.' : 'Exception declined.';
    });
  }
  return (
    <>
      <div className="work-request-heading">
        <div className="max-w-prose">
          <h2 className="mb-1 font-semibold">
            {account.role === 'admin' ? 'Team requests' : 'Your requests'}
          </h2>
          <p className={hint}>
            Request up to 90 days from a noncritical finding. A pending request leaves the ticket
            active and lapses after seven days.
          </p>
        </div>
        <div className={bar + ' items-end'}>
          <Select
            title="Decision"
            name="state"
            first="Any decision"
            choices={states}
            value={state}
            set={(v) => {
              setState(v);
              page.reset();
              save.reset();
            }}
          />
          <Button disabled={page.busy} onClick={page.reload}>
            Refresh
          </Button>
        </div>
      </div>
      {findingId ? (
        <Button
          className="self-start"
          onClick={() => navigate('/work', { state: { view: 'exceptions' } })}
        >
          Show all requests
        </Button>
      ) : null}
      {!chosen ? save.feedback : null}
      {page.state ??
        (page.empty ? (
          <p className={card + ' text-sm text-muted'}>No matching requests.</p>
        ) : (
          <ul
            ref={page.pageStart}
            className={rows + ' work-list work-requests'}
            aria-label="Exception requests"
          >
            {page.items.map((item) => (
              <li key={item.id} className="work-request">
                <div className="work-request-title">
                  <div className={bar}>
                    <Mark value={item.severity} />
                    <Link className={actionLink} to={`/findings/${item.finding_id}`}>
                      <Text value={item.title} />
                    </Link>
                    <code className="text-muted" title={item.finding_id}>
                      ID {shortId(item.finding_id)}
                    </code>
                  </div>
                  <span
                    className="status-tag"
                    data-tone={item.state === 'pending' ? 'warn' : undefined}
                  >
                    {label(item.state)}
                  </span>
                </div>
                <div className="work-request-copy">
                  <p className={hint}>
                    {item.rule_id ? 'Rule ' : ''}
                    <Text value={item.requester} /> requested {item.days}{' '}
                    {item.days === 1 ? 'day' : 'days'} on {formatTime(item.requested_at)}
                  </p>
                  <p className="whitespace-pre-wrap">
                    <Text value={item.reason} />
                  </p>
                  {item.state === 'pending' ? (
                    <p className={hint}>Review by {formatTime(item.decision_by)}</p>
                  ) : null}
                  {item.reviewer ? (
                    <p className={hint}>
                      Reviewed by <Text value={item.reviewer} /> on {formatTime(item.decided_at)}
                    </p>
                  ) : null}
                  {item.review_note ? (
                    <p className="whitespace-pre-wrap">
                      <Text value={item.review_note} />
                    </p>
                  ) : null}
                  {item.expires_at ? (
                    <p className={hint}>Approved through {formatTime(item.expires_at)}</p>
                  ) : null}
                </div>
                {item.can_decline ? (
                  <div className={bar + ' work-review'}>
                    {item.can_approve ? (
                      <Button onClick={() => choose({ item, decision: 'approve' })}>Approve</Button>
                    ) : (
                      <span className={hint}>
                        A different administrator must approve this request.
                      </span>
                    )}
                    <Button onClick={() => choose({ item, decision: 'decline' })}>Decline</Button>
                  </div>
                ) : null}
              </li>
            ))}
          </ul>
        ))}
      {page.pager}
      <Dialog
        open={!!chosen}
        title={chosen?.decision === 'approve' ? 'Approve exception' : 'Decline exception'}
        onClose={() => choose(null)}
      >
        {chosen ? (
          <form
            onSubmit={submit}
            className={column + ' ph-no-capture text-sm [overflow-wrap:anywhere]'}
            onChange={() => {
              setProblem('');
              save.reset();
            }}
          >
            <p className="font-medium">
              <Text value={chosen.item.title} />
            </p>
            <p>
              {chosen.decision === 'approve'
                ? `This finding will leave the queue for up to ${chosen.item.days} ${chosen.item.days === 1 ? 'day' : 'days'}.`
                : 'The finding will stay active.'}
            </p>
            <fieldset disabled={save.busy}>
              <TextArea problem={problem} name="note" title="Decision note" />
            </fieldset>
            {save.feedback}
            <div className={bar + ' justify-end'}>
              <Button onClick={() => choose(null)} disabled={save.busy}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" busy={save.busy} busyLabel="Saving...">
                Confirm {chosen.decision === 'approve' ? 'approval' : 'decline'}
              </Button>
            </div>
          </form>
        ) : null}
      </Dialog>
    </>
  );
}
