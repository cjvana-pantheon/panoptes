import { DownloadSimple } from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useId, useRef, useState } from 'react';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { EXCEPTION_STATES, label } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { navigate } from '../navigation.js';
import { Button, Dialog, Field, INPUT, Link, Mark, Text, useApp } from '../ui.js';
import { KpiStrip, StatusPill, downloadTextFile } from './parity-ui.js';
import {
  activeOwnersSchema,
  canDirectAcceptRisk,
  exceptionDurationHint,
  exceptionStateTone,
  formatRiskRegisterCsv,
  formatRiskRegisterJson,
  maxExceptionDaysForSeverity,
  requiresCompensatingControls,
  riskExceptionEntrySchema,
  riskExceptionSummarySchema,
  validateRiskExceptionInput,
  type RiskExceptionEntry,
} from './risk-exceptions-model.js';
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
  active_administrators: z.int().optional(),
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
  const reviewHint = useId();
  const values = read.data;
  const editable = account.role === 'admin';
  const needsReviewer =
    values?.require_review === false &&
    values.active_administrators !== undefined &&
    values.active_administrators < 2;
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
                  disabled={needsReviewer}
                  aria-describedby={reviewHint}
                />
                Require a different administrator to approve a request
              </label>
              <p id={reviewHint} className={hint}>
                {needsReviewer
                  ? 'Unavailable until a second administrator is active. Add one in Team access. '
                  : 'Enabling this option requires two active administrators. '}
                It disables single-admin direct risk acceptance. Every risk exception requires a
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

type Decision = { item: RiskExceptionEntry; decision: 'approve' | 'decline' };
const registerPageSchema = pageOf(riskExceptionEntrySchema).extend({
  summary: riskExceptionSummarySchema,
});
const MAX_REGISTER_EXPORT_PAGES = 50;

export function Exceptions({ findingId }: { findingId: string | null }): ReactNode {
  const { api, account } = useApp();
  const [state, setState] = useState('');
  const [expiringDays, setExpiringDays] = useState('');
  const [chosen, setChosen] = useState<Decision | null>(null);
  const [revoking, setRevoking] = useState<RiskExceptionEntry | null>(null);
  const [renewing, setRenewing] = useState<RiskExceptionEntry | null>(null);
  const [renewApproveNow, setRenewApproveNow] = useState(false);
  const [problem, setProblem] = useState('');
  const [renewControlsProblem, setRenewControlsProblem] = useState('');
  const [renewDaysProblem, setRenewDaysProblem] = useState('');
  const save = useAction({ focusSuccess: true });
  const exportTask = useAction();
  const exportAbort = useRef<AbortController | null>(null);

  const policyRead = useLoad(() => api.call('workflow.due_get', {}, policy), 'exceptions-policy');
  const requireReview = policyRead.data?.require_review ?? false;
  const canDirectAccept = canDirectAcceptRisk({ role: account.role, requireReview });

  const ownersRead = useLoad(
    () => api.call('workflow.rules_list', {}, activeOwnersSchema),
    'exceptions-owners-' + account.id,
    { enabled: account.role === 'admin' && renewing !== null }
  );
  const ownerOptions = ownersRead.data?.owners ?? [];

  const queryParams = {
    ...(state ? { state } : {}),
    ...(expiringDays ? { expiring_within_days: Number(expiringDays) } : {}),
    ...(findingId ? { finding_id: findingId } : {}),
  };
  const page = useRows(
    'workflow.exceptions_list',
    queryParams,
    riskExceptionEntrySchema,
    undefined,
    {
      summary: riskExceptionSummarySchema,
    }
  );
  const summary = page.data?.summary;

  function chooseDecision(value: Decision | null): void {
    if (save.busy) return;
    setChosen(value);
    setProblem('');
    save.reset();
  }

  function chooseRevoke(value: RiskExceptionEntry | null): void {
    if (save.busy) return;
    setRevoking(value);
    setProblem('');
    save.reset();
  }

  function chooseRenew(value: RiskExceptionEntry | null): void {
    if (save.busy) return;
    setRenewing(value);
    setRenewApproveNow(canDirectAccept);
    setProblem('');
    setRenewControlsProblem('');
    setRenewDaysProblem('');
    save.reset();
  }

  function submitDecision(e: FormEvent<HTMLFormElement>): void {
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

  function submitRevoke(e: FormEvent<HTMLFormElement>): void {
    const note = field(form(e), 'note');
    if (!revoking) return;
    if (!note) {
      setProblem('Enter a revocation note.');
      e.currentTarget.querySelector('textarea')?.focus();
      return;
    }
    save.run(async () => {
      await api.call('workflow.exceptions_revoke', { id: revoking.id, note }, ack);
      setRevoking(null);
      page.reload();
      return 'Risk exception revoked. Finding returned to active queue.';
    });
  }

  function submitRenew(e: FormEvent<HTMLFormElement>): void {
    const node = e.currentTarget;
    const fields = form(e);
    if (!renewing) return;
    const checkResult = validateRiskExceptionInput({
      severity: renewing.severity,
      daysRaw: field(fields, 'days'),
      reasonRaw: field(fields, 'reason'),
      compensatingControlsRaw: field(fields, 'compensating_controls'),
    });
    if (!checkResult.ok) {
      if (checkResult.field === 'days') {
        setRenewDaysProblem(checkResult.message);
        node.querySelector<HTMLElement>('input[name="days"]')?.focus();
      } else if (checkResult.field === 'compensating_controls') {
        setRenewControlsProblem(checkResult.message);
        node.querySelector<HTMLElement>('textarea[name="compensating_controls"]')?.focus();
      } else {
        setProblem(checkResult.message);
        node.querySelector<HTMLElement>('textarea[name="reason"]')?.focus();
      }
      return;
    }
    const selectedRiskOwner = field(fields, 'risk_owner_account_id') || undefined;
    const immediate = canDirectAccept && renewApproveNow;
    save.run(async () => {
      await api.call(
        'workflow.exceptions_renew',
        {
          id: renewing.id,
          days: checkResult.days,
          reason: checkResult.reason,
          ...(checkResult.compensatingControls
            ? { compensating_controls: checkResult.compensatingControls }
            : {}),
          ...(selectedRiskOwner ? { risk_owner_account_id: selectedRiskOwner } : {}),
          ...(immediate ? { approve_immediately: true } : {}),
        },
        ack
      );
      setRenewing(null);
      page.reload();
      return immediate
        ? 'Risk exception renewed and approved.'
        : 'Risk exception renewal submitted for review.';
    });
  }

  function exportRegister(format: 'csv' | 'json'): void {
    exportAbort.current?.abort();
    const controller = new AbortController();
    exportAbort.current = controller;
    exportTask.run(async () => {
      const collected: RiskExceptionEntry[] = [];
      const seen = new Set<string>();
      let cursor: string | null = null;
      for (let i = 0; i < MAX_REGISTER_EXPORT_PAGES; i += 1) {
        const result: z.output<typeof registerPageSchema> = await api.call(
          'workflow.exceptions_list',
          { ...queryParams, limit: 200, ...(cursor ? { cursor } : {}) },
          registerPageSchema,
          controller.signal
        );
        if (controller.signal.aborted) return;
        for (const entry of result.items) {
          if (!seen.has(entry.id)) {
            seen.add(entry.id);
            collected.push(entry);
          }
        }
        cursor = result.next_cursor;
        if (!cursor) break;
      }
      if (controller.signal.aborted) return;
      const exportedAt = new Date().toISOString();
      if (format === 'csv') {
        downloadTextFile(
          'panoptes-risk-exceptions.csv',
          formatRiskRegisterCsv(collected),
          'text/csv'
        );
      } else {
        downloadTextFile(
          'panoptes-risk-exceptions.json',
          formatRiskRegisterJson(collected, queryParams, exportedAt),
          'application/json'
        );
      }
      return `Exported ${collected.length.toLocaleString()} risk ${collected.length === 1 ? 'exception' : 'exceptions'} (${format.toUpperCase()}).`;
    });
  }

  const anyDialogOpen = chosen !== null || revoking !== null || renewing !== null;

  return (
    <>
      <div className="work-request-heading">
        <div className="max-w-prose">
          <h2 className="mb-1 font-semibold">
            {account.role === 'admin' ? 'Risk exception register' : 'Your risk exceptions'}
          </h2>
          <p className={hint}>
            Formal bounded risk acceptances (1 to 30 days with required compensating controls for
            critical findings; 1 to 90 days otherwise). Approved exceptions automatically reopen on
            expiry or severity change and can be revoked early at any time.
          </p>
        </div>
        <div className={bar + ' items-end'}>
          <Select
            title="State"
            name="state"
            first="Any state"
            choices={EXCEPTION_STATES}
            value={state}
            set={(v) => {
              setState(v);
              if (v && v !== 'approved') setExpiringDays('');
              page.reset();
              save.reset();
            }}
          />
          <Field label="Expiry window" htmlFor="exceptions-expiring">
            <select
              id="exceptions-expiring"
              name="expiring_within_days"
              className={INPUT}
              value={expiringDays}
              onChange={(e) => {
                const next = e.target.value;
                setExpiringDays(next);
                if (next && state && state !== 'approved') setState('approved');
                page.reset();
                save.reset();
              }}
            >
              <option value="">Any expiry</option>
              <option value="7">Expiring &lt;= 7d</option>
              <option value="14">Expiring &lt;= 14d</option>
              <option value="30">Expiring &lt;= 30d</option>
            </select>
          </Field>
          <Button disabled={page.busy} onClick={page.reload}>
            Refresh
          </Button>
          <Button
            disabled={page.busy || exportTask.busy || page.empty}
            busy={exportTask.busy}
            busyLabel="Exporting..."
            onClick={() => exportRegister('csv')}
          >
            <DownloadSimple size={15} aria-hidden="true" /> Export CSV
          </Button>
          <Button
            disabled={page.busy || exportTask.busy || page.empty}
            onClick={() => exportRegister('json')}
          >
            <DownloadSimple size={15} aria-hidden="true" /> Export JSON
          </Button>
        </div>
      </div>
      {summary ? (
        <KpiStrip
          label="Risk exception register summary"
          items={[
            {
              term: 'Pending review',
              value: summary.pending.toLocaleString(),
              tone: summary.pending > 0 ? 'warn' : 'neutral',
            },
            {
              term: 'Active accepted risk',
              value: summary.approved.toLocaleString(),
              tone: summary.approved > 0 ? 'signal' : 'neutral',
            },
            {
              term: 'Expiring in <= 7 days',
              value: summary.expiring_soon.toLocaleString(),
              tone: summary.expiring_soon > 0 ? 'warn' : 'neutral',
            },
            {
              term: 'Revoked / Expired',
              value: (summary.revoked + summary.expired).toLocaleString(),
              tone: 'neutral',
            },
          ]}
        />
      ) : null}
      {findingId ? (
        <Button
          className="self-start"
          onClick={() => navigate('/work', { state: { view: 'exceptions' } })}
        >
          Show all risk exceptions
        </Button>
      ) : null}
      {exportTask.feedback}
      {!anyDialogOpen ? save.feedback : null}
      {page.state ??
        (page.empty ? (
          <p className={card + ' text-sm text-muted'}>No matching risk exceptions.</p>
        ) : (
          <ul
            ref={page.pageStart}
            className={rows + ' work-list work-requests'}
            aria-label="Risk exception register"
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
                    {item.renewed_from_id ? (
                      <StatusPill tone="neutral">
                        Renewed from {shortId(item.renewed_from_id)}
                      </StatusPill>
                    ) : null}
                  </div>
                  <div className={bar}>
                    {item.expiring_soon && item.days_remaining !== null ? (
                      <StatusPill tone="warn">Expiring soon ({item.days_remaining}d)</StatusPill>
                    ) : null}
                    <StatusPill tone={exceptionStateTone(item.state, item.days_remaining)}>
                      {label(item.state)}
                    </StatusPill>
                  </div>
                </div>
                <div className="work-request-copy">
                  <p className={hint}>
                    {item.rule_id ? 'Rule ' : ''}
                    <Text value={item.requester} /> requested {item.days}{' '}
                    {item.days === 1 ? 'day' : 'days'} on {formatTime(item.requested_at)}
                    {item.risk_owner ? (
                      <>
                        {' '}
                        | Risk owner:{' '}
                        <strong className="text-ink">
                          <Text value={item.risk_owner} />
                        </strong>
                      </>
                    ) : null}
                  </p>
                  <p className="whitespace-pre-wrap">
                    <Text value={item.reason} />
                  </p>
                  {item.compensating_controls ? (
                    <div className="rounded-[var(--radius-control)] border border-line bg-sunken p-2.5 text-xs">
                      <span className="font-medium text-muted">Compensating controls: </span>
                      <span className="whitespace-pre-wrap text-ink">
                        <Text value={item.compensating_controls} />
                      </span>
                    </div>
                  ) : null}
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
                    <p className={hint}>
                      Approved through {formatTime(item.expires_at)}
                      {item.state === 'approved' && item.days_remaining !== null
                        ? ` (${item.days_remaining} ${item.days_remaining === 1 ? 'day' : 'days'} remaining)`
                        : ''}
                    </p>
                  ) : null}
                  {item.state === 'revoked' ? (
                    <div className="rounded-[var(--radius-control)] border border-danger/40 bg-sunken p-2.5 text-xs">
                      <p className="text-danger">
                        Revoked
                        {item.revoked_by ? (
                          <>
                            {' '}
                            by <Text value={item.revoked_by} />
                          </>
                        ) : (
                          ''
                        )}{' '}
                        on {formatTime(item.revoked_at)}
                      </p>
                      {item.revocation_note ? (
                        <p className="mt-1 whitespace-pre-wrap text-ink">
                          <Text value={item.revocation_note} />
                        </p>
                      ) : null}
                    </div>
                  ) : null}
                </div>
                <div className={bar + ' work-review'}>
                  {item.can_decline ? (
                    <>
                      {item.can_approve ? (
                        <Button
                          variant="primary"
                          onClick={() => chooseDecision({ item, decision: 'approve' })}
                        >
                          Approve
                        </Button>
                      ) : (
                        <span className={hint}>
                          A different administrator must approve this request.
                        </span>
                      )}
                      <Button onClick={() => chooseDecision({ item, decision: 'decline' })}>
                        Decline
                      </Button>
                    </>
                  ) : null}
                  {item.can_revoke ? (
                    <Button variant="danger" onClick={() => chooseRevoke(item)}>
                      Revoke early
                    </Button>
                  ) : null}
                  {item.state === 'approved' || item.state === 'expired' ? (
                    <Button onClick={() => chooseRenew(item)}>Renew</Button>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        ))}
      {page.pager}
      <Dialog
        open={!!chosen}
        title={chosen?.decision === 'approve' ? 'Approve exception' : 'Decline exception'}
        onClose={() => chooseDecision(null)}
      >
        {chosen ? (
          <form
            onSubmit={submitDecision}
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
                ? `This finding will leave the queue for up to ${chosen.item.days} ${chosen.item.days === 1 ? 'day' : 'days'} and automatically reopen on expiry.`
                : 'The finding will stay active.'}
            </p>
            <fieldset disabled={save.busy}>
              <TextArea problem={problem} name="note" title="Decision note" />
            </fieldset>
            {save.feedback}
            <div className={bar + ' justify-end'}>
              <Button onClick={() => chooseDecision(null)} disabled={save.busy}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" busy={save.busy} busyLabel="Saving...">
                Confirm {chosen.decision === 'approve' ? 'approval' : 'decline'}
              </Button>
            </div>
          </form>
        ) : null}
      </Dialog>
      <Dialog
        open={!!revoking}
        title="Revoke risk exception early"
        onClose={() => chooseRevoke(null)}
      >
        {revoking ? (
          <form
            onSubmit={submitRevoke}
            className={column + ' ph-no-capture text-sm [overflow-wrap:anywhere]'}
            onChange={() => {
              setProblem('');
              save.reset();
            }}
          >
            <p className="font-medium">
              <Text value={revoking.title} />
            </p>
            <p className={hint}>
              Revoking early immediately restores this finding to its prior active status and marks
              this exception as revoked.
            </p>
            <fieldset disabled={save.busy}>
              <TextArea
                problem={problem}
                name="note"
                title="Revocation note"
                placeholder="Explain why this accepted risk is being revoked early."
              />
            </fieldset>
            {save.feedback}
            <div className={bar + ' justify-end'}>
              <Button onClick={() => chooseRevoke(null)} disabled={save.busy}>
                Cancel
              </Button>
              <Button type="submit" variant="danger" busy={save.busy} busyLabel="Revoking...">
                Confirm revocation
              </Button>
            </div>
          </form>
        ) : null}
      </Dialog>
      <Dialog open={!!renewing} title="Renew risk exception" onClose={() => chooseRenew(null)}>
        {renewing ? (
          <form
            onSubmit={submitRenew}
            className={column + ' ph-no-capture text-sm [overflow-wrap:anywhere]'}
            onChange={() => {
              setProblem('');
              setRenewControlsProblem('');
              setRenewDaysProblem('');
              save.reset();
            }}
          >
            <p className="font-medium">
              <Text value={renewing.title} />
            </p>
            <p className={hint}>
              Linked to prior exception <code>{shortId(renewing.id)}</code>.{' '}
              {exceptionDurationHint(renewing.severity)}
            </p>
            <fieldset className={column} disabled={save.busy}>
              <Days
                title="Renewal duration (days)"
                name="days"
                initial={Math.min(renewing.days, maxExceptionDaysForSeverity(renewing.severity))}
                max={maxExceptionDaysForSeverity(renewing.severity)}
                required
              />
              {renewDaysProblem ? (
                <p className="text-sm text-danger" role="alert">
                  {renewDaysProblem}
                </p>
              ) : null}
              <TextArea
                problem={problem}
                name="reason"
                title="Fresh business justification"
                placeholder="Explain updated justification and remediation timeline."
              />
              <TextArea
                problem={renewControlsProblem}
                name="compensating_controls"
                title={
                  requiresCompensatingControls(renewing.severity)
                    ? 'Compensating controls (required for critical)'
                    : 'Compensating controls (recommended)'
                }
                required={requiresCompensatingControls(renewing.severity)}
                defaultValue={renewing.compensating_controls?.text ?? ''}
              />
              {ownerOptions.length > 0 ? (
                <Field label="Risk owner" htmlFor="renew-risk-owner-register">
                  <select
                    id="renew-risk-owner-register"
                    name="risk_owner_account_id"
                    className={INPUT}
                    defaultValue={renewing.risk_owner_account_id ?? account.id}
                  >
                    {ownerOptions.map((owner) => (
                      <option key={owner.id} value={owner.id}>
                        {owner.name.text}
                      </option>
                    ))}
                  </select>
                </Field>
              ) : null}
              {canDirectAccept ? (
                <label className={check}>
                  <input
                    type="checkbox"
                    checked={renewApproveNow}
                    onChange={(e) => setRenewApproveNow(e.target.checked)}
                  />
                  Approve renewal immediately under single-admin policy
                </label>
              ) : (
                <p className={hint}>
                  Submitting a renewal requires administrator approval before risk acceptance takes
                  effect.
                </p>
              )}
            </fieldset>
            {save.feedback}
            <div className={bar + ' justify-end'}>
              <Button onClick={() => chooseRenew(null)} disabled={save.busy}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" busy={save.busy} busyLabel="Saving...">
                {canDirectAccept && renewApproveNow ? 'Renew and approve' : 'Submit renewal'}
              </Button>
            </div>
          </form>
        ) : null}
      </Dialog>
    </>
  );
}
