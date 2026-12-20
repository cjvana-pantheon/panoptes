import { type FormEvent, type ReactNode, useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { ASSET_KINDS, FINDING_SOURCES, SEVERITIES, label } from '../enums.js';
import { formatTime, prettyJson, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, Field, INPUT, Link, Mark, Text, useApp } from '../ui.js';
import { isValidIdentifier } from './form-validation.js';
import { StatusPill } from './parity-ui.js';
import {
  SUPPRESSION_ACTIONS,
  SUPPRESSION_MAX_DAYS,
  SUPPRESSION_TARGET_SEVERITIES,
  type SuppressionAction,
  type SuppressionDraftInput,
  type SuppressionPreview,
  type SuppressionRule,
  type SuppressionTargetSeverity,
  createSuppression,
  previewSuppression,
  revokeSuppression,
  suppressionActionLabel,
  suppressionRuleSchema,
  suppressionStatusOf,
  validateSuppressionDraft,
  validateSuppressionRevokeReason,
} from './suppressions-api.js';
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

const kind = z.enum(['finding', 'alert']);
const rule = z.object({
  id: z.guid(),
  kind,
  name: outside,
  filters: outside,
  actions: outside,
  applications: z.int(),
});
const owner = z.object({ id: z.guid(), name: outside });
const available = z.object({ rules: z.array(rule), owners: z.array(owner) });
const preview = z.object({
  count: z.int(),
  stamp: z.string(),
  sample: z.array(z.object({ id: z.guid(), title: outside, severity: z.enum(SEVERITIES) })),
});
const application = z.object({
  id: z.guid(),
  name: outside,
  kind,
  subject_id: z.guid(),
  applied_at: z.string(),
  severity: z.enum(SEVERITIES),
  notify: z.boolean(),
  playbook: z.literal('case_review').nullable(),
  outcome: outside,
});
type Rule = z.output<typeof rule>;

export function Rules(): ReactNode {
  const { api } = useApp();
  const read = useLoad(() => api.call('workflow.rules_list', {}, available), 'rules');
  const write = useAction();
  const [create, setCreate] = useState(false);
  const [removed, setRemoved] = useState<Rule | null>(null);
  const [message, setMessage] = useState('');
  const history = useRows('workflow.applications', {}, application);
  function refresh(): void {
    read.reload();
    history.reload();
    setMessage('');
  }
  function retire(item: Rule): void {
    write.run(async () => {
      await api.call('workflow.rules_remove', { id: item.id }, ack);
      refresh();
      setRemoved(null);
      setMessage('Rule retired. Previous applications remain in the history.');
    });
  }
  if (create && read.data)
    return (
      <RuleForm
        owners={read.data.owners}
        cancel={() => {
          setCreate(false);
          read.reload();
        }}
        onSaved={() => {
          setCreate(false);
          refresh();
          setMessage('Rule activated. The worker will process eligible records.');
        }}
      />
    );
  return (
    <>
      <div className={bar + ' justify-between'}>
        <h2 className="font-semibold">Active rules</h2>
        <div className={bar}>
          <Button onClick={refresh} disabled={read.loading || history.busy}>
            Refresh
          </Button>
          <Button
            onClick={() => {
              setMessage('');
              setCreate(true);
            }}
            variant="primary"
            disabled={!read.data || read.loading}
          >
            New rule
          </Button>
        </div>
      </div>
      {message ? (
        <p className="text-sm text-success" role="status">
          {message}
        </p>
      ) : null}
      {read.loading ? (
        <p role="status" className={hint}>
          Loading...
        </p>
      ) : null}
      <ErrorLine error={read.error} retry={read.reload} />
      {read.data?.rules.length === 0 ? (
        <p className={card + ' text-sm text-muted'}>
          No rules yet. Preview a rule to see which records it would route.
        </p>
      ) : null}
      {read.data?.rules.length ? (
        <ul className={rows + ' work-list work-rules'} aria-label="Active rules">
          {read.data.rules.map((item) => (
            <li key={item.id} className={column + ' p-4'}>
              <div className={bar + ' justify-between'}>
                <div className="flex min-w-0 flex-col gap-1">
                  <span className="font-medium">
                    <Text value={item.name} />
                  </span>
                  <span className={hint}>
                    {label(item.kind)} / Applied {item.applications}{' '}
                    {item.applications === 1 ? 'time' : 'times'}
                  </span>
                </div>
                <Button
                  variant="danger"
                  onClick={() => {
                    write.reset();
                    setRemoved(item);
                  }}
                >
                  Retire
                </Button>
              </div>
              <details>
                <summary className="cursor-pointer text-accent">Conditions and actions</summary>
                <div className="mt-2 grid gap-3 sm:grid-cols-2">
                  <Definition title="Conditions" value={item.filters.text} />
                  <Definition title="Actions" value={item.actions.text} />
                </div>
              </details>
            </li>
          ))}
        </ul>
      ) : null}
      <h2 className="font-semibold">Application history</h2>
      {history.state ??
        (history.empty ? (
          <p className={hint}>No applications recorded yet.</p>
        ) : (
          <ul
            ref={history.pageStart}
            className={rows + ' work-list work-rules'}
            aria-label="Application history"
          >
            {history.items.map((item) => (
              <li key={item.id} className={column + ' p-4'}>
                <div className={bar + ' justify-between'}>
                  <span className="font-medium">
                    <Text value={item.name} />
                  </span>
                  <time className="text-muted" dateTime={item.applied_at}>
                    {formatTime(item.applied_at)}
                  </time>
                </div>
                <div className={bar}>
                  <Mark value={item.severity} />
                  {item.kind === 'finding' ? (
                    <Link className={actionLink} to={`/findings/${item.subject_id}`}>
                      Finding {shortId(item.subject_id)}
                    </Link>
                  ) : (
                    <span>Alert {shortId(item.subject_id)}</span>
                  )}
                  {item.notify ? <span>Inbox requested</span> : null}
                  {item.playbook ? <span>Review requested</span> : null}
                </div>
                <details>
                  <summary className="cursor-pointer text-accent">Outcome</summary>
                  <Definition value={item.outcome.text} />
                </details>
              </li>
            ))}
          </ul>
        ))}
      {history.pager}
      <SuppressionsSection />
      <Dialog
        open={!!removed}
        title="Retire rule"
        onClose={() => {
          if (!write.busy) setRemoved(null);
        }}
      >
        {removed ? (
          <div className={column + ' ph-no-capture text-sm [overflow-wrap:anywhere]'}>
            <span className="font-medium">
              <Text value={removed.name} />
            </span>
            <p>
              This stops future applications and withdraws pending requests from this rule.
              Completed changes will remain.
            </p>
            {write.feedback}
            <div className={bar + ' justify-end'}>
              <Button disabled={write.busy} onClick={() => setRemoved(null)}>
                Cancel
              </Button>
              <Button
                variant="danger"
                busy={write.busy}
                busyLabel="Retiring..."
                onClick={() => retire(removed)}
              >
                Confirm retirement
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>
    </>
  );
}

function Definition({ title, value }: { title?: string; value: string }): ReactNode {
  return (
    <div className="min-w-0">
      {title ? <h3 className="text-xs font-semibold">{title}</h3> : null}
      <pre className="mt-1 rounded bg-sunken p-3 text-xs whitespace-pre-wrap">
        {prettyJson(value)}
      </pre>
    </div>
  );
}

function Input({
  name,
  title,
  max,
  required = false,
  example,
}: {
  name: string;
  title: string;
  max: number;
  required?: boolean;
  example?: string;
}): ReactNode {
  const id = 'route-' + name;
  return (
    <Field htmlFor={id} label={title}>
      <input
        type="text"
        className={INPUT}
        name={name}
        id={id}
        maxLength={max}
        required={required}
        placeholder={example}
      />
    </Field>
  );
}
const grid = 'work-rule-grid';
type Snapshot = { draft: object; result: z.output<typeof preview> };
function RuleForm({
  owners,
  cancel,
  onSaved,
}: {
  owners: z.output<typeof owner>[];
  cancel: () => void;
  onSaved: () => void;
}): ReactNode {
  const { api } = useApp();
  const write = useAction();
  const [mode, setMode] = useState('finding');
  const [exception, setException] = useState(false);
  const [problem, setProblem] = useState('');
  const [previewed, setPreviewed] = useState<Snapshot | null>(null);
  const conflict = write.error === 'conflict' && previewed !== null;
  const snapshot = conflict ? null : previewed;
  const warning = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (conflict) warning.current?.focus();
  }, [conflict]);
  const finding = mode === 'finding';
  function invalidate(): void {
    write.reset();
    setPreviewed(null);
    setProblem('');
  }
  function submit(e: FormEvent<HTMLFormElement>): void {
    const data = form(e);
    invalidate();
    const name = field(data, 'name');
    const filters = Object.fromEntries(
      ['source', 'severity', 'rule_id', 'repo', 'asset_kind', 'path_prefix']
        .map((key) => [key, field(data, key)] as const)
        .filter(([, v]) => !!v)
    );
    const owner = field(data, 'owner_account_id');
    const label = field(data, 'label');
    const days = field(data, 'due_days');
    const reason = field(data, 'reason');
    const request = finding && exception;
    const actions = {
      ...(owner ? { owner_account_id: owner } : {}),
      ...(label ? { label } : {}),
      ...(days ? { due_days: Number(days) } : {}),
      ...(data.has('notify') ? { notify: true } : {}),
      ...(data.has('open_case') ? { open_case: true } : {}),
      ...(data.has('playbook') ? { playbook: 'case_review' } : {}),
      ...(request ? { exception: { days: Number(field(data, 'days')), reason } } : {}),
    };
    if (!name) {
      setProblem('Name this rule.');
      return;
    }
    if (filters.rule_id && !isValidIdentifier(filters.rule_id)) {
      setProblem(
        `${finding ? 'Reported rule ID' : 'Detection key'} may contain only letters, numbers, and . _ : / @ + # ~ = - without spaces.`
      );
      return;
    }
    if (filters.repo && !isValidIdentifier(filters.repo)) {
      setProblem(
        'Repository filter may contain only letters, numbers, and . _ : / @ + # ~ = - without spaces.'
      );
      return;
    }
    if (!Object.keys(actions).length) {
      setProblem('Choose at least one action.');
      return;
    }
    if (!finding && (owner || days || label) && !actions.open_case && !actions.playbook) {
      setProblem('Choose a case action to assign an owner, set a deadline or add a label.');
      return;
    }
    if (
      request &&
      (!reason || filters.severity === 'critical' || (!filters.repo && !filters.path_prefix))
    ) {
      setProblem(
        'Exception requests need a reason and a repository or path prefix. Critical findings are ineligible.'
      );
      return;
    }
    const draft = { kind: mode, name, filters, actions };
    write.run(async () => {
      const result = await api.call('workflow.rules_preview', draft, preview);
      setPreviewed({ draft, result });
    });
  }
  function save(value: Snapshot): void {
    write.run(async () => {
      await api.call('workflow.rules_save', { ...value.draft, stamp: value.result.stamp }, ack);
      onSaved();
    });
  }
  return (
    <form
      onSubmit={submit}
      onChange={invalidate}
      className={card + ' ph-no-capture work-rule-form'}
    >
      <h2 className="font-semibold">New workflow rule</h2>
      <fieldset disabled={write.busy} className={column}>
        <div className={grid}>
          <Input name="name" title="Rule name" max={80} required />
          <Select
            title="Record type"
            name="kind"
            choices={kind.options}
            value={mode}
            set={(v) => {
              setMode(v);
              setException(false);
            }}
          />
        </div>
        <div className={column + ' border-t border-line pt-4'}>
          <h3 className="font-medium">Conditions</h3>
          <p className={hint}>
            Records must match every selected condition. Leave all fields blank to match every
            active {finding ? 'finding' : 'alert'}.
          </p>
          <div className={grid}>
            <Select
              title="Severity"
              name="severity"
              choices={SEVERITIES.toReversed()}
              first="Any severity"
            />
            <Input
              name="rule_id"
              title={finding ? 'Reported rule ID' : 'Detection key'}
              max={300}
            />
            {finding ? (
              <>
                <Input name="repo" title="Repository" max={295} example="demo/shop" />
                <Input name="path_prefix" title="Path prefix" max={500} example="apps/web/" />
                <Select title="Source" name="source" choices={FINDING_SOURCES} first="Any source" />
                <Select
                  title="Asset type"
                  name="asset_kind"
                  choices={ASSET_KINDS}
                  first="Any asset type"
                />
              </>
            ) : null}
          </div>
        </div>
        <div className={column + ' border-t border-line pt-4'}>
          <h3 className="font-medium">Actions</h3>
          <p className={hint}>
            Existing owners stay in place. Set a deadline of 1 to 3,650 days from the original
            opening date to override the default. The shortest matching rule wins.
          </p>
          {!finding ? (
            <div className={bar}>
              <label className={check}>
                <input type="checkbox" name="open_case" />
                Open a case if needed
              </label>
              <label className={check}>
                <input type="checkbox" name="playbook" />
                Start case review
              </label>
            </div>
          ) : null}
          <div className={grid}>
            <Field htmlFor="rule-owner" label="Assign owner">
              <select id="rule-owner" className={INPUT} name="owner_account_id">
                <option value="">No assignment</option>
                {owners.map((person) => (
                  <option key={person.id} value={person.id}>
                    {person.name.text} ({shortId(person.id)})
                  </option>
                ))}
              </select>
            </Field>
            <Days title="Deadline in days" name="due_days" max={3650} />
            <Input title="Add label" name="label" max={40} />
          </div>
          <div className={bar}>
            <label className={check}>
              <input type="checkbox" name="notify" />
              Notify inbox subscribers
            </label>
            {finding ? (
              <label className={check}>
                <input
                  type="checkbox"
                  checked={exception}
                  onChange={(e) => setException(e.target.checked)}
                />
                Request a timed exception
              </label>
            ) : null}
          </div>
          {finding && exception ? (
            <div className={column}>
              <p className={hint}>
                Choose a repository or path prefix and request 1 to 90 days. Critical findings are
                excluded. An administrator must review each request.
              </p>
              <Days title="Days requested" name="days" max={90} initial={7} required />
              <TextArea title="Reason" name="reason" />
            </div>
          ) : null}
        </div>
      </fieldset>
      {snapshot ? (
        <section className={column + ' rounded bg-sunken p-4 text-sm'} aria-label="Rule preview">
          <h3 className="font-semibold">
            <span role="status">
              {snapshot.result.count} active {snapshot.result.count === 1 ? 'match' : 'matches'}
            </span>
          </h3>
          {snapshot.result.sample.map((item) => (
            <div className={bar} key={item.id}>
              <Mark value={item.severity} />
              <Text value={item.title} />
            </div>
          ))}
          <p className={hint}>
            Activation applies to current and future matches. This preview is valid for ten minutes.
          </p>
        </section>
      ) : null}
      {problem ? (
        <p className="text-sm text-danger" role="alert">
          {problem}
        </p>
      ) : null}
      {conflict ? (
        <p ref={warning} tabIndex={-1} className="text-sm text-danger" role="alert">
          Rule not activated. Your draft is still open. Check the name and choose Preview rule
          again. You can have up to 100 active rules, each with a unique name.
        </p>
      ) : (
        write.feedback
      )}
      <div className={bar + ' justify-end'}>
        <Button disabled={write.busy} onClick={cancel}>
          Cancel
        </Button>
        <Button variant={snapshot ? 'secondary' : 'primary'} disabled={write.busy} type="submit">
          Preview rule
        </Button>
        {snapshot ? (
          <Button
            busy={write.busy}
            busyLabel="Saving..."
            variant="primary"
            onClick={() => save(snapshot)}
          >
            Activate rule
          </Button>
        ) : null}
      </div>
    </form>
  );
}

type SuppressionSnapshot = {
  draft: SuppressionDraftInput;
  result: SuppressionPreview;
};

function SuppressionsSection(): ReactNode {
  const { api } = useApp();
  const [includeRevoked, setIncludeRevoked] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [revoking, setRevoking] = useState<SuppressionRule | null>(null);
  const [revokeReason, setRevokeReason] = useState('');
  const [revokeProblem, setRevokeProblem] = useState('');
  const [statusMessage, setStatusMessage] = useState('');

  const list = useRows(
    'suppressions.list',
    { include_expired: true, include_revoked: includeRevoked },
    suppressionRuleSchema
  );
  const revokeAction = useAction();

  function confirmRevoke(item: SuppressionRule): void {
    const validationError = validateSuppressionRevokeReason(revokeReason);
    if (validationError) {
      setRevokeProblem(validationError);
      return;
    }
    setRevokeProblem('');
    revokeAction.run(async () => {
      const trimmed = revokeReason.trim();
      await revokeSuppression(api, {
        id: item.id,
        ...(trimmed.length >= 4 ? { reason: trimmed } : {}),
      });
      setRevoking(null);
      setRevokeReason('');
      setRevokeProblem('');
      setStatusMessage('Suppression rule revoked. Audit history and hit counts remain.');
      list.reload();
    });
  }

  return (
    <section
      className={column + ' border-t border-line pt-4'}
      aria-label="Suppressions and AutoTriage"
    >
      <div className={bar + ' justify-between'}>
        <div className="flex flex-col gap-0.5">
          <h2 className="font-semibold">Suppressions &amp; AutoTriage</h2>
          <p className={hint}>
            Scoped, time-bound noise rules applied at scan and alert ingest. Critical findings,
            Stripe live secrets and private keys remain excluded unless explicitly opted in.
          </p>
        </div>
        <div className={bar}>
          <label className={check}>
            <input
              type="checkbox"
              checked={includeRevoked}
              onChange={(event) => {
                setIncludeRevoked(event.target.checked);
                setStatusMessage('');
              }}
            />
            Show revoked
          </label>
          <Button
            onClick={() => {
              setStatusMessage('');
              list.reload();
            }}
            disabled={list.busy}
          >
            Refresh suppressions
          </Button>
          <Button
            variant="primary"
            onClick={() => {
              setStatusMessage('');
              setCreateOpen(true);
            }}
          >
            New suppression
          </Button>
        </div>
      </div>

      {statusMessage ? (
        <p className="text-sm text-success" role="status">
          {statusMessage}
        </p>
      ) : null}

      {list.state ??
        (list.empty ? (
          <p className={card + ' text-sm text-muted'}>
            No suppression rules recorded. Preview a rule to inspect matching open findings before
            activating it.
          </p>
        ) : (
          <ul
            ref={list.pageStart}
            className={rows + ' work-list work-rules'}
            aria-label="Suppression rules"
          >
            {list.items.map((item) => {
              const status = suppressionStatusOf(item);
              const tone = status === 'active' ? 'go' : status === 'expired' ? 'warn' : 'neutral';
              return (
                <li key={item.id} className={column + ' p-4'}>
                  <div className={bar + ' justify-between'}>
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="font-medium">
                        <Text value={item.name} />
                      </span>
                      <StatusPill tone={tone} dot={status === 'active'}>
                        {label(status)}
                      </StatusPill>
                      <StatusPill tone="neutral">
                        {suppressionActionLabel(item.action, item.target_severity)}
                      </StatusPill>
                      {item.allow_critical ? (
                        <StatusPill tone="stop">Allows critical</StatusPill>
                      ) : null}
                    </div>
                    {status !== 'revoked' ? (
                      <Button
                        variant="danger"
                        onClick={() => {
                          revokeAction.reset();
                          setRevokeReason('');
                          setRevokeProblem('');
                          setRevoking(item);
                        }}
                      >
                        Revoke
                      </Button>
                    ) : null}
                  </div>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                    <span>
                      Rule:{' '}
                      <code className="font-mono text-ink">
                        <Text value={item.rule_pattern} />
                      </code>
                    </span>
                    {item.repo_name ? (
                      <span>
                        Repo:{' '}
                        <code className="font-mono text-ink">
                          <Text value={item.repo_name} />
                        </code>
                      </span>
                    ) : null}
                    {item.source ? (
                      <span>
                        Source:{' '}
                        <code className="font-mono text-ink">
                          <Text value={item.source} />
                        </code>
                      </span>
                    ) : null}
                    {item.path_glob ? (
                      <span>
                        Path:{' '}
                        <code className="font-mono text-ink">
                          <Text value={item.path_glob} />
                        </code>
                      </span>
                    ) : null}
                  </div>
                  <p className="text-sm">
                    <Text value={item.reason} />
                  </p>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                    <span>
                      Hits: <strong className="text-ink">{item.hit_count}</strong>
                      {item.last_hit_at ? ` (last ${formatTime(item.last_hit_at)})` : ''}
                    </span>
                    <span>Expires: {formatTime(item.expires_at)}</span>
                    {item.revoked_at ? <span>Revoked: {formatTime(item.revoked_at)}</span> : null}
                  </div>
                </li>
              );
            })}
          </ul>
        ))}
      {list.pager}

      <CreateSuppressionDialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={() => {
          setCreateOpen(false);
          setStatusMessage('Suppression rule created and active for upcoming scans.');
          list.reload();
        }}
      />

      <Dialog
        open={!!revoking}
        title="Revoke suppression rule"
        onClose={() => {
          if (!revokeAction.busy) {
            setRevokeProblem('');
            setRevoking(null);
          }
        }}
      >
        {revoking ? (
          <div className={column + ' ph-no-capture text-sm [overflow-wrap:anywhere]'}>
            <span className="font-medium">
              <Text value={revoking.name} />
            </span>
            <p>
              Revoking stops this rule on future scans and reopens suppressed code findings on the
              next scan. Audit history and hit counts are preserved.
            </p>
            <Field htmlFor="suppression-revoke-reason" label="Reason (optional, min 4 characters)">
              <input
                id="suppression-revoke-reason"
                type="text"
                className={INPUT}
                maxLength={500}
                value={revokeReason}
                disabled={revokeAction.busy}
                onChange={(event) => {
                  setRevokeReason(event.target.value);
                  setRevokeProblem('');
                }}
                placeholder="Noise source removed in repository"
              />
            </Field>
            {revokeProblem ? (
              <p className="text-sm text-danger" role="alert">
                {revokeProblem}
              </p>
            ) : null}
            {revokeAction.feedback}
            <div className={bar + ' justify-end'}>
              <Button
                disabled={revokeAction.busy}
                onClick={() => {
                  setRevokeProblem('');
                  setRevoking(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="danger"
                busy={revokeAction.busy}
                busyLabel="Revoking..."
                onClick={() => confirmRevoke(revoking)}
              >
                Confirm revoke
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>
    </section>
  );
}

function CreateSuppressionDialog({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}): ReactNode {
  const { api } = useApp();
  const createAction = useAction();
  const [name, setName] = useState('');
  const [rulePattern, setRulePattern] = useState('');
  const [repoName, setRepoName] = useState('');
  const [source, setSource] = useState('');
  const [pathGlob, setPathGlob] = useState('');
  const [action, setAction] = useState<SuppressionAction>('auto_false_positive');
  const [targetSeverity, setTargetSeverity] = useState<SuppressionTargetSeverity>('low');
  const [expiresDays, setExpiresDays] = useState('90');
  const [reason, setReason] = useState('');
  const [allowCritical, setAllowCritical] = useState(false);
  const [problem, setProblem] = useState('');
  const [previewed, setPreviewed] = useState<SuppressionSnapshot | null>(null);
  const conflict = createAction.error === 'conflict' && previewed !== null;
  const snapshot = conflict ? null : previewed;
  const warningRef = useRef<HTMLParagraphElement>(null);

  useEffect(() => {
    if (conflict) warningRef.current?.focus();
  }, [conflict]);

  function resetAll(): void {
    createAction.reset();
    setName('');
    setRulePattern('');
    setRepoName('');
    setSource('');
    setPathGlob('');
    setAction('auto_false_positive');
    setTargetSeverity('low');
    setExpiresDays('90');
    setReason('');
    setAllowCritical(false);
    setProblem('');
    setPreviewed(null);
  }

  function invalidate(): void {
    createAction.reset();
    setPreviewed(null);
    setProblem('');
  }

  function buildDraft(): SuppressionDraftInput {
    return {
      name: name.trim(),
      repo_name: repoName.trim() || null,
      source: source || null,
      rule_pattern: rulePattern.trim(),
      path_glob: pathGlob.trim() || null,
      action,
      target_severity: action === 'lower_severity' ? targetSeverity : null,
      reason: reason.trim(),
      expires_days: Number(expiresDays),
      allow_critical: allowCritical,
    };
  }

  function handlePreview(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    invalidate();
    const draft = buildDraft();
    const validationError = validateSuppressionDraft(draft);
    if (validationError) {
      setProblem(validationError);
      return;
    }
    createAction.run(async () => {
      const result = await previewSuppression(api, draft);
      setPreviewed({ draft, result });
    });
  }

  function handleCreate(current: SuppressionSnapshot): void {
    createAction.run(async () => {
      await createSuppression(api, { ...current.draft, stamp: current.result.stamp });
      resetAll();
      onCreated();
    });
  }

  function handleClose(): void {
    if (createAction.busy) return;
    resetAll();
    onClose();
  }

  return (
    <Dialog open={open} title="New suppression rule" onClose={handleClose}>
      <form
        onSubmit={handlePreview}
        className={column + ' ph-no-capture text-sm [overflow-wrap:anywhere]'}
      >
        <fieldset disabled={createAction.busy} className={column}>
          <Field htmlFor="sup-name" label="Rule name">
            <input
              id="sup-name"
              type="text"
              className={INPUT}
              maxLength={120}
              required
              value={name}
              onChange={(event) => {
                setName(event.target.value);
                invalidate();
              }}
              placeholder="Suppress AV catalog generic keys"
            />
          </Field>
          <Field htmlFor="sup-rule-pattern" label="Rule pattern (exact or wildcard *)">
            <input
              id="sup-rule-pattern"
              type="text"
              className={INPUT}
              maxLength={200}
              required
              value={rulePattern}
              onChange={(event) => {
                setRulePattern(event.target.value);
                invalidate();
              }}
              placeholder="gitleaks:generic-api-key"
            />
          </Field>
          <div className={grid}>
            <Field htmlFor="sup-repo" label="Repository (optional)">
              <input
                id="sup-repo"
                type="text"
                className={INPUT}
                maxLength={200}
                value={repoName}
                onChange={(event) => {
                  setRepoName(event.target.value);
                  invalidate();
                }}
                placeholder="acme.example"
              />
            </Field>
            <Field htmlFor="sup-source" label="Source (optional)">
              <select
                id="sup-source"
                className={INPUT}
                value={source}
                onChange={(event) => {
                  setSource(event.target.value);
                  invalidate();
                }}
              >
                <option value="">Any source</option>
                {FINDING_SOURCES.map((src) => (
                  <option key={src} value={src}>
                    {label(src)}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <Field htmlFor="sup-path-glob" label="Path glob (optional, supports * and **)">
            <input
              id="sup-path-glob"
              type="text"
              className={INPUT}
              maxLength={300}
              value={pathGlob}
              onChange={(event) => {
                setPathGlob(event.target.value);
                invalidate();
              }}
              placeholder="apps/hub/src/features/*/data/**"
            />
          </Field>
          <div className={grid}>
            <Field htmlFor="sup-action" label="Action">
              <select
                id="sup-action"
                className={INPUT}
                value={action}
                onChange={(event) => {
                  setAction(event.target.value as SuppressionAction);
                  invalidate();
                }}
              >
                {SUPPRESSION_ACTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {suppressionActionLabel(opt, opt === 'lower_severity' ? targetSeverity : null)}
                  </option>
                ))}
              </select>
            </Field>
            {action === 'lower_severity' ? (
              <Field htmlFor="sup-target-severity" label="Target severity">
                <select
                  id="sup-target-severity"
                  className={INPUT}
                  value={targetSeverity}
                  onChange={(event) => {
                    setTargetSeverity(event.target.value as SuppressionTargetSeverity);
                    invalidate();
                  }}
                >
                  {SUPPRESSION_TARGET_SEVERITIES.map((sev) => (
                    <option key={sev} value={sev}>
                      {label(sev)}
                    </option>
                  ))}
                </select>
              </Field>
            ) : null}
            <Field
              htmlFor="sup-expires-days"
              label={`Expires in days (1-${String(SUPPRESSION_MAX_DAYS)})`}
            >
              <input
                id="sup-expires-days"
                type="number"
                className={INPUT}
                min={1}
                max={SUPPRESSION_MAX_DAYS}
                required
                value={expiresDays}
                onChange={(event) => {
                  setExpiresDays(event.target.value);
                  invalidate();
                }}
              />
            </Field>
          </div>
          <Field htmlFor="sup-reason" label="Justification (min 4 characters)">
            <textarea
              id="sup-reason"
              className={INPUT}
              rows={3}
              maxLength={500}
              required
              value={reason}
              onChange={(event) => {
                setReason(event.target.value);
                invalidate();
              }}
              placeholder="Explain why matching hits are non-actionable noise and when to revisit."
            />
          </Field>
          <label className={check}>
            <input
              type="checkbox"
              checked={allowCritical}
              onChange={(event) => {
                setAllowCritical(event.target.checked);
                invalidate();
              }}
            />
            Allow suppressing critical findings, Stripe live secrets and private keys (explicit
            opt-in)
          </label>
        </fieldset>

        {snapshot ? (
          <section
            className={column + ' rounded bg-sunken p-3 text-sm'}
            aria-label="Suppression preview"
          >
            <h3 className="font-semibold" role="status">
              {snapshot.result.count} open{' '}
              {snapshot.result.count === 1 ? 'finding matches' : 'findings match'}
            </h3>
            {snapshot.result.sample.map((item) => (
              <div className={bar} key={item.id}>
                <Mark value={item.severity} />
                <span className="font-mono text-xs text-muted">{item.rule_id}</span>
                <Text value={item.title} />
                {item.path ? (
                  <code className="font-mono text-xs text-muted">
                    <Text value={item.path} />
                  </code>
                ) : null}
              </div>
            ))}
            <p className={hint}>
              Preview stamp is valid for ten minutes. Creating applies this rule to upcoming scans.
            </p>
          </section>
        ) : null}

        {problem ? (
          <p className="text-sm text-danger" role="alert">
            {problem}
          </p>
        ) : null}
        {conflict ? (
          <p ref={warningRef} tabIndex={-1} className="text-sm text-danger" role="alert">
            Preview expired, an active rule already uses this name, or the rule limit was reached.
            Check the name and run Preview matches again before creating.
          </p>
        ) : (
          createAction.feedback
        )}

        <div className={bar + ' justify-end'}>
          <Button disabled={createAction.busy} onClick={handleClose}>
            Cancel
          </Button>
          <Button
            type="submit"
            variant={snapshot ? 'secondary' : 'primary'}
            busy={createAction.busy && !snapshot}
            busyLabel="Previewing..."
            disabled={createAction.busy}
          >
            Preview matches
          </Button>
          {snapshot ? (
            <Button
              variant="primary"
              busy={createAction.busy}
              busyLabel="Creating..."
              onClick={() => handleCreate(snapshot)}
            >
              Create suppression
            </Button>
          ) : null}
        </div>
      </form>
    </Dialog>
  );
}
