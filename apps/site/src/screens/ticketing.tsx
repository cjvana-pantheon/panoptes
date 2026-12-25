// Jira ticketing policies: set one up, read what it would do, approve it, and settle its tickets.
import { ArrowClockwise, ArrowSquareOut, Plus } from '@phosphor-icons/react';
import { SEVERITIES, TICKETING_GROUPING_MODES, TICKETING_SYNC_LINK_STATES } from '@panoptes/core';
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from 'react';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  ScreenHeader,
  Text,
  useApp,
} from '../ui.js';
import type { Problems } from './fleet-model.js';
import { dayFrom, endOfDay } from './licenses-model.js';
import { KpiStrip, StatusPill } from './parity-ui.js';
import {
  ACTION_TEXT,
  type Action,
  COVERAGE_TEXT,
  FACTS,
  FACT_TEXT,
  GROUPING_TEXT,
  ITEM_TEXT,
  type Item,
  LINK_TEXT,
  type ListField,
  type MappingDraft,
  type MappingField,
  NUMBERS,
  type NumberField,
  OUTCOME_TEXT,
  type Policy,
  type PolicyDraft,
  type PolicyField,
  RUN_TEXT,
  type Run,
  SELECT_OPTIONS,
  type Sink,
  type Switch,
  type TicketLink,
  actionDetail,
  actionSchema,
  approvalBlock,
  exceptionProblem,
  isSelect,
  issueKey,
  issueUrl,
  itemSchema,
  linkSchema,
  mappingProblems,
  markerUrl,
  isElsewhere,
  needsAnswer,
  planNote,
  planSchema,
  policiesSchema,
  policyDraft,
  policyInput,
  policyProblems,
  policySchema,
  reasonText,
  runCounts,
  runSchema,
  sinksSchema,
  skippedLines,
  stateOf,
  underException,
} from './ticketing-model.js';
import {
  Choice,
  Empty,
  Lines,
  Notice,
  Problem,
  TextField,
  bar,
  check,
  column,
  hint,
  rows,
  useAction,
  useRows,
} from './workflow-ui.js';
import './parity.css';

const VIEWS = { policies: 'Policies', tickets: 'Tickets', runs: 'Runs' } as const;
type View = keyof typeof VIEWS;
const amount = (value: number) => value.toLocaleString('en-US');
const findings = (value: number) => `${amount(value)} ${value === 1 ? 'finding' : 'findings'}`;

export function TicketingScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const admin = account.role === 'admin';
  const [view, setView] = useState<View>('policies');
  const [round, setRound] = useState(0);
  const [chosen, setChosen] = useState('');
  const load = useLoad(
    () => api.call('ticketing.policy_list', {}, policiesSchema),
    `ticketing-policies:${account.id}`,
    { keepOnReadFailure: true }
  );
  const policies = load.data?.items;
  const number = (test: (policy: Policy) => boolean) => policies?.filter(test).length ?? '-';
  const failed = policies?.filter((p) => p.enabled && p.last_run_status === 'error').length ?? 0;
  return (
    <div className="parity-page">
      <ScreenHeader title="Jira ticketing">
        <Button
          busy={load.loading}
          busyLabel="Refreshing..."
          onClick={() => {
            load.reload();
            setRound((value) => value + 1);
          }}
        >
          <ArrowClockwise size={16} aria-hidden />
          Refresh
        </Button>
      </ScreenHeader>
      <p className="max-w-[70ch] text-sm text-muted">
        Turns vulnerable packages in the fleet inventory into Jira tickets and closes each one when
        its findings are fixed.
        {admin ? '' : ' Only administrators can change policies and tickets.'}
      </p>
      <KpiStrip
        label="Ticketing summary"
        items={[
          { term: 'In preview', value: number((p) => p.enabled && p.mode === 'preview') },
          { term: 'Live', value: number((p) => p.enabled && p.mode === 'live') },
          { term: 'Off', value: number((p) => !p.enabled) },
          {
            term: 'Last run failed',
            value: policies === undefined ? '-' : failed,
            tone: failed > 0 ? 'stop' : 'neutral',
          },
        ]}
      />
      <div className="parity-segments self-start" role="group" aria-label="Ticketing views">
        {(Object.keys(VIEWS) as View[]).map((key) => (
          <button key={key} type="button" aria-pressed={view === key} onClick={() => setView(key)}>
            {VIEWS[key]}
          </button>
        ))}
      </div>
      {policies === undefined ? (
        load.error ? (
          <ErrorNotice
            code={load.error}
            surface="page"
            capability="ticketing.policy_list"
            analytics={analytics}
          />
        ) : (
          <p role="status" className={hint}>
            Loading policies...
          </p>
        )
      ) : view === 'policies' ? (
        <Policies
          key={round}
          admin={admin}
          policies={policies}
          changed={load.reload}
          openRuns={(id) => {
            setChosen(id);
            setView('runs');
          }}
        />
      ) : view === 'tickets' ? (
        <Tickets key={round} admin={admin} policies={policies} chosen={chosen} choose={setChosen} />
      ) : (
        <Runs
          key={round}
          admin={admin}
          policies={policies}
          chosen={chosen}
          choose={setChosen}
          changed={load.reload}
        />
      )}
    </div>
  );
}

function Policies({
  admin,
  policies,
  changed,
  openRuns,
}: {
  admin: boolean;
  policies: readonly Policy[];
  changed: () => void;
  openRuns: (policyId: string) => void;
}): ReactNode {
  const { api, account } = useApp();
  const sinks = useLoad(
    () => api.call('sinks.list', { kind: 'jira' }, sinksSchema),
    `ticketing-sinks:${account.id}`
  );
  const [editing, setEditing] = useState<Policy | 'new' | null>(null);
  const [planned, setPlanned] = useState<Policy | null>(null);
  const [stopping, setStopping] = useState<Policy | null>(null);
  const [notice, setNotice] = useState('');
  const stop = useAction();
  const known = sinks.data?.items;
  const sinkName = (id: string | null) =>
    id === null ? 'no Jira connection' : (known?.find((s) => s.id === id)?.name.text ?? 'Jira');
  if (editing !== null && known !== undefined)
    return (
      <PolicyForm
        stored={editing === 'new' ? null : editing}
        taken={editing === 'new' ? policies.map((policy) => policy.name.text) : []}
        sinks={known}
        close={() => setEditing(null)}
        done={(saved) => {
          const dropped = editing !== 'new' && editing.mode === 'live' && saved.mode === 'preview';
          setEditing(null);
          setNotice(
            dropped
              ? 'Policy saved. It is back in preview, and writes nothing to Jira until you approve a new preview.'
              : 'Policy saved.'
          );
          changed();
        }}
      />
    );
  return (
    <section className={column} aria-label="Ticketing policies">
      {admin ? (
        <div className={bar}>
          <Button
            variant="primary"
            disabled={known === undefined}
            onClick={() => {
              setNotice('');
              setEditing('new');
            }}
          >
            <Plus size={16} aria-hidden />
            New policy
          </Button>
        </div>
      ) : null}
      {sinks.error ? (
        <p role="alert" className="text-sm text-danger">
          The Jira connections could not be read, so policies cannot be edited. Refresh to try
          again.
        </p>
      ) : known?.length === 0 ? (
        <p className={hint}>
          A policy needs a Jira connection to run. Add one under Alert sinks in{' '}
          <Link to="/providers" className="text-accent underline underline-offset-2">
            Integrations
          </Link>
          . It can stay switched off there.
        </p>
      ) : null}
      <Notice text={notice} />
      {policies.length === 0 ? (
        <Empty>No policies yet. A new one starts in preview, which writes nothing to Jira.</Empty>
      ) : (
        <ul className={rows}>
          {policies.map((policy) => {
            const state = stateOf(policy);
            const name = policy.name.text;
            return (
              <li key={policy.id} className="flex flex-wrap items-start justify-between gap-3 p-4">
                <div className="flex min-w-0 flex-1 basis-64 flex-col gap-1.5">
                  <div className={bar}>
                    <h2 className="min-w-0 text-base font-semibold">
                      <Text value={policy.name} />
                    </h2>
                    <StatusPill tone={state.tone}>{state.title}</StatusPill>
                    {policy.last_run_status === null || policy.last_run_status === 'ok' ? null : (
                      <StatusPill tone={RUN_TEXT[policy.last_run_status].tone}>
                        Last run: {RUN_TEXT[policy.last_run_status].title.toLowerCase()}
                      </StatusPill>
                    )}
                  </div>
                  <p>
                    {policy.issue_type} in {policy.project_key}, through{' '}
                    {sinkName(policy.alert_sink_id)}. {GROUPING_TEXT[policy.grouping_mode]}.
                  </p>
                  <p className="text-muted">
                    {label(policy.min_severity)} and above
                    {policy.kev_bypasses_min_severity
                      ? ', and everything known exploited'
                      : ''}.{' '}
                    {policy.last_run_at === null
                      ? 'It has not run yet.'
                      : `Last run ${formatTime(policy.last_run_at)}.`}
                    {policy.enabled && policy.next_run_at !== null
                      ? ` Next run ${formatTime(policy.next_run_at)}.`
                      : ''}
                    {policy.mode === 'live' && policy.approved_at !== null
                      ? ` Approved ${formatTime(policy.approved_at)}.`
                      : ''}
                  </p>
                </div>
                <div className={bar}>
                  <Button
                    aria-label={`See plan of ${name}`}
                    onClick={() => {
                      setNotice('');
                      setPlanned(policy);
                    }}
                  >
                    See plan
                  </Button>
                  <Button aria-label={`Runs of ${name}`} onClick={() => openRuns(policy.id)}>
                    Runs
                  </Button>
                  {admin ? (
                    <Button
                      aria-label={`Edit ${name}`}
                      disabled={known === undefined}
                      onClick={() => {
                        setNotice('');
                        setEditing(policy);
                      }}
                    >
                      Edit
                    </Button>
                  ) : null}
                  {admin && policy.mode === 'live' ? (
                    <Button
                      variant="danger"
                      aria-label={`Stop writing to Jira for ${name}`}
                      onClick={() => {
                        setNotice('');
                        stop.reset();
                        setStopping(policy);
                      }}
                    >
                      Stop writing
                    </Button>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ul>
      )}
      <Dialog
        open={planned !== null}
        title={`What ${planned?.name.text ?? ''} would do now`}
        onClose={() => setPlanned(null)}
      >
        {planned === null ? null : <PlanNow policy={planned} close={() => setPlanned(null)} />}
      </Dialog>
      <Dialog
        open={stopping !== null}
        title="Stop writing to Jira"
        onClose={() => setStopping(null)}
      >
        {stopping === null ? null : (
          <div className={column}>
            <p className="text-sm">
              {stopping.name.text} goes back to preview. Its tickets stay as they are in Jira, and
              nothing closes or updates them until you approve a new preview.
            </p>
            {stop.feedback}
            <div className={bar}>
              <Button
                variant="danger"
                busy={stop.busy}
                busyLabel="Stopping..."
                onClick={() =>
                  stop.run(async () => {
                    await api.call(
                      'ticketing.policy_mode_set',
                      { policy_id: stopping.id, mode: 'preview' },
                      policySchema
                    );
                    setStopping(null);
                    setNotice('The policy is back in preview and writes nothing to Jira.');
                    changed();
                  })
                }
              >
                Stop writing
              </Button>
              <Button variant="quiet" disabled={stop.busy} onClick={() => setStopping(null)}>
                Cancel
              </Button>
            </div>
          </div>
        )}
      </Dialog>
    </section>
  );
}

function ActionRows({ actions }: { actions: readonly Action[] }): ReactNode {
  return (
    <ul className={rows}>
      {actions.map((action) => {
        const { lines, description } = actionDetail(action);
        const outcome = OUTCOME_TEXT[action.outcome];
        return (
          <li key={action.position} className="flex flex-col gap-1 px-3 py-2.5">
            <div className={bar}>
              <span className="font-medium">{ACTION_TEXT[action.action]}</span>
              {action.outcome === 'planned' ? null : (
                <StatusPill tone={outcome.tone}>{outcome.title}</StatusPill>
              )}
            </div>
            <p>
              {action.issue_key === null ? '' : `${action.issue_key}: `}
              <Text value={action.group_label} />
              {action.part_index > 1 ? ` (part ${String(action.part_index)})` : ''}
            </p>
            {action.note === null ? null : (
              <p className="text-muted">
                <Text value={action.note} />
              </p>
            )}
            {lines.length === 0 && description === null ? null : (
              <details>
                <summary className="cursor-pointer text-muted">What it writes</summary>
                <div className="mt-2 flex flex-col gap-2">
                  {lines.length === 0 ? null : (
                    <ul className="list-disc pl-5">
                      {lines.map((line) => (
                        <li key={line}>{line}</li>
                      ))}
                    </ul>
                  )}
                  {description === null ? null : (
                    <pre
                      className="parity-pre"
                      tabIndex={0}
                      role="region"
                      aria-label={`Ticket text for ${action.group_label.text}, part ${String(action.part_index)}`}
                    >
                      {description}
                    </pre>
                  )}
                </div>
              </details>
            )}
          </li>
        );
      })}
    </ul>
  );
}

function Skipped({ counts }: { counts: Readonly<Record<string, number>> }): ReactNode {
  const lines = skippedLines(counts);
  return lines.length === 0 ? null : (
    <details className="text-sm">
      <summary className="cursor-pointer font-medium">Findings without a ticket</summary>
      <ul className="mt-2 list-disc pl-5">
        {lines.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
    </details>
  );
}

function PlanNow({ policy, close }: { policy: Policy; close: () => void }): ReactNode {
  const { api, analytics } = useApp();
  const load = useLoad(
    () => api.call('ticketing.plan_preview', { policy_id: policy.id, limit: 100 }, planSchema),
    `ticketing-plan:${policy.id}`
  );
  const plan = load.data;
  return (
    <div className={column}>
      {load.error ? (
        <ErrorNotice
          code={load.error}
          surface="page"
          capability="ticketing.plan_preview"
          analytics={analytics}
        />
      ) : plan === null ? (
        <p role="status" className={hint}>
          Planning against the inventory...
        </p>
      ) : (
        <>
          <div role="status" className="text-sm">
            <p className="font-semibold">
              {plan.actions_total === 0
                ? 'Nothing to change in Jira'
                : `${amount(plan.actions_total)} ${plan.actions_total === 1 ? 'change' : 'changes'}, with ${amount(plan.new_tickets)} new ${plan.new_tickets === 1 ? 'ticket' : 'tickets'}`}
            </p>
            <p className="text-muted">
              {findings(plan.finding_count)} in the inventory, {amount(plan.tracked_count)} already
              on tickets.
            </p>
            {COVERAGE_TEXT[plan.coverage_status] === '' ? null : (
              <p className="text-warn">{COVERAGE_TEXT[plan.coverage_status]}</p>
            )}
          </div>
          <p className={hint}>{planNote(policy)}</p>
          <Skipped counts={plan.skipped_counts} />
          {plan.actions.length === 0 ? null : <ActionRows actions={plan.actions} />}
          {plan.actions_total > plan.actions.length ? (
            <p className={hint}>
              And {amount(plan.actions_total - plan.actions.length)} more. A stored preview under
              Runs lists them all.
            </p>
          ) : null}
        </>
      )}
      <div>
        <Button variant="quiet" onClick={close}>
          Close
        </Button>
      </div>
    </div>
  );
}

const SWITCH_TEXT: Record<Switch, string> = {
  kev_bypasses_min_severity: 'Include known exploited ones below the lowest severity',
  require_fix_available: 'Only when a fix exists',
  bypass_fix_gate_for_kev: 'Include known exploited ones without a fix',
  exclude_sandbox: 'Leave out sandbox resources',
  skip_p2_not_exploitable: 'Leave out those rated not exploitable',
  honor_vex_not_affected: 'Leave out those a VEX statement clears',
  auto_close_resolved: 'Close a ticket when every finding on it is fixed',
  allow_lower_only_writeback: 'Lower the severity in Jira when a rating lowers it',
  enabled: 'Run this policy',
};
const GATES: readonly Switch[] = [
  'kev_bypasses_min_severity',
  'require_fix_available',
  'bypass_fix_gate_for_kev',
  'exclude_sandbox',
  'skip_p2_not_exploitable',
  'honor_vex_not_affected',
];
const NUMBER_TEXT: Record<NumberField, { title: string; help: string }> = {
  reopen_window_days: {
    title: 'Days to reopen a closed ticket',
    help: 'After that, or at 0, a finding that comes back gets a new ticket.',
  },
  max_creates_per_run: {
    title: 'New tickets in one run',
    help: 'The rest wait for the next run.',
  },
  sync_interval_minutes: { title: 'Minutes between runs', help: 'From 15 to 1440.' },
  max_description_chars: {
    title: 'Longest description',
    help: 'In characters. The attached file always lists every finding.',
  },
};
const LIST_TEXT: Record<ListField, { title: string; help: string; example?: string }> = {
  close_transitions: {
    title: 'Transitions that close a ticket',
    help: 'One per line. The first one Jira offers is used.',
  },
  reopen_transitions: {
    title: 'Transitions that reopen a ticket',
    help: 'One per line. The first one Jira offers is used.',
  },
  exclude_path_globs: {
    title: 'Paths to leave out (optional)',
    help: 'One pattern per line, such as /opt/old/**.',
    example: '/opt/old/**',
  },
  labels: {
    title: 'Labels (optional)',
    help: 'One per line. Each ticket also gets a label that marks it.',
    example: 'patching',
  },
};

function PolicyForm({
  stored,
  taken,
  sinks,
  close,
  done,
}: {
  stored: Policy | null;
  taken: readonly string[];
  sinks: readonly Sink[];
  close: () => void;
  done: (saved: Policy) => void;
}): ReactNode {
  const { api } = useApp();
  const id = useId();
  const box = useRef<HTMLFormElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  // The button that opened the form is gone, so focus would fall back to the page.
  useEffect(() => {
    heading.current?.focus();
  }, []);
  const [draft, setDraft] = useState<PolicyDraft>(() => policyDraft(stored, sinks));
  const [tried, setTried] = useState(false);
  const save = useAction();
  const found = policyProblems(draft, taken, sinks);
  const unmapped = mappingProblems(draft.mapping);
  const shown: Problems<PolicyField> = tried ? found : {};
  const set = (change: Partial<PolicyDraft>) => {
    save.reset();
    setDraft((value) => ({ ...value, ...change }));
  };
  function submit(event: FormEvent): void {
    event.preventDefault();
    setTried(true);
    if (Object.keys(found).length > 0 || Object.keys(unmapped).length > 0) {
      requestAnimationFrame(() =>
        box.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
      );
      return;
    }
    save.run(async () => {
      done(await api.call('ticketing.policy_upsert', policyInput(draft, stored), policySchema));
    });
  }
  const toggle = (key: Switch) => (
    <label key={key} className={check}>
      <input
        type="checkbox"
        checked={draft[key]}
        onChange={(e) => set({ [key]: e.target.checked })}
      />
      {SWITCH_TEXT[key]}
    </label>
  );
  const number = (key: NumberField) => (
    <Field
      key={key}
      label={NUMBER_TEXT[key].title}
      htmlFor={`${id}-${key}`}
      hint={NUMBER_TEXT[key].help}
    >
      <input
        id={`${id}-${key}`}
        className={INPUT}
        type="number"
        min={NUMBERS[key].min}
        max={NUMBERS[key].max}
        value={draft[key]}
        aria-invalid={shown[key] !== undefined}
        aria-describedby={shown[key] === undefined ? undefined : `${id}-${key}-error`}
        onChange={(e) => set({ [key]: e.target.value })}
      />
      <Problem id={`${id}-${key}-error`} text={shown[key]} />
    </Field>
  );
  const list = (key: ListField) => (
    <Lines
      key={key}
      title={LIST_TEXT[key].title}
      help={LIST_TEXT[key].help}
      placeholder={LIST_TEXT[key].example}
      value={draft[key]}
      problem={shown[key]}
      set={(value) => set({ [key]: value })}
    />
  );
  const group = 'mb-2 text-sm font-semibold';
  return (
    <form
      ref={box}
      className="parity-panel"
      noValidate
      aria-labelledby={`${id}-title`}
      onSubmit={submit}
    >
      <h2
        id={`${id}-title`}
        tabIndex={-1}
        ref={heading}
        className="min-w-0 text-base font-semibold outline-none [overflow-wrap:anywhere]"
      >
        {stored === null ? 'New policy' : `Edit ${stored.name.text}`}
      </h2>
      {stored?.mode === 'live' ? (
        <p className="text-sm text-warn">
          This policy is live. Changing what it writes to Jira puts it back in preview, to be
          approved again.
        </p>
      ) : null}
      <fieldset className="grid gap-3 sm:grid-cols-2">
        <legend className={group}>Where tickets go</legend>
        {stored === null ? (
          <TextField
            title="Name"
            help="It cannot change later."
            value={draft.name}
            max={120}
            problem={shown.name}
            set={(name) => set({ name })}
          />
        ) : null}
        <Choice
          title="Jira connection"
          help="Its site, account and token are used."
          value={draft.alert_sink_id}
          options={[
            { value: '', name: 'None' },
            ...(draft.alert_sink_id === '' || sinks.some((s) => s.id === draft.alert_sink_id)
              ? []
              : [{ value: draft.alert_sink_id, name: 'A removed connection' }]),
            ...sinks.map((sink) => ({ value: sink.id, name: sink.name.text })),
          ]}
          problem={shown.alert_sink_id}
          set={(alert_sink_id) => set({ alert_sink_id })}
        />
        <TextField
          title="Project key"
          value={draft.project_key}
          max={16}
          placeholder="SEC"
          problem={shown.project_key}
          set={(project_key) => set({ project_key })}
        />
        <TextField
          title="Issue type"
          value={draft.issue_type}
          max={64}
          problem={shown.issue_type}
          set={(issue_type) => set({ issue_type })}
        />
      </fieldset>
      <fieldset className={column}>
        <legend className={group}>What gets a ticket</legend>
        <div className="grid gap-3 sm:grid-cols-2">
          <Choice
            title="Tickets"
            value={draft.grouping_mode}
            options={TICKETING_GROUPING_MODES.map((value) => ({
              value,
              name: GROUPING_TEXT[value],
            }))}
            set={(grouping_mode) => set({ grouping_mode })}
          />
          <Choice
            title="Lowest severity"
            value={draft.min_severity}
            options={[...SEVERITIES].reverse().map((value) => ({ value, name: label(value) }))}
            set={(min_severity) => set({ min_severity })}
          />
        </div>
        <div className="grid sm:grid-cols-2 sm:gap-x-3">{GATES.map(toggle)}</div>
        {list('exclude_path_globs')}
      </fieldset>
      <Mapping
        draft={draft.mapping}
        problems={tried ? unmapped : {}}
        set={(mapping) => set({ mapping })}
      />
      <fieldset className={column}>
        <legend className={group}>Closing and reopening</legend>
        <div>
          {toggle('auto_close_resolved')}
          {toggle('allow_lower_only_writeback')}
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          {list('close_transitions')}
          {list('reopen_transitions')}
          {number('reopen_window_days')}
        </div>
      </fieldset>
      <fieldset className={column}>
        <legend className={group}>Each run</legend>
        <div className="grid gap-3 sm:grid-cols-2">
          {number('sync_interval_minutes')}
          {number('max_creates_per_run')}
          {number('max_description_chars')}
          {list('labels')}
        </div>
        {toggle('enabled')}
        <p className={hint}>In preview, a run stores its plan and writes nothing to Jira.</p>
      </fieldset>
      {save.feedback}
      <div className={bar}>
        <Button type="submit" variant="primary" busy={save.busy} busyLabel="Saving...">
          Save policy
        </Button>
        <Button variant="quiet" disabled={save.busy} onClick={close}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function Mapping({
  draft,
  problems,
  set,
}: {
  draft: MappingDraft;
  problems: Problems<MappingField>;
  set: (draft: MappingDraft) => void;
}): ReactNode {
  return (
    <fieldset className={column}>
      <legend className="mb-2 text-sm font-semibold">Jira fields (optional)</legend>
      <p className={hint + ' max-w-[70ch]'}>
        Give the custom field for each fact Jira should show, and the exact label of each option.
        Write id:10042 to name an option by its ID. Each preview checks them against Jira.
      </p>
      {FACTS.map((fact, position) => {
        const filled = draft.field[fact].trim() !== '';
        return (
          <div key={fact} className="flex flex-col gap-3">
            <div className="sm:w-1/2 sm:pr-1.5">
              <TextField
                title={`${FACT_TEXT[fact].title} field`}
                help={FACT_TEXT[fact].help}
                value={draft.field[fact]}
                max={40}
                placeholder={`customfield_${String(10_050 + position)}`}
                problem={problems[fact]}
                set={(text) => set({ ...draft, field: { ...draft.field, [fact]: text } })}
              />
            </div>
            {fact === 'squad' && (filled || draft.squads !== '') ? (
              <Lines
                title="Squad options"
                help="One owner per line, such as payments = Payments Squad."
                value={draft.squads}
                problem={problems.squads}
                placeholder="payments = Payments Squad"
                set={(squads) => set({ ...draft, squads })}
              />
            ) : null}
            {isSelect(fact) &&
            (filled || Object.values(draft.options[fact]).some((text) => text !== '')) ? (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                {SELECT_OPTIONS[fact].map((name) => (
                  <TextField
                    key={name}
                    title={`${FACT_TEXT[fact].title}: ${label(name)}`}
                    value={draft.options[fact][name] ?? ''}
                    max={262}
                    problem={problems[`${fact}.${name}`]}
                    set={(text) =>
                      set({
                        ...draft,
                        options: {
                          ...draft.options,
                          [fact]: { ...draft.options[fact], [name]: text },
                        },
                      })
                    }
                  />
                ))}
              </div>
            ) : null}
          </div>
        );
      })}
    </fieldset>
  );
}

function PolicyChoice({
  policies,
  chosen,
  choose,
}: {
  policies: readonly Policy[];
  chosen: string;
  choose: (id: string) => void;
}): ReactNode {
  return (
    <div className="w-full sm:w-64">
      <Choice
        title="Policy"
        value={chosen}
        options={[
          { value: '', name: 'All policies' },
          ...policies.map((policy) => ({ value: policy.id, name: policy.name.text })),
        ]}
        set={choose}
      />
    </div>
  );
}

const nameOf = (policies: readonly Policy[], id: string) =>
  policies.find((policy) => policy.id === id)?.name.text ?? 'A policy';

function Runs({
  admin,
  policies,
  chosen,
  choose,
  changed,
}: {
  admin: boolean;
  policies: readonly Policy[];
  chosen: string;
  choose: (id: string) => void;
  changed: () => void;
}): ReactNode {
  const [open, setOpen] = useState<Run | null>(null);
  const [notice, setNotice] = useState('');
  const list = useRows(
    'ticketing.runs_list',
    chosen === '' ? {} : { policy_id: chosen },
    runSchema
  );
  return (
    <section className={column} aria-label="Ticketing runs">
      <PolicyChoice policies={policies} chosen={chosen} choose={choose} />
      <Notice text={notice} />
      {list.state}
      {list.empty ? (
        <Empty>No runs yet. The worker runs each policy that is switched on.</Empty>
      ) : (
        <ul ref={list.pageStart} className={list.items.length === 0 ? 'hidden' : rows}>
          {list.items.map((run) => {
            const name = nameOf(policies, run.policy_id);
            return (
              <li key={run.id} className="flex flex-wrap items-start justify-between gap-3 p-4">
                <div className="flex min-w-0 flex-1 basis-64 flex-col gap-1.5">
                  <div className={bar}>
                    <h2 className="min-w-0 text-base font-semibold">{name}</h2>
                    <StatusPill tone={run.mode === 'live' ? 'signal' : 'neutral'}>
                      {run.mode === 'live' ? 'Live' : 'Preview'}
                    </StatusPill>
                    <StatusPill tone={RUN_TEXT[run.status].tone}>
                      {RUN_TEXT[run.status].title}
                    </StatusPill>
                    {run.field_check === 'failed' ? (
                      <StatusPill tone="stop">Fields do not match Jira</StatusPill>
                    ) : null}
                  </div>
                  <p>
                    <Text value={run.summary} />
                  </p>
                  <p className="text-muted">
                    {runCounts(run)}. {formatTime(run.started_at)}.
                  </p>
                  {run.unresolved_create_count === 0 ? null : (
                    <p className="text-danger">
                      {amount(run.unresolved_create_count)}{' '}
                      {run.unresolved_create_count === 1 ? 'ticket was' : 'tickets were'} sent and
                      never confirmed. Settle them under Tickets.
                    </p>
                  )}
                </div>
                <Button
                  aria-label={`Read the ${run.mode} run of ${name}, ${formatTime(run.started_at)}`}
                  onClick={() => {
                    setNotice('');
                    setOpen(run);
                  }}
                >
                  Read
                </Button>
              </li>
            );
          })}
        </ul>
      )}
      {list.pager}
      <Dialog
        open={open !== null}
        title={open?.mode === 'live' ? 'What the run did' : 'What a live run would do'}
        onClose={() => setOpen(null)}
      >
        {open === null ? null : (
          <RunDetail
            run={open}
            policy={policies.find((policy) => policy.id === open.policy_id) ?? null}
            admin={admin}
            close={() => setOpen(null)}
            approved={() => {
              setOpen(null);
              setNotice('The policy is live. Its next run writes to Jira.');
              list.reload();
              changed();
            }}
          />
        )}
      </Dialog>
    </section>
  );
}

function RunDetail({
  run,
  policy,
  admin,
  close,
  approved,
}: {
  run: Run;
  policy: Policy | null;
  admin: boolean;
  close: () => void;
  approved: () => void;
}): ReactNode {
  const list = useRows('ticketing.run_get', { run_id: run.id }, actionSchema);
  const coverage = run.coverage_status === null ? '' : COVERAGE_TEXT[run.coverage_status];
  return (
    <div className={column}>
      <div className="text-sm">
        <p className="font-semibold">{runCounts(run)}</p>
        <p className="[overflow-wrap:anywhere]">
          <Text value={run.summary} />
        </p>
        <p className="text-muted">
          {findings(run.finding_count)} in the inventory, {amount(run.tracked_count)} on tickets.{' '}
          {formatTime(run.started_at)}.
        </p>
        {coverage === '' ? null : <p className="text-warn">{coverage}</p>}
      </div>
      {run.field_problems.length === 0 ? null : (
        <div className="text-sm">
          <h3 className="font-medium text-danger">What does not match in Jira</h3>
          <ul className="list-disc pl-5 [overflow-wrap:anywhere]">
            {run.field_problems.map((problem) => (
              <li key={problem.text}>
                <Text value={problem} />
              </li>
            ))}
          </ul>
        </div>
      )}
      <Skipped counts={run.skipped_counts} />
      {list.state}
      {list.empty ? (
        <p className={hint}>Nothing to change in Jira.</p>
      ) : list.items.length === 0 ? null : (
        <ActionRows actions={list.items} />
      )}
      {list.pager}
      {admin &&
      policy !== null &&
      run.mode === 'preview' &&
      policy.mode === 'preview' &&
      (list.empty || list.items.length > 0) ? (
        <Approve run={run} policy={policy} done={approved} />
      ) : null}
      <div>
        <Button variant="quiet" onClick={close}>
          Close
        </Button>
      </div>
    </div>
  );
}

function Approve({ run, policy, done }: { run: Run; policy: Policy; done: () => void }): ReactNode {
  const { api } = useApp();
  const [read, setRead] = useState(false);
  const approve = useAction();
  const block = approvalBlock(policy, run);
  if (block !== null) return <p className="text-sm text-warn">{block}</p>;
  return (
    <section className={column} aria-label="Approve for live mode">
      <p className="text-sm">
        In live mode the worker creates, updates, closes and reopens tickets in {policy.project_key}{' '}
        by itself, for this plan and for every later one with the same settings.
      </p>
      <label className={check}>
        <input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} />I read
        the plan
      </label>
      {approve.error === 'conflict' ? (
        <p role="alert" className="text-sm text-danger">
          Not approved. The settings or the plan changed since this preview, the last preview failed
          or is over 7 days old, or another policy writes to this project or still has open tickets
          in it. Refresh and read the newest preview.
        </p>
      ) : (
        approve.feedback
      )}
      <div>
        <Button
          variant="primary"
          disabled={!read || approve.error === 'conflict'}
          busy={approve.busy}
          busyLabel="Approving..."
          onClick={() =>
            approve.run(async () => {
              await api.call(
                'ticketing.policy_mode_set',
                { policy_id: policy.id, mode: 'live', preview_run_id: run.id },
                policySchema
              );
              done();
            })
          }
        >
          Let it write to Jira
        </Button>
      </div>
    </section>
  );
}

function Outside({ href, children }: { href: string; children: ReactNode }): ReactNode {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      referrerPolicy="no-referrer"
      className="inline-flex items-center gap-1 text-accent underline underline-offset-2"
    >
      {children}
      <ArrowSquareOut size={14} aria-hidden />
    </a>
  );
}

function Tickets({
  admin,
  policies,
  chosen,
  choose,
}: {
  admin: boolean;
  policies: readonly Policy[];
  chosen: string;
  choose: (id: string) => void;
}): ReactNode {
  const [state, setState] = useState<TicketLink['state'] | ''>('');
  const [reading, setReading] = useState<TicketLink | null>(null);
  const [settling, setSettling] = useState<TicketLink | null>(null);
  const [excepting, setExcepting] = useState<TicketLink | null>(null);
  const [notice, setNotice] = useState('');
  const list = useRows(
    'ticketing.links_list',
    { ...(chosen === '' ? {} : { policy_id: chosen }), ...(state === '' ? {} : { state }) },
    linkSchema
  );
  const finish = (text: string) => {
    setSettling(null);
    setExcepting(null);
    setNotice(text);
    list.reload();
  };
  const open = (show: (link: TicketLink) => void, link: TicketLink) => () => {
    setNotice('');
    show(link);
  };
  return (
    <section className={column} aria-label="Tracked tickets">
      <div className="flex flex-wrap items-end gap-3">
        <PolicyChoice policies={policies} chosen={chosen} choose={choose} />
        <div className="w-full sm:w-56">
          <Choice
            title="State"
            value={state}
            options={[
              { value: '', name: 'All states' },
              ...TICKETING_SYNC_LINK_STATES.map((value) => ({
                value,
                name: LINK_TEXT[value].title,
              })),
            ]}
            set={setState}
          />
        </div>
      </div>
      <Notice text={notice} />
      {list.state}
      {list.empty ? (
        <Empty>
          {chosen === '' && state === ''
            ? 'No tickets yet. Only a live policy creates them.'
            : 'No tickets match this filter.'}
        </Empty>
      ) : (
        <ul ref={list.pageStart} className={list.items.length === 0 ? 'hidden' : rows}>
          {list.items.map((link) => (
            <TicketRow
              key={link.id}
              link={link}
              policy={nameOf(policies, link.policy_id)}
              read={open(setReading, link)}
              settle={admin && needsAnswer(link) ? open(setSettling, link) : null}
              except={admin ? open(setExcepting, link) : null}
            />
          ))}
        </ul>
      )}
      {list.pager}
      <Dialog
        open={reading !== null}
        title="Findings on this ticket"
        onClose={() => setReading(null)}
      >
        {reading === null ? null : <Findings link={reading} close={() => setReading(null)} />}
      </Dialog>
      <Dialog
        open={settling !== null}
        title="Does Jira have this ticket?"
        onClose={() => setSettling(null)}
      >
        {settling === null ? null : (
          <SettleForm link={settling} close={() => setSettling(null)} done={finish} />
        )}
      </Dialog>
      <Dialog open={excepting !== null} title="Risk exception" onClose={() => setExcepting(null)}>
        {excepting === null ? null : (
          <ExceptionForm link={excepting} close={() => setExcepting(null)} done={finish} />
        )}
      </Dialog>
    </section>
  );
}

const ticketName = (link: TicketLink) =>
  link.external_issue_key ?? `${link.group_label.text}, part ${String(link.part_index)}`;

function TicketRow({
  link,
  policy,
  read,
  settle,
  except,
}: {
  link: TicketLink;
  policy: string;
  read: () => void;
  settle: (() => void) | null;
  except: (() => void) | null;
}): ReactNode {
  const name = ticketName(link);
  const url = issueUrl(link);
  const excepted = underException(link, Date.now());
  const state = LINK_TEXT[link.state];
  return (
    <li className="flex flex-wrap items-start justify-between gap-3 p-4">
      <div className="flex min-w-0 flex-1 basis-64 flex-col gap-1.5">
        <div className={bar}>
          <h2 className="min-w-0 text-base font-semibold">
            <Text value={link.group_label} />
            {link.part_index > 1 ? ` (part ${String(link.part_index)})` : ''}
          </h2>
          <StatusPill tone={state.tone}>{state.title}</StatusPill>
          {excepted ? <StatusPill tone="signal">Risk exception</StatusPill> : null}
          {link.kev_flagged ? <StatusPill tone="stop">Known exploited</StatusPill> : null}
        </div>
        <div className={bar}>
          {url === null ? null : <Outside href={url}>{link.external_issue_key}</Outside>}
          <Mark value={link.synced_severity ?? link.original_severity} />
          <span className="text-muted">
            {link.synced_severity === null
              ? 'when it was found'
              : link.synced_severity === link.original_severity
                ? 'in Jira'
                : `in Jira, ${link.original_severity} when it was found`}
          </span>
        </div>
        {link.last_error === null ? null : (
          <p className="text-danger">
            <Text value={link.last_error} />
          </p>
        )}
        {link.manual_override_fields.length === 0 ? null : (
          <p className="text-muted">
            A person changed {link.manual_override_fields.join(', ')}, so nothing writes to{' '}
            {link.manual_override_fields.length === 1 ? 'it' : 'them'} again.
          </p>
        )}
        {excepted ? (
          <p className="text-muted">
            Under an exception{' '}
            {link.exception_until === null
              ? 'until someone ends it'
              : `until ${formatTime(link.exception_until)}`}
            .{link.exception_note === null ? '' : ' '}
            {link.exception_note === null ? null : <Text value={link.exception_note} />}
          </p>
        ) : null}
        <p className="text-muted">
          {policy}. Tracked since {formatTime(link.created_at)}.
          {link.closed_at === null ? '' : ` Closed ${formatTime(link.closed_at)}.`}
          {link.last_synced_at === null ? '' : ` Last read ${formatTime(link.last_synced_at)}.`}
        </p>
      </div>
      <div className={bar}>
        {settle === null ? null : (
          <Button variant="primary" aria-label={`Settle ${name}`} onClick={settle}>
            Settle
          </Button>
        )}
        <Button aria-label={`Findings on ${name}`} onClick={read}>
          Findings
        </Button>
        {except === null ? null : (
          <Button aria-label={`Risk exception for ${name}`} onClick={except}>
            Exception
          </Button>
        )}
      </div>
    </li>
  );
}

function Findings({ link, close }: { link: TicketLink; close: () => void }): ReactNode {
  const list = useRows('ticketing.items_list', { link_id: link.id }, itemSchema);
  return (
    <div className={column}>
      <p className={hint + ' [overflow-wrap:anywhere]'}>
        {ticketName(link)}. The ticket closes when each one is fixed or its resource is gone.
      </p>
      {list.state}
      {list.empty ? (
        <p className={hint}>No findings are stored for this ticket.</p>
      ) : (
        <ul ref={list.pageStart} className={list.items.length === 0 ? 'hidden' : rows}>
          {list.items.map((item) => (
            <FindingRow key={item.id} item={item} />
          ))}
        </ul>
      )}
      {list.pager}
      <div>
        <Button variant="quiet" onClick={close}>
          Close
        </Button>
      </div>
    </div>
  );
}

function FindingRow({ item }: { item: Item }): ReactNode {
  const state = ITEM_TEXT[item.state];
  const fixes = [...item.fixed_versions, ...item.fixed_os_builds].map((fix) => fix.text);
  const change =
    SEVERITIES.indexOf(item.effective_severity ?? item.original_severity) -
    SEVERITIES.indexOf(item.original_severity);
  return (
    <li className="flex flex-col gap-1 px-3 py-2.5">
      <div className={bar}>
        <span className="font-medium">
          {item.vuln_id} in <Text value={item.package_name} />
        </span>
        <StatusPill tone={state.tone}>{state.title}</StatusPill>
      </div>
      <p>
        On <Text value={item.resource_name} />
        {item.location_path.text === '' ? '' : ', '}
        {item.location_path.text === '' ? null : <Text value={item.location_path} />}
      </p>
      <p className="text-muted">
        Installed {item.installed_versions.map((version) => version.text).join(', ')}.{' '}
        {fixes.length === 0 ? 'No fix is known.' : `Fixed in ${fixes.join(', ')}.`}{' '}
        {label(item.effective_severity ?? item.original_severity)}
        {change === 0 ? '' : `, ${change < 0 ? 'lowered' : 'up'} from ${item.original_severity}`}.
        First seen {item.first_detected}.
      </p>
      <p className="text-muted">Why: {reasonText(item.state_reason)}.</p>
      {item.superseded_at === null ? null : (
        <p className="text-muted">It came back later and is on a newer ticket.</p>
      )}
    </li>
  );
}

function SettleForm({
  link,
  close,
  done,
}: {
  link: TicketLink;
  close: () => void;
  done: (notice: string) => void;
}): ReactNode {
  const { api } = useApp();
  const name = useId();
  const [answer, setAnswer] = useState<'yes' | 'no' | ''>('');
  const [text, setText] = useState(link.external_issue_key ?? '');
  const [searched, setSearched] = useState(false);
  const [tried, setTried] = useState(false);
  const save = useAction();
  const key = issueKey(text);
  const problem =
    answer === ''
      ? 'Choose an answer.'
      : answer === 'yes' && key === null
        ? 'Use the key of the ticket, such as SEC-100.'
        : answer === 'no' && !searched
          ? 'Search Jira first. A wrong answer here makes a duplicate ticket.'
          : undefined;
  const pick = (value: 'yes' | 'no') => {
    save.reset();
    setTried(false);
    setAnswer(value);
  };
  function submit(event: FormEvent): void {
    event.preventDefault();
    setTried(true);
    if (problem !== undefined) return;
    save.run(async () => {
      await api.call(
        'ticketing.link_resolve',
        { link_id: link.id, issue_key: answer === 'yes' ? key : null },
        linkSchema
      );
      done(
        answer === 'yes'
          ? 'Saved. The next live run checks that ticket for its label and tracks it.'
          : 'Saved. The next live run creates the ticket if its findings are still affected.'
      );
    });
  }
  return (
    <form className={column} noValidate onSubmit={submit}>
      <p className="text-sm [overflow-wrap:anywhere]">
        {isElsewhere(link)
          ? `The connection of the policy now points at another Jira site than ${link.external_issue_key ?? 'this ticket'} is on, and that site has no ticket with the same key and label.`
          : link.state === 'missing'
            ? `Jira no longer shows ${link.external_issue_key ?? 'this ticket'} to the account of the connection. It may be deleted, moved, or hidden from that account.`
            : 'The ticket was sent to Jira and no answer came back, so Jira may already have it.'}{' '}
        The ticket carries the label <span className="font-mono">{link.marker}</span>.
      </p>
      <p className="text-sm">
        <Outside href={markerUrl(link)}>Search Jira for that label</Outside>
      </p>
      <fieldset>
        <legend className="mb-1 text-sm font-medium">What did you find?</legend>
        <label className={check}>
          <input type="radio" name={name} checked={answer === 'yes'} onChange={() => pick('yes')} />
          Jira has the ticket
        </label>
        <label className={check}>
          <input type="radio" name={name} checked={answer === 'no'} onChange={() => pick('no')} />
          Jira has no such ticket
        </label>
      </fieldset>
      {answer === 'yes' ? (
        <TextField
          title="Ticket key"
          value={text}
          max={30}
          placeholder="SEC-100"
          problem={tried ? problem : undefined}
          set={(value) => {
            save.reset();
            setText(value);
          }}
        />
      ) : null}
      {answer === 'no' ? (
        <label className={check}>
          <input
            type="checkbox"
            checked={searched}
            onChange={(e) => {
              save.reset();
              setSearched(e.target.checked);
            }}
          />
          I searched for the label and found nothing
        </label>
      ) : null}
      {tried && answer !== 'yes' ? <Problem id={`${name}-error`} text={problem} /> : null}
      {save.error === 'conflict' ? (
        <p role="alert" className="text-sm text-danger">
          Not saved. A run of the policy is under way, someone settled this ticket already, or
          another tracked ticket has that key. Refresh, then try again.
        </p>
      ) : (
        save.feedback
      )}
      <div className={bar}>
        <Button type="submit" variant="primary" busy={save.busy} busyLabel="Saving...">
          Save answer
        </Button>
        <Button variant="quiet" disabled={save.busy} onClick={close}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function ExceptionForm({
  link,
  close,
  done,
}: {
  link: TicketLink;
  close: () => void;
  done: (notice: string) => void;
}): ReactNode {
  const { api } = useApp();
  const id = useId();
  const now = new Date();
  const active = underException(link, now.getTime());
  const [day, setDay] = useState(
    active && link.exception_until !== null ? dayFrom(new Date(link.exception_until), 0) : ''
  );
  const [note, setNote] = useState(active ? (link.exception_note?.text ?? '') : '');
  const [tried, setTried] = useState(false);
  const save = useAction();
  const end = useAction();
  const wrong = exceptionProblem(day, now);
  const problem = tried ? wrong : undefined;
  const send = (excepted: boolean) =>
    api.call(
      'ticketing.link_exception_set',
      {
        link_id: link.id,
        excepted,
        until: excepted && day !== '' ? endOfDay(day).toISOString() : null,
        note: excepted && note.trim() !== '' ? note.trim() : null,
      },
      linkSchema
    );
  function submit(event: FormEvent): void {
    event.preventDefault();
    setTried(true);
    if (wrong !== undefined) return;
    save.run(async () => {
      await send(true);
      done('Exception saved.');
    });
  }
  return (
    <form className={column} noValidate onSubmit={submit}>
      <p className="text-sm [overflow-wrap:anywhere]">
        {ticketName(link)}. During an exception its severity is left alone and new findings go on
        another ticket. It still closes when every finding on it is fixed.
      </p>
      <Field label="Last day (optional)" htmlFor={`${id}-day`} hint="Empty means until you end it.">
        <input
          id={`${id}-day`}
          type="date"
          className={INPUT}
          value={day}
          min={dayFrom(now, 0)}
          aria-invalid={problem !== undefined}
          aria-describedby={problem === undefined ? undefined : `${id}-day-error`}
          onChange={(e) => {
            save.reset();
            setDay(e.target.value);
          }}
        />
        <Problem id={`${id}-day-error`} text={problem} />
      </Field>
      <Field label="Note (optional)" htmlFor={`${id}-note`}>
        <textarea
          id={`${id}-note`}
          rows={3}
          maxLength={1000}
          className={INPUT + ' ph-no-capture py-2'}
          value={note}
          onChange={(e) => {
            save.reset();
            setNote(e.target.value);
          }}
        />
      </Field>
      {save.feedback}
      {end.feedback}
      <div className={bar}>
        <Button
          type="submit"
          variant="primary"
          busy={save.busy}
          busyLabel="Saving..."
          disabled={end.busy}
        >
          {active ? 'Save exception' : 'Put under an exception'}
        </Button>
        {active ? (
          <Button
            variant="danger"
            busy={end.busy}
            busyLabel="Ending..."
            disabled={save.busy}
            onClick={() =>
              end.run(async () => {
                await send(false);
                done('Exception ended.');
              })
            }
          >
            End exception
          </Button>
        ) : null}
        <Button variant="quiet" disabled={save.busy || end.busy} onClick={close}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
