// License policies, ignore rules and a check of a license or a stored SBOM against them.
import { ArrowClockwise, Plus } from '@phosphor-icons/react';
import {
  DISTRIBUTION_CONTEXTS,
  LICENSE_POLICY_ACTIONS,
  LICENSE_POLICY_SCOPES,
  LICENSE_TARGET_STAGES,
  LICENSE_TIERS,
  type LicensePolicyAction,
  type LicenseTier,
} from '@panoptes/core';
import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import type { ApiClient } from '../api.js';
import { pageOf } from '../api.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import {
  ACTION_TEXT,
  ACTION_TONE,
  BUILT_IN_ACTIONS,
  CONTEXT_TEXT,
  type Evaluation,
  type Policy,
  type PolicyDraft,
  type PolicyField,
  type Problems,
  RULE_PATTERNS,
  RULE_PATTERN_TEXT,
  type Rule,
  type RuleDraft,
  type RuleField,
  SCOPE_TEXT,
  SOURCE_TEXT,
  STAGE_TEXT,
  type Snapshot,
  TIER_TEXT,
  dayFrom,
  evaluationSchema,
  gapText,
  lastRuleDay,
  policiesSchema,
  policyDraft,
  policyInput,
  policyProblems,
  policySchema,
  ruleDraft,
  ruleInput,
  ruleProblems,
  ruleState,
  rulesSchema,
  serviceSchema,
  snapshotSchema,
  verdictOf,
  whyText,
  withContext,
} from './licenses-model.js';
import { KpiStrip, StatusPill, loadAllRepos } from './parity-ui.js';
import { ack, bar, check, column, hint, rows, useAction } from './workflow-ui.js';
import './parity.css';

const REPO = z.object({ name: z.string() });
const servicePage = pageOf(serviceSchema);
type Service = z.output<typeof serviceSchema>;

async function loadServices(api: ApiClient): Promise<Service[]> {
  const all: Service[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < 20; page += 1) {
    const found: z.output<typeof servicePage> = await api.call(
      'services.list',
      { filter: 'active', limit: 100, ...(cursor === null ? {} : { cursor }) },
      servicePage
    );
    all.push(...found.items);
    cursor = found.next_cursor;
    if (cursor === null) break;
  }
  return all;
}

const VIEWS = { policies: 'Policies', rules: 'Ignore rules', check: 'Check a license' } as const;
type View = keyof typeof VIEWS;

export function LicensesScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const admin = account.role === 'admin';
  const [view, setView] = useState<View>('policies');
  const policies = useLoad(
    () => api.call('licenses.policy_list', { include_inactive: true }, policiesSchema),
    `license-policies:${account.id}`,
    { keepOnReadFailure: true }
  );
  const rules = useLoad(
    () => api.call('licenses.ignore_list', { include_revoked: true }, rulesSchema),
    `license-rules:${account.id}`,
    { keepOnReadFailure: true }
  );
  const services = useLoad(() => loadServices(api), `license-services:${account.id}`);
  const repos = useLoad(() => loadAllRepos(api, REPO), `license-repos:${account.id}`);
  const stored = policies.data?.items ?? [];
  const active = (rules.data?.items ?? []).filter(
    (rule) => ruleState(rule, rules.data?.as_of ?? '') === 'active'
  );
  const soon = Date.parse(rules.data?.as_of ?? '') + 14 * 86_400_000;
  const known = {
    repos: (repos.data ?? []).map((repo) => repo.name),
    services: services.data ?? [],
  };
  return (
    <div className="parity-page">
      <ScreenHeader title="Licenses">
        <Button
          busy={policies.loading || rules.loading}
          busyLabel="Refreshing..."
          onClick={() => {
            policies.reload();
            rules.reload();
            services.reload();
            repos.reload();
          }}
        >
          <ArrowClockwise size={16} aria-hidden />
          Refresh
        </Button>
      </ScreenHeader>
      <p className="max-w-[70ch] text-sm text-muted">
        Policies decide which open source licenses may ship. Scans, SBOM checks and the pull request
        gate all use them.{admin ? '' : ' Only administrators can change them.'}
      </p>
      <KpiStrip
        label="License policy summary"
        items={[
          {
            term: 'Policies on',
            value: policies.data ? stored.filter((policy) => policy.active).length : '-',
          },
          { term: 'Rules in force', value: rules.data ? active.length : '-' },
          {
            term: 'Ending in 14 days',
            value: rules.data
              ? active.filter((rule) => Date.parse(rule.expires_at) <= soon).length
              : '-',
          },
          {
            term: 'Rules never matched',
            value: rules.data ? active.filter((rule) => rule.zero_match_warning).length : '-',
          },
        ]}
      />
      <div className="parity-segments self-start" role="group" aria-label="License views">
        {(Object.keys(VIEWS) as View[]).map((key) => (
          <button key={key} type="button" aria-pressed={view === key} onClick={() => setView(key)}>
            {VIEWS[key]}
          </button>
        ))}
      </div>
      {view === 'policies' ? (
        policies.error && !policies.data ? (
          <ErrorNotice
            code={policies.error}
            surface="page"
            capability="licenses.policy_list"
            analytics={analytics}
          />
        ) : (
          <Policies
            policies={policies.data ? stored : null}
            admin={admin}
            known={known}
            saved={policies.reload}
          />
        )
      ) : view === 'rules' ? (
        rules.error && !rules.data ? (
          <ErrorNotice
            code={rules.error}
            surface="page"
            capability="licenses.ignore_list"
            analytics={analytics}
          />
        ) : (
          <Rules
            rules={rules.data}
            policies={stored}
            admin={admin}
            known={known}
            changed={rules.reload}
          />
        )
      ) : (
        <Check known={known} />
      )}
    </div>
  );
}

interface Known {
  readonly repos: readonly string[];
  readonly services: readonly Service[];
}

function nameOf(policy: Pick<Policy, 'scope_kind' | 'scope_target'>, known: Known): string {
  if (policy.scope_kind === 'org') return 'Organization';
  if (policy.scope_kind === 'repo') return policy.scope_target;
  return (
    known.services.find((service) => service.id === policy.scope_target)?.name.text ??
    `Service ${shortId(policy.scope_target)}`
  );
}

function Tiers({ actions }: { actions: Record<LicenseTier, LicensePolicyAction> }): ReactNode {
  return (
    <dl className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-3 xl:grid-cols-6">
      {LICENSE_TIERS.map((tier) => (
        <div key={tier} className="flex min-w-0 flex-col items-start gap-1">
          <dt className="text-xs text-muted">{TIER_TEXT[tier].title}</dt>
          <dd>
            <StatusPill tone={ACTION_TONE[actions[tier]]}>{ACTION_TEXT[actions[tier]]}</StatusPill>
          </dd>
        </div>
      ))}
    </dl>
  );
}

function Names({ title, entries }: { title: string; entries: readonly string[] }): ReactNode {
  if (entries.length === 0) return null;
  return (
    <p className="text-sm">
      <span className="text-muted">{title}:</span> {entries.slice(0, 8).join(', ')}
      {entries.length > 8 ? ` and ${String(entries.length - 8)} more` : ''}
    </p>
  );
}

function Policies({
  policies,
  admin,
  known,
  saved,
}: {
  policies: readonly Policy[] | null;
  admin: boolean;
  known: Known;
  saved: () => void;
}): ReactNode {
  const [editing, setEditing] = useState<Policy | 'new' | null>(null);
  const [notice, setNotice] = useState('');
  if (policies === null)
    return (
      <p role="status" className={hint}>
        Loading policies...
      </p>
    );
  const org = policies.find((policy) => policy.scope_kind === 'org') ?? null;
  return (
    <section className={column} aria-label="License policies">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className={hint + ' max-w-[70ch]'}>
          The most specific policy decides alone: a service&apos;s, then the repository&apos;s, then
          the organization&apos;s.
        </p>
        {admin ? (
          <Button variant="primary" onClick={() => setEditing('new')}>
            <Plus size={16} aria-hidden />
            New policy
          </Button>
        ) : null}
      </div>
      {notice ? (
        <p role="status" className="text-sm text-success">
          {notice}
        </p>
      ) : null}
      <ul className={rows}>
        {org?.active === true ? null : (
          <li className="flex flex-col gap-3 p-4">
            <div className={bar}>
              <h2 className="text-base font-semibold">Built-in policy</h2>
              <StatusPill tone="go">On</StatusPill>
            </div>
            <p className={hint}>
              Applies wherever no other policy is on. It treats software as shipped to customers,
              which restricts the most.
            </p>
            <Tiers actions={BUILT_IN_ACTIONS} />
          </li>
        )}
        {policies.map((policy) => (
          <li key={policy.id} className="flex flex-col gap-3 p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex min-w-0 flex-col gap-1">
                <div className={bar}>
                  <h2 className="min-w-0 text-base font-semibold [overflow-wrap:anywhere]">
                    {nameOf(policy, known)}
                  </h2>
                  <StatusPill tone={policy.active ? 'go' : 'neutral'}>
                    {policy.active ? 'On' : 'Off'}
                  </StatusPill>
                </div>
                <p className={hint}>
                  {policy.scope_kind === 'org' ? '' : `${SCOPE_TEXT[policy.scope_kind]}. `}
                  {CONTEXT_TEXT[policy.distribution_context]}. Changed{' '}
                  {formatTime(policy.updated_at)}.
                </p>
              </div>
              {admin ? (
                <Button
                  aria-label={`Edit the policy for ${nameOf(policy, known)}`}
                  onClick={() => setEditing(policy)}
                >
                  Edit
                </Button>
              ) : null}
            </div>
            <Tiers actions={policy.tier_actions} />
            <div className="flex flex-col gap-1 empty:hidden">
              <Names title="Always allowed" entries={policy.allow_licenses} />
              <Names title="Always denied" entries={policy.deny_licenses} />
              <Names title="Own packages" entries={policy.first_party_packages} />
            </div>
            {policy.notes ? (
              <p className={hint}>
                <Text value={policy.notes} />
              </p>
            ) : null}
          </li>
        ))}
      </ul>
      <Dialog
        open={editing !== null}
        title={
          editing === null || editing === 'new'
            ? 'New license policy'
            : `Policy for ${nameOf(editing, known)}`
        }
        onClose={() => setEditing(null)}
      >
        {editing === null ? null : (
          <PolicyForm
            stored={editing === 'new' ? null : editing}
            policies={policies}
            known={known}
            close={() => setEditing(null)}
            done={(policy) => {
              setEditing(null);
              setNotice(`Policy saved for ${nameOf(policy, known)}.`);
              saved();
            }}
          />
        )}
      </Dialog>
    </section>
  );
}

function Problem({ id, text }: { id: string; text: string | undefined }): ReactNode {
  return text === undefined ? null : (
    <p id={id} role="alert" className="text-xs text-danger [overflow-wrap:anywhere]">
      {text}
    </p>
  );
}

function Lines({
  title,
  help,
  value,
  problem,
  set,
}: {
  title: string;
  help: string;
  value: string;
  problem: string | undefined;
  set: (value: string) => void;
}): ReactNode {
  const id = useId();
  return (
    <Field label={title} htmlFor={id} hint={help}>
      <textarea
        id={id}
        rows={3}
        className={INPUT + ' ph-no-capture py-2 font-mono'}
        value={value}
        spellCheck={false}
        aria-invalid={problem !== undefined}
        aria-describedby={problem === undefined ? undefined : `${id}-error`}
        onChange={(e) => set(e.target.value)}
      />
      <Problem id={`${id}-error`} text={problem} />
    </Field>
  );
}

function PolicyForm({
  stored,
  policies,
  known,
  close,
  done,
}: {
  stored: Policy | null;
  policies: readonly Policy[];
  known: Known;
  close: () => void;
  done: (policy: Policy) => void;
}): ReactNode {
  const { api } = useApp();
  const id = useId();
  const org = policies.find((policy) => policy.scope_kind === 'org') ?? null;
  const [draft, setDraft] = useState<PolicyDraft>(() => {
    const start = policyDraft(stored, org);
    return stored === null && org !== null
      ? { ...start, scope_kind: 'repo', scope_target: '' }
      : start;
  });
  const [tried, setTried] = useState(false);
  const save = useAction();
  const found: Problems<PolicyField> = policyProblems(draft, stored === null ? policies : []);
  const shown: Problems<PolicyField> = tried ? found : {};
  const set = (change: Partial<PolicyDraft>) => {
    save.reset();
    setDraft((value) => ({ ...value, ...change }));
  };
  function submit(event: FormEvent): void {
    event.preventDefault();
    setTried(true);
    if (Object.keys(found).length > 0) return;
    save.run(async () => {
      done(await api.call('licenses.policy_upsert', policyInput(draft), policySchema));
    });
  }
  const scopes = LICENSE_POLICY_SCOPES.filter((kind) => kind !== 'org' || org === null);
  const taken = new Set(
    policies
      .filter((policy) => policy.scope_kind === draft.scope_kind)
      .map((policy) => policy.scope_target.toLowerCase())
  );
  const targets =
    draft.scope_kind === 'repo'
      ? known.repos.map((name) => ({ value: name, name }))
      : known.services.map((service) => ({ value: service.id, name: service.name.text }));
  return (
    <form className={column} noValidate onSubmit={submit}>
      {stored === null ? (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Applies to" htmlFor={`${id}-kind`}>
            <select
              id={`${id}-kind`}
              className={INPUT}
              value={draft.scope_kind}
              onChange={(e) => {
                const kind = z.enum(LICENSE_POLICY_SCOPES).parse(e.target.value);
                set({ scope_kind: kind, scope_target: kind === 'org' ? '*' : '' });
              }}
            >
              {scopes.map((kind) => (
                <option key={kind} value={kind}>
                  {SCOPE_TEXT[kind]}
                </option>
              ))}
            </select>
          </Field>
          {draft.scope_kind === 'org' ? null : (
            <Field label={SCOPE_TEXT[draft.scope_kind]} htmlFor={`${id}-target`}>
              <select
                id={`${id}-target`}
                className={INPUT + ' ph-no-capture'}
                value={draft.scope_target}
                aria-invalid={shown.scope_target !== undefined}
                aria-describedby={
                  shown.scope_target === undefined ? undefined : `${id}-target-error`
                }
                onChange={(e) => set({ scope_target: e.target.value })}
              >
                <option value="">
                  {targets.length === 0 ? 'None on this desk yet' : 'Choose one'}
                </option>
                {targets.map((target) => (
                  <option
                    key={target.value}
                    value={target.value}
                    disabled={taken.has(target.value.toLowerCase())}
                  >
                    {target.name}
                    {taken.has(target.value.toLowerCase()) ? ' (has a policy)' : ''}
                  </option>
                ))}
              </select>
              <Problem
                id={`${id}-target-error`}
                text={
                  shown.scope_target === undefined || draft.scope_target !== ''
                    ? shown.scope_target
                    : `Choose a ${draft.scope_kind === 'repo' ? 'repository' : 'service'}.`
                }
              />
            </Field>
          )}
        </div>
      ) : null}
      {draft.scope_kind === 'service' ? (
        <p className={hint}>
          This replaces the repository policy for the service, so check that it is not looser.
        </p>
      ) : null}
      <Field
        label="How the software is used"
        htmlFor={`${id}-context`}
        hint="Changing this moves the actions below that you have not set yourself."
      >
        <select
          id={`${id}-context`}
          className={INPUT}
          value={draft.distribution_context}
          onChange={(e) => {
            save.reset();
            const next = z.enum(DISTRIBUTION_CONTEXTS).parse(e.target.value);
            setDraft((value) => withContext(value, next));
          }}
        >
          {DISTRIBUTION_CONTEXTS.map((context) => (
            <option key={context} value={context}>
              {CONTEXT_TEXT[context]}
            </option>
          ))}
        </select>
      </Field>
      <fieldset className="grid gap-3 sm:grid-cols-2">
        <legend className="mb-2 text-sm font-semibold">What happens to each kind of license</legend>
        {LICENSE_TIERS.map((tier) => (
          <Field
            key={tier}
            label={TIER_TEXT[tier].title}
            htmlFor={`${id}-${tier}`}
            hint={TIER_TEXT[tier].examples}
          >
            <select
              id={`${id}-${tier}`}
              className={INPUT}
              value={draft.tier_actions[tier]}
              onChange={(e) =>
                set({
                  tier_actions: {
                    ...draft.tier_actions,
                    [tier]: z.enum(LICENSE_POLICY_ACTIONS).parse(e.target.value),
                  },
                })
              }
            >
              {LICENSE_POLICY_ACTIONS.map((action) => (
                <option key={action} value={action}>
                  {ACTION_TEXT[action]}
                </option>
              ))}
            </select>
          </Field>
        ))}
      </fieldset>
      <Lines
        title="Always allow (optional)"
        help="One license per line, such as LGPL-3.0-only."
        value={draft.allow}
        problem={shown.allow}
        set={(allow) => set({ allow })}
      />
      <Lines
        title="Always deny (optional)"
        help="One license per line. GPL-* covers every GPL version."
        value={draft.deny}
        problem={shown.deny}
        set={(deny) => set({ deny })}
      />
      <Lines
        title="Your own packages (optional)"
        help="One name or pattern per line, such as @acme/*. These may have no license."
        value={draft.first_party}
        problem={shown.first_party}
        set={(first_party) => set({ first_party })}
      />
      <Field label="Notes (optional)" htmlFor={`${id}-notes`}>
        <textarea
          id={`${id}-notes`}
          rows={2}
          maxLength={1000}
          className={INPUT + ' ph-no-capture py-2'}
          value={draft.notes}
          onChange={(e) => set({ notes: e.target.value })}
        />
      </Field>
      <label className={check}>
        <input
          type="checkbox"
          checked={draft.active}
          onChange={(e) => set({ active: e.target.checked })}
        />
        Use this policy
      </label>
      {draft.active ? null : (
        <p className={hint}>While it is off, the next broader policy decides.</p>
      )}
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

const RULE_FILTERS = {
  active: 'In force',
  expired: 'Ended',
  revoked: 'Revoked',
  all: 'All rules',
} as const;
type RuleFilter = keyof typeof RULE_FILTERS;

function Rules({
  rules,
  policies,
  admin,
  known,
  changed,
}: {
  rules: z.output<typeof rulesSchema> | null;
  policies: readonly Policy[];
  admin: boolean;
  known: Known;
  changed: () => void;
}): ReactNode {
  const { api } = useApp();
  const id = useId();
  const [filter, setFilter] = useState<RuleFilter>('active');
  const [adding, setAdding] = useState(false);
  const [asked, setAsked] = useState<string | null>(null);
  const revoke = useAction();
  if (rules === null)
    return (
      <p role="status" className={hint}>
        Loading rules...
      </p>
    );
  const shown = rules.items.filter(
    (rule) => filter === 'all' || ruleState(rule, rules.as_of) === filter
  );
  return (
    <section className={column} aria-label="License ignore rules">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="w-48">
          <Field label="Show" htmlFor={id}>
            <select
              id={id}
              className={INPUT}
              value={filter}
              onChange={(e) => setFilter(e.target.value as RuleFilter)}
            >
              {(Object.keys(RULE_FILTERS) as RuleFilter[]).map((key) => (
                <option key={key} value={key}>
                  {RULE_FILTERS[key]}
                </option>
              ))}
            </select>
          </Field>
        </div>
        {admin ? (
          <Button
            variant="primary"
            onClick={() => {
              revoke.reset();
              setAdding(true);
            }}
          >
            <Plus size={16} aria-hidden />
            New rule
          </Button>
        ) : null}
      </div>
      {revoke.feedback}
      {shown.length === 0 ? (
        <p className="rounded-[var(--radius-control)] border border-line bg-surface p-4 text-sm text-muted">
          {rules.items.length === 0
            ? 'No rules yet. A rule waives one license decision you have already made.'
            : 'No rules match this filter.'}
        </p>
      ) : (
        <ul className={rows}>
          {shown.map((rule) => (
            <RuleRow
              key={rule.id}
              rule={rule}
              asOf={rules.as_of}
              policy={policies.find((policy) => policy.id === rule.policy_id) ?? null}
              known={known}
              admin={admin}
              asked={asked === rule.id}
              busy={revoke.busy}
              ask={(open) => setAsked(open ? rule.id : null)}
              revoke={() =>
                revoke.run(async () => {
                  await api.call('licenses.ignore_revoke', { id: rule.id }, ack);
                  setAsked(null);
                  changed();
                  return 'Rule revoked. The next scan reports what it was hiding.';
                })
              }
            />
          ))}
        </ul>
      )}
      <Dialog open={adding} title="New ignore rule" onClose={() => setAdding(false)}>
        {adding ? (
          <RuleForm
            policies={policies}
            known={known}
            close={() => setAdding(false)}
            done={() => {
              setAdding(false);
              setFilter('active');
              revoke.announce('Rule added. It applies from the next scan.');
              changed();
            }}
          />
        ) : null}
      </Dialog>
    </section>
  );
}

function RuleRow({
  rule,
  asOf,
  policy,
  known,
  admin,
  asked,
  busy,
  ask,
  revoke,
}: {
  rule: Rule;
  asOf: string;
  policy: Policy | null;
  known: Known;
  admin: boolean;
  asked: boolean;
  busy: boolean;
  ask: (open: boolean) => void;
  revoke: () => void;
}): ReactNode {
  const state = ruleState(rule, asOf);
  const criteria = RULE_PATTERNS.filter((name) => rule[name] !== null);
  const title = criteria.map((name) => `${RULE_PATTERN_TEXT[name]} ${rule[name] ?? ''}`).join(', ');
  return (
    <li className="flex flex-wrap items-start justify-between gap-3 p-4">
      <div className="flex min-w-0 flex-1 basis-72 flex-col gap-2">
        <div className={bar}>
          <h2 className="min-w-0 text-sm font-semibold [overflow-wrap:anywhere]">{title}</h2>
          <StatusPill tone={state === 'active' ? 'go' : 'neutral'}>
            {state === 'active' ? 'In force' : state === 'expired' ? 'Ended' : 'Revoked'}
          </StatusPill>
          {rule.zero_match_warning ? <StatusPill tone="warn">Never matched</StatusPill> : null}
        </div>
        <p>
          <Text value={rule.rationale} />
        </p>
        <p className="text-xs text-muted">
          {STAGE_TEXT[rule.target_stage]}.
          {rule.policy_id === null
            ? ''
            : ` Only under the policy for ${policy ? nameOf(policy, known) : shortId(rule.policy_id)}.`}
          {rule.ticket_ref ? (
            <>
              {' '}
              Ticket <Text value={rule.ticket_ref} />.
            </>
          ) : null}
          {rule.approved_by ? (
            <>
              {' '}
              Approved by <Text value={rule.approved_by} />.
            </>
          ) : null}
        </p>
        <p className="text-xs text-muted">
          {rule.revoked_at === null
            ? `${state === 'expired' ? 'Ended' : 'Ends'} ${formatTime(rule.expires_at)}`
            : `Revoked ${formatTime(rule.revoked_at)}`}
          .{' '}
          {rule.hit_count === 0
            ? 'No scan has matched it.'
            : `Matched ${String(rule.hit_count)} ${rule.hit_count === 1 ? 'time' : 'times'}, last ${formatTime(rule.last_hit_at)}.`}
          {rule.zero_match_warning
            ? ' The registry check read every package it could match and found none.'
            : ''}
        </p>
      </div>
      {admin && rule.revoked_at === null ? (
        asked ? (
          <div className={bar}>
            <Button variant="danger" busy={busy} busyLabel="Revoking..." onClick={revoke}>
              Confirm revoke
            </Button>
            <Button variant="quiet" disabled={busy} onClick={() => ask(false)}>
              Keep
            </Button>
          </div>
        ) : (
          <Button aria-label={`Revoke the rule for ${title}`} onClick={() => ask(true)}>
            Revoke
          </Button>
        )
      ) : null}
    </li>
  );
}

const PATTERN_HELP: Record<(typeof RULE_PATTERNS)[number], string> = {
  package_pattern: 'A name, or a pattern such as acme-*.',
  license_pattern: 'One license, such as LGPL-2.1-only.',
  ecosystem: 'Such as npm, pypi, cargo, golang or maven.',
  repo_pattern: 'A name, or a pattern such as acme/*.',
  path_pattern: 'Applies when every copy of the package is under it.',
};

function RuleForm({
  policies,
  known,
  close,
  done,
}: {
  policies: readonly Policy[];
  known: Known;
  close: () => void;
  done: () => void;
}): ReactNode {
  const { api } = useApp();
  const id = useId();
  const [now] = useState(() => new Date());
  const [draft, setDraft] = useState<RuleDraft>(() => ruleDraft(now));
  const [tried, setTried] = useState(false);
  const save = useAction();
  const found: Problems<RuleField> = ruleProblems(draft, now);
  const shown: Problems<RuleField> = tried ? found : {};
  const set = (change: Partial<RuleDraft>) => {
    save.reset();
    setDraft((value) => ({ ...value, ...change }));
  };
  function submit(event: FormEvent): void {
    event.preventDefault();
    setTried(true);
    if (Object.keys(found).length > 0) return;
    save.run(async () => {
      await api.call('licenses.ignore_upsert', ruleInput(draft), ack);
      done();
    });
  }
  const wired = (field: RuleField) => ({
    'aria-invalid': shown[field] !== undefined,
    'aria-describedby': shown[field] === undefined ? undefined : `${id}-${field}-error`,
  });
  return (
    <form className={column} noValidate onSubmit={submit}>
      <p className={hint}>
        Fill in only what you mean to waive. Everything you fill in has to match.
      </p>
      <div className="grid gap-3 sm:grid-cols-2">
        {RULE_PATTERNS.map((name) => (
          <Field
            key={name}
            label={`${RULE_PATTERN_TEXT[name]} (optional)`}
            htmlFor={`${id}-${name}`}
            hint={PATTERN_HELP[name]}
          >
            <input
              id={`${id}-${name}`}
              className={INPUT + ' ph-no-capture'}
              autoComplete="off"
              spellCheck={false}
              maxLength={name === 'path_pattern' ? 300 : name === 'ecosystem' ? 64 : 200}
              value={draft[name]}
              onChange={(e) => set({ [name]: e.target.value })}
              {...wired(name)}
            />
            <Problem id={`${id}-${name}-error`} text={shown[name]} />
          </Field>
        ))}
        <Field label="Where it applies" htmlFor={`${id}-stage`}>
          <select
            id={`${id}-stage`}
            className={INPUT}
            value={draft.target_stage}
            onChange={(e) =>
              set({ target_stage: z.enum(LICENSE_TARGET_STAGES).parse(e.target.value) })
            }
          >
            {LICENSE_TARGET_STAGES.map((stage) => (
              <option key={stage} value={stage}>
                {STAGE_TEXT[stage]}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <Problem id={`${id}-scope-error`} text={shown.scope} />
      <Field label="Why this is acceptable" htmlFor={`${id}-rationale`}>
        <textarea
          id={`${id}-rationale`}
          rows={3}
          required
          maxLength={2000}
          className={INPUT + ' ph-no-capture py-2'}
          value={draft.rationale}
          onChange={(e) => set({ rationale: e.target.value })}
          {...wired('rationale')}
        />
        <Problem id={`${id}-rationale-error`} text={shown.rationale} />
      </Field>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Last day" htmlFor={`${id}-expires`} hint="At most a year ahead.">
          <input
            id={`${id}-expires`}
            type="date"
            required
            className={INPUT}
            min={dayFrom(now, 0)}
            max={lastRuleDay(now)}
            value={draft.expires_on}
            onChange={(e) => set({ expires_on: e.target.value })}
            {...wired('expires_on')}
          />
          <Problem id={`${id}-expires_on-error`} text={shown.expires_on} />
        </Field>
        <Field label="Only under this policy (optional)" htmlFor={`${id}-policy`}>
          <select
            id={`${id}-policy`}
            className={INPUT + ' ph-no-capture'}
            value={draft.policy_id}
            onChange={(e) => set({ policy_id: e.target.value })}
          >
            <option value="">Any policy</option>
            {policies.map((policy) => (
              <option key={policy.id} value={policy.id}>
                {nameOf(policy, known)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Ticket (optional)" htmlFor={`${id}-ticket`}>
          <input
            id={`${id}-ticket`}
            className={INPUT + ' ph-no-capture'}
            autoComplete="off"
            maxLength={120}
            value={draft.ticket_ref}
            onChange={(e) => set({ ticket_ref: e.target.value })}
          />
        </Field>
        <Field label="Approved by (optional)" htmlFor={`${id}-approver`}>
          <input
            id={`${id}-approver`}
            className={INPUT + ' ph-no-capture'}
            autoComplete="off"
            maxLength={200}
            value={draft.approved_by}
            onChange={(e) => set({ approved_by: e.target.value })}
          />
        </Field>
      </div>
      {save.feedback}
      <div className={bar}>
        <Button type="submit" variant="primary" busy={save.busy} busyLabel="Adding...">
          Add rule
        </Button>
        <Button variant="quiet" disabled={save.busy} onClick={close}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

const snapshotName = (snapshot: Snapshot): string =>
  [
    snapshot.repo ?? snapshot.image_ref ?? 'Unnamed source',
    snapshot.branch,
    `${String(snapshot.component_count)} packages`,
    formatTime(snapshot.created_at),
  ]
    .filter((part) => part !== null)
    .join(', ');

function Check({ known }: { known: Known }): ReactNode {
  const { api, analytics } = useApp();
  const id = useId();
  const [source, setSource] = useState<'text' | 'sbom'>('text');
  const [license, setLicense] = useState('');
  const [name, setName] = useState('');
  const [repo, setRepo] = useState('');
  const [service, setService] = useState('');
  const [context, setContext] = useState('');
  const [snapshot, setSnapshot] = useState('');
  const [result, setResult] = useState<Evaluation | null>(null);
  const judge = useAction();
  const snapshots = useLoad(
    () => api.call('sbom.snapshots_list', { limit: 100 }, pageOf(snapshotSchema)),
    'license-snapshots',
    { enabled: source === 'sbom' }
  );
  const lists = (snapshots.data?.items ?? []).filter((item) => !item.format.startsWith('cbom'));
  const change = (apply: () => void) => {
    apply();
    judge.reset();
    setResult(null);
  };
  const ready = source === 'text' ? license.trim() !== '' : snapshot !== '';
  function submit(event: FormEvent): void {
    event.preventDefault();
    if (!ready) return;
    setResult(null);
    judge.run(async () => {
      const subject =
        source === 'sbom'
          ? { sbom_snapshot_id: snapshot }
          : {
              ...(repo === '' ? {} : { repo }),
              components: [
                { name: name.trim() || 'example', version: '', license: license.trim() },
              ],
            };
      setResult(
        await api.call(
          'licenses.evaluate_sbom',
          {
            ...subject,
            ...(service === '' ? {} : { service_id: service }),
            ...(context === '' ? {} : { distribution_context: context }),
          },
          evaluationSchema
        )
      );
    });
  }
  return (
    <section className={column} aria-label="Check a license">
      <form className="parity-panel" onSubmit={submit}>
        <p className={hint}>Nothing is saved, and this does not count as a match for a rule.</p>
        <div className="grid min-w-0 gap-3 sm:grid-cols-2 xl:grid-cols-3">
          <Field label="What to check" htmlFor={`${id}-source`}>
            <select
              id={`${id}-source`}
              className={INPUT}
              value={source}
              onChange={(e) => change(() => setSource(e.target.value === 'sbom' ? 'sbom' : 'text'))}
            >
              <option value="text">One license</option>
              <option value="sbom">A stored SBOM</option>
            </select>
          </Field>
          {source === 'text' ? (
            <>
              <Field
                label="License"
                htmlFor={`${id}-license`}
                hint="An SPDX expression, or the text a package declares."
              >
                <input
                  id={`${id}-license`}
                  required
                  maxLength={4000}
                  autoComplete="off"
                  spellCheck={false}
                  className={INPUT + ' ph-no-capture'}
                  value={license}
                  onChange={(e) => change(() => setLicense(e.target.value))}
                />
              </Field>
              <Field
                label="Package (optional)"
                htmlFor={`${id}-package`}
                hint="Lets rules and your own package names apply."
              >
                <input
                  id={`${id}-package`}
                  maxLength={200}
                  autoComplete="off"
                  spellCheck={false}
                  className={INPUT + ' ph-no-capture'}
                  value={name}
                  onChange={(e) => change(() => setName(e.target.value))}
                />
              </Field>
              <Field label="Repository (optional)" htmlFor={`${id}-repo`}>
                <select
                  id={`${id}-repo`}
                  className={INPUT + ' ph-no-capture'}
                  value={repo}
                  onChange={(e) => change(() => setRepo(e.target.value))}
                >
                  <option value="">Any repository</option>
                  {known.repos.map((entry) => (
                    <option key={entry} value={entry}>
                      {entry}
                    </option>
                  ))}
                </select>
              </Field>
            </>
          ) : (
            <Field
              label="SBOM"
              htmlFor={`${id}-snapshot`}
              hint="The 100 newest. Generate one from Repositories & scans."
            >
              <select
                id={`${id}-snapshot`}
                required
                className={INPUT + ' ph-no-capture'}
                value={snapshot}
                disabled={snapshots.loading}
                onChange={(e) => change(() => setSnapshot(e.target.value))}
              >
                <option value="">
                  {snapshots.loading
                    ? 'Loading...'
                    : lists.length === 0
                      ? 'No SBOM stored yet'
                      : 'Choose one'}
                </option>
                {lists.map((item) => (
                  <option key={item.id} value={item.id}>
                    {snapshotName(item)}
                  </option>
                ))}
              </select>
            </Field>
          )}
          <Field label="Service (optional)" htmlFor={`${id}-service`}>
            <select
              id={`${id}-service`}
              className={INPUT + ' ph-no-capture'}
              value={service}
              onChange={(e) => change(() => setService(e.target.value))}
            >
              <option value="">No service policy</option>
              {known.services.map((entry) => (
                <option key={entry.id} value={entry.id}>
                  {entry.name.text}
                </option>
              ))}
            </select>
          </Field>
          <Field label="How the software is used" htmlFor={`${id}-context`}>
            <select
              id={`${id}-context`}
              className={INPUT}
              value={context}
              onChange={(e) => change(() => setContext(e.target.value))}
            >
              <option value="">As the policy says</option>
              {DISTRIBUTION_CONTEXTS.map((entry) => (
                <option key={entry} value={entry}>
                  {CONTEXT_TEXT[entry]}, with its default actions
                </option>
              ))}
            </select>
          </Field>
        </div>
        {snapshots.error ? (
          <ErrorNotice
            code={snapshots.error}
            surface="form"
            capability="sbom.snapshots_list"
            analytics={analytics}
          />
        ) : null}
        {judge.feedback}
        <div>
          <Button
            type="submit"
            variant="primary"
            busy={judge.busy}
            busyLabel="Checking..."
            disabled={!ready}
          >
            Check
          </Button>
        </div>
      </form>
      {result === null ? null : <Result result={result} />}
    </section>
  );
}

function Result({ result }: { result: Evaluation }): ReactNode {
  const verdict = verdictOf(result);
  return (
    <section className="parity-panel" aria-label="Result">
      <div role="status" className="flex flex-col gap-1">
        <div className={bar}>
          <h2 className="text-base font-semibold">{verdict.title}</h2>
          <StatusPill tone={verdict.tone}>{SOURCE_TEXT[result.policy_source]}</StatusPill>
        </div>
        <p className="text-sm">
          {verdict.detail || gapText(result.status_reason)}{' '}
          <span className="text-muted">
            Judged as: {CONTEXT_TEXT[result.distribution_context].toLowerCase()}.
          </span>
        </p>
      </div>
      {result.ecosystems_without_licenses.length > 0 ? (
        <p className="ph-no-capture text-sm">
          No license was read for:{' '}
          {result.ecosystems_without_licenses.map((entry) => entry.text).join(', ')}.
        </p>
      ) : null}
      <KpiStrip
        label="Packages by result"
        items={[
          { term: 'Checked', value: result.total_components },
          {
            term: 'Denied',
            value: result.counts.deny,
            tone: result.counts.deny > 0 ? 'stop' : 'neutral',
          },
          {
            term: 'Needs review',
            value: result.counts.warn,
            tone: result.counts.warn > 0 ? 'warn' : 'neutral',
          },
          { term: 'Waived', value: result.counts.ignored },
          { term: 'No license', value: result.without_license },
        ]}
      />
      {result.violations.length === 0 ? null : (
        <>
          <TableFrame layout="signals" label="Packages denied or needing review">
            <thead>
              <tr>
                {['Package', 'License', 'Kind', 'Result', 'Why'].map((title) => (
                  <th key={title} scope="col" className={TH}>
                    {title}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState columns={5} loading={false} error={null} empty={false} emptyText="" />
              {result.violations.map((row, index) => (
                <tr key={index}>
                  <DataCell label="Package" className={TD}>
                    <span className="[overflow-wrap:anywhere]">
                      <Text value={row.name} /> <Text value={row.version} />
                    </span>
                  </DataCell>
                  <DataCell label="License" className={TD}>
                    <span className="[overflow-wrap:anywhere]">
                      {row.license.text === '' ? 'None' : <Text value={row.license} />}
                    </span>
                  </DataCell>
                  <DataCell label="Kind" className={TD}>
                    {TIER_TEXT[row.tier].title}
                  </DataCell>
                  <DataCell label="Result" className={TD}>
                    <StatusPill tone={ACTION_TONE[row.action]}>
                      {ACTION_TEXT[row.action]}
                    </StatusPill>
                  </DataCell>
                  <DataCell label="Why" className={TD}>
                    {whyText(row)}
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>
          {result.violations_truncated ? (
            <p className={hint}>The list is cut off here. The counts above cover every package.</p>
          ) : null}
        </>
      )}
    </section>
  );
}
