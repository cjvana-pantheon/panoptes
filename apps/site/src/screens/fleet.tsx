// What the cloud fleet runs, how much of it is known, and the rules that classify it.
import { ArrowClockwise, Plus } from '@phosphor-icons/react';
import {
  BINDING_PATCH_STATUSES,
  CLOUD_ENVIRONMENTS,
  CLOUD_RESOURCE_KINDS,
  FLEET_PATCH_STATUSES,
  TRUST_LEVELS,
} from '@panoptes/core';
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from 'react';
import { z } from 'zod';
import type { ApiClient } from '../api.js';
import { pageOf } from '../api.js';
import { label } from '../enums.js';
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
  Text,
  useApp,
} from '../ui.js';
import {
  type Account,
  type ApiToken,
  EMPTY_LOOKUP,
  KIND_TEXT,
  type KeyList,
  LAYER_TEXT,
  type Lookup,
  type LookupField,
  PATCH_TEXT,
  PROVIDER_TEXT,
  type Preview,
  type Problems,
  type Radius,
  type Rule,
  type RuleDraft,
  type RuleField,
  type RuleTextField,
  RULE_NAME_INPUT,
  SCAN_TEXT,
  type Settings,
  type SettingsDraft,
  type SettingsField,
  TRUST_TEXT,
  WORKLOAD_TEXT,
  accountSchema,
  canIngest,
  coverageGaps,
  coverageVerdict,
  globsProblem,
  hides,
  lookupInput,
  lookupProblems,
  patchStatusSchema,
  previewInput,
  previewSchema,
  radiusSchema,
  radiusVerdict,
  ruleDraft,
  ruleInput,
  ruleProblems,
  ruleSchema,
  rulesSchema,
  settingsDraft,
  settingsInput,
  settingsProblems,
  settingsSchema,
  tokenSchema,
} from './fleet-model.js';
import { entriesOf } from './licenses-model.js';
import { KpiStrip, StatusPill } from './parity-ui.js';
import {
  Empty,
  Lines,
  Notice,
  Problem,
  bar,
  check,
  column,
  hint,
  rows,
  useAction,
} from './workflow-ui.js';
import './parity.css';

const MAX_PAGES = 20;
const accountPage = pageOf(accountSchema);
const tokenPage = pageOf(tokenSchema);

/** Every page of a list, up to 2,000 rows. `more` says that rows were left out. */
async function loadAll<Row>(
  api: ApiClient,
  operation: string,
  schema: z.ZodType<{ items: Row[]; next_cursor: string | null }>
): Promise<{ items: Row[]; more: boolean }> {
  const items: Row[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const found: { items: Row[]; next_cursor: string | null } = await api.call(
      operation,
      { limit: 100, ...(cursor === null ? {} : { cursor }) },
      schema
    );
    items.push(...found.items);
    cursor = found.next_cursor;
    if (cursor === null) return { items, more: false };
  }
  return { items, more: true };
}

const VIEWS = {
  coverage: 'Coverage',
  lookup: 'Find affected',
  rules: 'Classification rules',
  accounts: 'Accounts',
  settings: 'Settings',
} as const;
type View = keyof typeof VIEWS;

const amount = (value: number | undefined) =>
  value === undefined ? '-' : value.toLocaleString('en-US');

export function FleetScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const admin = account.role === 'admin';
  const [view, setView] = useState<View>('coverage');
  const [round, setRound] = useState(0);
  const status = useLoad(
    () => api.call('inventory.fleet_patch_status', {}, patchStatusSchema),
    `fleet-status:${account.id}`,
    { keepOnReadFailure: true }
  );
  const coverage = status.data?.coverage;
  const behind =
    (status.data?.resources_by_status.pending_patch ?? 0) +
    (status.data?.resources_by_status.outdated ?? 0) +
    (status.data?.resources_by_status.end_of_life ?? 0);
  return (
    <div className="parity-page">
      <ScreenHeader title="Fleet inventory">
        <Button
          busy={status.loading}
          busyLabel="Refreshing..."
          onClick={() => {
            status.reload();
            setRound((value) => value + 1);
          }}
        >
          <ArrowClockwise size={16} aria-hidden />
          Refresh
        </Button>
      </ScreenHeader>
      <p className="max-w-[70ch] text-sm text-muted">
        The cloud resources that were collected or sent here, and the packages on them.
        {admin ? '' : ' Only administrators can change rules, accounts and settings.'}
      </p>
      <KpiStrip
        label="Fleet summary"
        items={[
          { term: 'Resources', value: amount(coverage?.resources_total) },
          { term: 'With a package list', value: amount(coverage?.resources_with_software) },
          {
            term: 'Behind on patches',
            value: amount(status.data ? behind : undefined),
            tone: behind > 0 ? 'warn' : 'neutral',
          },
          { term: 'No trust level', value: amount(coverage?.unclassified_resources) },
        ]}
      />
      <div className="parity-segments self-start" role="group" aria-label="Fleet views">
        {(Object.keys(VIEWS) as View[]).map((key) => (
          <button key={key} type="button" aria-pressed={view === key} onClick={() => setView(key)}>
            {VIEWS[key]}
          </button>
        ))}
      </div>
      {view === 'coverage' ? (
        status.data ? (
          <Coverage status={status.data} />
        ) : status.error ? (
          <ErrorNotice
            code={status.error}
            surface="page"
            capability="inventory.fleet_patch_status"
            analytics={analytics}
          />
        ) : (
          <Loading what="coverage" />
        )
      ) : view === 'lookup' ? (
        <FindAffected />
      ) : view === 'rules' ? (
        <Rules admin={admin} round={round} />
      ) : view === 'accounts' ? (
        <Accounts admin={admin} round={round} />
      ) : (
        <SettingsView admin={admin} round={round} />
      )}
    </div>
  );
}

function Loading({ what }: { what: string }): ReactNode {
  return (
    <p role="status" className={hint}>
      Loading {what}...
    </p>
  );
}

function Counts({
  title,
  items,
}: {
  title: string;
  items: readonly { readonly key: string; readonly name: ReactNode; readonly value: number }[];
}): ReactNode {
  return (
    <section className="flex min-w-0 flex-col gap-2" aria-label={title}>
      <h2 className="text-base font-semibold">{title}</h2>
      <dl className={rows}>
        {items.map((item) => (
          <div key={item.key} className="flex items-center justify-between gap-3 px-3 py-2">
            <dt className="min-w-0">{item.name}</dt>
            <dd className="font-mono tabular-nums">{amount(item.value)}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

function Coverage({ status }: { status: z.output<typeof patchStatusSchema> }): ReactNode {
  const { coverage } = status;
  const verdict = coverageVerdict(coverage);
  const gaps = coverageGaps(coverage);
  const kinds = CLOUD_RESOURCE_KINDS.map((kind) => ({
    key: kind,
    name: KIND_TEXT[kind],
    value: status.resources_by_kind[kind] ?? 0,
  }))
    .filter((kind) => kind.value > 0)
    .sort((a, b) => b.value - a.value);
  if (coverage.resources_total === 0 && status.total_resources === 0)
    return (
      <Empty>
        No cloud resources yet. Set up the Google Cloud collector, or send an inventory with an API
        token that an account here allows.
      </Empty>
    );
  return (
    <div className={column}>
      <section className="parity-panel" aria-label="Coverage">
        <div className="flex flex-col gap-1">
          <div className={bar}>
            <h2 className="text-base font-semibold">{verdict.title}</h2>
            <StatusPill tone={verdict.tone}>
              {amount(coverage.resources_with_software)} of {amount(coverage.resources_total)} with
              packages
            </StatusPill>
          </div>
          <p className="text-sm">
            {verdict.detail} <span className="text-muted">As of {formatTime(status.as_of)}.</span>
          </p>
        </div>
        {gaps.length === 0 ? null : (
          <ul className={rows}>
            {gaps.map((gap) => (
              <li key={gap.key} className="flex items-start justify-between gap-4 p-3">
                <div className="min-w-0">
                  <p className="font-medium">{gap.title}</p>
                  <p className="text-muted">{gap.detail}</p>
                </div>
                <p className="font-mono text-base tabular-nums">{amount(gap.resources)}</p>
              </li>
            ))}
          </ul>
        )}
        {gaps.length > 1 ? <p className={hint}>One resource can be in several rows.</p> : null}
      </section>
      <div className="grid gap-4 md:grid-cols-2">
        <Counts
          title="Patch status"
          items={FLEET_PATCH_STATUSES.map((key) => ({
            key,
            name: <StatusPill tone={PATCH_TEXT[key].tone}>{PATCH_TEXT[key].title}</StatusPill>,
            value: status.resources_by_status[key] ?? 0,
          }))}
        />
        <Counts title="Resources by kind" items={kinds} />
        {status.total_bindings === 0 ? null : (
          <Counts
            title="Workloads on those hosts"
            items={BINDING_PATCH_STATUSES.map((key) => ({
              key,
              name: (
                <StatusPill tone={WORKLOAD_TEXT[key].tone}>{WORKLOAD_TEXT[key].title}</StatusPill>
              ),
              value: status.bindings_by_status[key] ?? 0,
            }))}
          />
        )}
      </div>
      {status.stale_status_resources > 0 ? (
        <p className={hint}>
          {amount(status.stale_status_resources)} last reported a status more than three days ago.
          Those that said they were current count as unknown.
        </p>
      ) : null}
      {status.unlinked_bindings > 0 ? (
        <p className={hint}>
          {amount(status.unlinked_bindings)} workloads name a host that is not in the inventory.
        </p>
      ) : null}
    </div>
  );
}

function FindAffected(): ReactNode {
  const { api } = useApp();
  const id = useId();
  const [draft, setDraft] = useState<Lookup>(EMPTY_LOOKUP);
  const [tried, setTried] = useState(false);
  const [found, setFound] = useState<{ input: object; name: string; result: Radius } | null>(null);
  const search = useAction();
  const more = useAction();
  const problems = lookupProblems(draft);
  const shown: Problems<LookupField> = tried ? problems : {};
  const set = (change: Partial<Lookup>) => {
    search.reset();
    setDraft((value) => ({ ...value, ...change }));
  };
  function submit(event: FormEvent): void {
    event.preventDefault();
    setTried(true);
    if (Object.keys(problems).length > 0) return;
    const input = lookupInput(draft);
    const name = [input.cve_id, input.package_name, input.fixed_os_builds?.join(', ')]
      .filter((part) => part !== undefined)
      .join(', ');
    setFound(null);
    more.reset();
    search.run(async () => {
      const result = await api.call(
        'inventory.cve_blast_radius',
        { ...input, limit: 100 },
        radiusSchema
      );
      setFound({ input, name, result });
    });
  }
  function next(): void {
    if (found?.result.next_cursor == null) return;
    const { input, result, name } = found;
    more.run(async () => {
      const page = await api.call(
        'inventory.cve_blast_radius',
        { ...input, limit: 100, cursor: result.next_cursor },
        radiusSchema
      );
      setFound((current) =>
        current?.result === result
          ? {
              input,
              name,
              result: {
                ...result,
                items: [...result.items, ...page.items],
                next_cursor: page.next_cursor,
              },
            }
          : current
      );
    });
  }
  return (
    <section className={column} aria-label="Find affected resources">
      <form className="parity-panel" noValidate onSubmit={submit}>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Vulnerability" htmlFor={`${id}-cve`} hint="A CVE or GHSA ID.">
            <input
              id={`${id}-cve`}
              className={INPUT}
              value={draft.vulnerability}
              placeholder="CVE-2026-90001"
              autoComplete="off"
              spellCheck={false}
              aria-invalid={shown.vulnerability !== undefined}
              aria-describedby={shown.vulnerability ? `${id}-cve-error` : undefined}
              onChange={(e) => set({ vulnerability: e.target.value })}
            />
            <Problem id={`${id}-cve-error`} text={shown.vulnerability} />
          </Field>
          <Field label="Package" htmlFor={`${id}-package`} hint="Its exact name, such as openssl.">
            <input
              id={`${id}-package`}
              className={INPUT}
              value={draft.package_name}
              maxLength={200}
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => set({ package_name: e.target.value })}
            />
          </Field>
        </div>
        <Lines
          title="Fixed OS builds"
          help="One per line, one for each milestone. Hosts on an older build of that milestone are affected."
          value={draft.builds}
          problem={shown.builds}
          placeholder="125.19216.104.126"
          set={(builds) => set({ builds })}
        />
        <div className="flex flex-wrap gap-x-5">
          <label className={check}>
            <input
              type="checkbox"
              checked={draft.include_sandbox}
              onChange={(e) => set({ include_sandbox: e.target.checked })}
            />
            Include sandbox resources
          </label>
          <label className={check}>
            <input
              type="checkbox"
              checked={draft.include_excluded_paths}
              onChange={(e) => set({ include_excluded_paths: e.target.checked })}
            />
            Include excluded resources and paths
          </label>
        </div>
        <Problem id={`${id}-scope`} text={shown.scope} />
        {search.feedback}
        <div>
          <Button type="submit" variant="primary" busy={search.busy} busyLabel="Looking...">
            Find affected
          </Button>
        </div>
      </form>
      {found === null ? null : (
        <Affected
          name={found.name}
          result={found.result}
          next={next}
          busy={more.busy}
          feedback={more.feedback}
        />
      )}
    </section>
  );
}

function Affected({
  name,
  result,
  next,
  busy,
  feedback,
}: {
  name: string;
  result: Radius;
  next: () => void;
  busy: boolean;
  feedback: ReactNode;
}): ReactNode {
  const verdict = radiusVerdict(result);
  const packages = result.items.some((row) => row.package_name !== null);
  const levels = [...TRUST_LEVELS, 'unclassified' as const].filter(
    (level) => (result.by_trust_level[level] ?? 0) > 0
  );
  return (
    <section className="parity-panel" aria-label="Affected resources">
      <div role="status" className="flex flex-col gap-1">
        <div className={bar}>
          <h2 className="text-base font-semibold">{verdict.title}</h2>
          <StatusPill tone={verdict.tone}>
            <span className="ph-no-capture [overflow-wrap:anywhere]">{name}</span>
          </StatusPill>
        </div>
        <p className="text-sm">
          {verdict.detail} <span className="text-muted">As of {formatTime(result.as_of)}.</span>
        </p>
      </div>
      {result.items.length === 0 ? null : (
        <>
          <div className="grid gap-4 md:grid-cols-2">
            <Counts
              title="By trust level"
              items={levels.map((level) => ({
                key: level,
                name: level === 'unclassified' ? 'No trust level' : TRUST_TEXT[level],
                value: result.by_trust_level[level] ?? 0,
              }))}
            />
            <Counts
              title="By owner"
              items={result.by_owner_team.slice(0, 8).map((group, index) => ({
                key: String(index),
                name: group.owner_team === null ? 'No owner' : group.owner_team.text,
                value: group.resources,
              }))}
            />
          </div>
          {result.owner_teams_total > 8 ? (
            <p className={hint}>The 8 largest of {amount(result.owner_teams_total)} owners.</p>
          ) : null}
          {result.total_affected_bindings > 0 ? (
            <p className="text-sm">
              {amount(result.total_affected_bindings)} workloads on these hosts still need the fix.
            </p>
          ) : null}
          <TableFrame layout="signals" label="Affected resources and packages">
            <thead>
              <tr>
                {[
                  'Resource',
                  'Trust level',
                  'Owner',
                  packages ? 'Package' : 'OS build',
                  'Exposure',
                ].map((title) => (
                  <th key={title} scope="col" className={TH}>
                    {title}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              {result.items.map((row, index) => (
                <tr key={index}>
                  <DataCell label="Resource" className={TD}>
                    <span className="[overflow-wrap:anywhere]">
                      <span className="font-medium">
                        <Text value={row.resource_name} />
                      </span>
                      <br />
                      <span className="text-xs text-muted">
                        {KIND_TEXT[row.resource_kind]}, <Text value={row.cloud_project} />
                      </span>
                    </span>
                  </DataCell>
                  <DataCell label="Trust level" className={TD}>
                    {row.trust_level === null ? 'None' : TRUST_TEXT[row.trust_level]}
                  </DataCell>
                  <DataCell label="Owner" className={TD}>
                    <span className="[overflow-wrap:anywhere]">
                      {row.owner_team === null ? 'None' : <Text value={row.owner_team} />}
                    </span>
                  </DataCell>
                  <DataCell label={packages ? 'Package' : 'OS build'} className={TD}>
                    <span className="[overflow-wrap:anywhere]">
                      {row.package_name === null ? (
                        <Text value={row.os_build_id} />
                      ) : (
                        <>
                          <Text value={row.package_name} /> <Text value={row.package_version} />
                          <br />
                          <span className="text-xs text-muted">
                            {row.source_layer === null ? '' : LAYER_TEXT[row.source_layer]}
                            {row.location_path === null || row.location_path.text === ''
                              ? ''
                              : `, ${row.location_path.text}`}
                          </span>
                        </>
                      )}
                    </span>
                  </DataCell>
                  <DataCell label="Exposure" className={TD}>
                    {label(row.exposure)}
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>
          {feedback}
          {result.next_cursor === null ? null : (
            <div className={bar}>
              <Button onClick={next} busy={busy} busyLabel="Loading...">
                Show more
              </Button>
              <p className={hint}>
                {amount(result.items.length)} rows shown. The counts above cover all of them.
              </p>
            </div>
          )}
        </>
      )}
    </section>
  );
}

const RULE_LABELS: Record<
  Extract<RuleTextField, 'match_project' | 'match_name' | 'match_uid'>,
  { title: string; help: string }
> = {
  match_project: { title: 'Project (optional)', help: 'Such as acme-prod-*.' },
  match_name: { title: 'Resource name (optional)', help: 'Such as edge-*.' },
  match_uid: { title: 'Resource ID (optional)', help: 'The full ID or a pattern.' },
};

const matchText = (rule: Rule): string =>
  [
    rule.match_project === null ? '' : `project ${rule.match_project}`,
    rule.match_name === null ? '' : `name ${rule.match_name}`,
    rule.match_uid === null ? '' : `ID ${rule.match_uid}`,
    rule.match_label_key === null
      ? ''
      : `label ${rule.match_label_key} = ${rule.match_label_value ?? ''}`,
  ]
    .filter((part) => part !== '')
    .join(', ');
const setsText = (rule: Rule): string =>
  [
    rule.excluded ? 'left out of lookups' : '',
    rule.trust_level === null ? '' : `trust level ${TRUST_TEXT[rule.trust_level]}`,
    rule.owner_team === null ? '' : `owner ${rule.owner_team}`,
    rule.environment === null ? '' : `environment ${rule.environment}`,
    rule.resource_group === null ? '' : `group ${rule.resource_group}`,
  ]
    .filter((part) => part !== '')
    .join(', ');

function Rules({ admin, round }: { admin: boolean; round: number }): ReactNode {
  const { api, account, analytics } = useApp();
  const rules = useLoad(
    () => api.call('inventory.classification_rules_list', {}, rulesSchema),
    `fleet-rules:${account.id}:${String(round)}`,
    { keepOnReadFailure: true }
  );
  const [editing, setEditing] = useState<Rule | 'new' | null>(null);
  const [notice, setNotice] = useState('');
  if (rules.data === null)
    return rules.error ? (
      <ErrorNotice
        code={rules.error}
        surface="page"
        capability="inventory.classification_rules_list"
        analytics={analytics}
      />
    ) : (
      <Loading what="rules" />
    );
  const { items } = rules.data;
  const open = (rule: Rule | 'new') => {
    setNotice('');
    setEditing(rule);
  };
  return (
    <section className={column} aria-label="Classification rules">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className={hint + ' max-w-[70ch]'}>
          Rules are tried from the top, and the first match decides. Labels fill in what that rule
          leaves unset.
        </p>
        {admin ? (
          <Button variant="primary" onClick={() => open('new')}>
            <Plus size={16} aria-hidden />
            New rule
          </Button>
        ) : null}
      </div>
      <Notice text={notice} />
      {items.length === 0 ? (
        <Empty>
          No rules yet. Resources get their trust level, owner and environment from labels alone.
        </Empty>
      ) : (
        <ul className={rows}>
          {items.map((rule) => (
            <li key={rule.id} className="flex flex-wrap items-start justify-between gap-3 p-4">
              <div className="flex min-w-0 flex-col gap-1">
                <div className={bar}>
                  <h2 className="min-w-0 text-base font-semibold">{rule.name}</h2>
                  <StatusPill tone={rule.enabled ? 'go' : 'neutral'}>
                    {rule.enabled ? 'On' : 'Off'}
                  </StatusPill>
                  {rule.enabled && (rule.excluded || rule.environment === 'sandbox') ? (
                    <StatusPill tone="warn">Hides resources</StatusPill>
                  ) : null}
                </div>
                <p>
                  <span className="text-muted">Matches:</span> {matchText(rule)}
                </p>
                <p>
                  <span className="text-muted">Sets:</span> {setsText(rule) || 'nothing'}
                </p>
                {rule.note === null ? null : (
                  <p className="text-muted">
                    <Text value={rule.note} />
                  </p>
                )}
                <p className="text-muted">
                  Priority {rule.priority}. Changed {formatTime(rule.updated_at)}.
                </p>
              </div>
              {admin ? (
                <Button aria-label={`Edit the rule ${rule.name}`} onClick={() => open(rule)}>
                  Edit
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      <Dialog
        open={editing !== null}
        title={editing === 'new' ? 'New rule' : `Rule ${editing?.name ?? ''}`}
        onClose={() => setEditing(null)}
      >
        {editing === null ? null : (
          <RuleForm
            stored={editing === 'new' ? null : editing}
            taken={items.map((rule) => rule.name)}
            close={() => setEditing(null)}
            done={() => {
              setEditing(null);
              setNotice(
                'Rule saved. Collected resources change at the next collection, others when they are next sent.'
              );
              rules.reload();
            }}
          />
        )}
      </Dialog>
    </section>
  );
}

function RuleForm({
  stored,
  taken,
  close,
  done,
}: {
  stored: Rule | null;
  taken: readonly string[];
  close: () => void;
  done: () => void;
}): ReactNode {
  const { api } = useApp();
  const id = useId();
  const [draft, setDraft] = useState<RuleDraft>(() => ruleDraft(stored));
  const [tried, setTried] = useState(false);
  const [preview, setPreview] = useState<{ key: string; result: Preview } | null>(null);
  const save = useAction();
  const look = useAction();
  const problems = ruleProblems(draft, stored === null ? taken : []);
  const shown: Problems<RuleField> = tried ? problems : {};
  const key = JSON.stringify(previewInput(draft));
  const current = preview?.key === key ? preview.result : null;
  const hidden =
    !hides(draft) || current === null
      ? 0
      : draft.excluded
        ? current.newly_excluded_resources
        : current.decided_resources;
  const set = (change: Partial<RuleDraft>) => {
    save.reset();
    look.reset();
    setDraft((value) => ({ ...value, ...change }));
  };
  const show = () =>
    look.run(async () => {
      const result = await api.call(
        'inventory.classification_rule_preview',
        previewInput(draft),
        previewSchema
      );
      setPreview({ key, result });
    });
  function submit(event: FormEvent): void {
    event.preventDefault();
    setTried(true);
    if (Object.keys(problems).length > 0) return;
    if (hides(draft) && current === null) {
      show();
      return;
    }
    save.run(async () => {
      await api.call('inventory.classification_rule_upsert', ruleInput(draft, stored), ruleSchema);
      done();
    });
  }
  const unreadable = (Object.keys(problems) as RuleField[]).some(
    (field) => field !== 'name' && field !== 'sets'
  );
  const text = (
    field: keyof RuleDraft & (RuleTextField | 'name'),
    max: number,
    wrong?: string
  ) => ({
    id: `${id}-${field}`,
    className: INPUT + ' ph-no-capture',
    value: draft[field],
    disabled: save.busy,
    maxLength: max,
    autoComplete: 'off',
    spellCheck: false,
    'aria-invalid': wrong !== undefined,
    'aria-describedby': wrong === undefined ? undefined : `${id}-${field}-error`,
    onChange: (e: { target: { value: string } }) => set({ [field]: e.target.value }),
  });
  return (
    <form className={column} noValidate onSubmit={submit}>
      <div className="grid gap-3 sm:grid-cols-2">
        {stored === null ? (
          <Field label="Name" htmlFor={`${id}-name`} hint="It cannot change later.">
            <input
              {...text('name', 120, shown.name)}
              pattern={RULE_NAME_INPUT}
              placeholder="edge-hosts"
            />
            <Problem id={`${id}-name-error`} text={shown.name} />
          </Field>
        ) : null}
        <Field
          label="Priority"
          htmlFor={`${id}-priority`}
          hint="From 1 to 10000. The lowest is tried first."
        >
          <input
            id={`${id}-priority`}
            className={INPUT}
            type="number"
            min={1}
            max={10_000}
            disabled={save.busy}
            value={draft.priority}
            aria-invalid={shown.priority !== undefined}
            aria-describedby={shown.priority ? `${id}-priority-error` : undefined}
            onChange={(e) => set({ priority: e.target.value })}
          />
          <Problem id={`${id}-priority-error`} text={shown.priority} />
        </Field>
      </div>
      <fieldset className="grid gap-3 sm:grid-cols-2" disabled={save.busy}>
        <legend className="mb-2 text-sm font-semibold">Which resources it matches</legend>
        <p className={hint + ' sm:col-span-2'}>
          Everything you fill in has to match. * stands for any text and ? for one character.
        </p>
        {(['match_project', 'match_name', 'match_uid'] as const).map((field) => (
          <Field
            key={field}
            label={RULE_LABELS[field].title}
            htmlFor={`${id}-${field}`}
            hint={RULE_LABELS[field].help}
          >
            <input
              {...text(
                field,
                { match_project: 200, match_name: 300, match_uid: 400 }[field],
                shown[field]
              )}
            />
            <Problem id={`${id}-${field}-error`} text={shown[field]} />
          </Field>
        ))}
        <Field label="Label (optional)" htmlFor={`${id}-match_label_key`} hint="Such as team.">
          <input {...text('match_label_key', 128)} />
        </Field>
        <Field
          label="Label value (optional)"
          htmlFor={`${id}-match_label_value`}
          hint="Such as edge, or edge-*."
        >
          <input {...text('match_label_value', 256, shown.match_label_value)} />
          <Problem id={`${id}-match_label_value-error`} text={shown.match_label_value} />
        </Field>
        {shown.match === undefined ? null : (
          <div className="sm:col-span-2">
            <Problem id={`${id}-match-error`} text={shown.match} />
          </div>
        )}
      </fieldset>
      <fieldset className="grid gap-3 sm:grid-cols-2" disabled={save.busy}>
        <legend className="mb-2 text-sm font-semibold">What it sets</legend>
        <Field label="Trust level" htmlFor={`${id}-trust`}>
          <select
            id={`${id}-trust`}
            className={INPUT}
            value={draft.trust_level}
            onChange={(e) =>
              set({ trust_level: z.enum([...TRUST_LEVELS, '']).parse(e.target.value) })
            }
          >
            <option value="">From labels</option>
            {TRUST_LEVELS.map((level) => (
              <option key={level} value={level}>
                {TRUST_TEXT[level]}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Environment" htmlFor={`${id}-environment`}>
          <select
            id={`${id}-environment`}
            className={INPUT}
            value={draft.environment}
            onChange={(e) =>
              set({ environment: z.enum([...CLOUD_ENVIRONMENTS, '']).parse(e.target.value) })
            }
          >
            <option value="">From labels</option>
            {CLOUD_ENVIRONMENTS.map((environment) => (
              <option key={environment} value={environment}>
                {label(environment)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Owner (optional)" htmlFor={`${id}-owner_team`}>
          <input {...text('owner_team', 120)} />
        </Field>
        <Field label="Resource group (optional)" htmlFor={`${id}-resource_group`}>
          <input {...text('resource_group', 200)} />
        </Field>
        <label className={check + ' sm:col-span-2'}>
          <input
            type="checkbox"
            checked={draft.excluded}
            onChange={(e) => set({ excluded: e.target.checked })}
          />
          Leave these resources out of lookups
        </label>
        {shown.sets === undefined ? null : (
          <div className="sm:col-span-2">
            <Problem id={`${id}-sets-error`} text={shown.sets} />
          </div>
        )}
      </fieldset>
      <Field label="Note (optional)" htmlFor={`${id}-note`}>
        <textarea
          id={`${id}-note`}
          rows={2}
          maxLength={500}
          className={INPUT + ' ph-no-capture py-2'}
          disabled={save.busy}
          value={draft.note}
          onChange={(e) => set({ note: e.target.value })}
        />
      </Field>
      <label className={check}>
        <input
          type="checkbox"
          disabled={save.busy}
          checked={draft.enabled}
          onChange={(e) => set({ enabled: e.target.checked })}
        />
        Use this rule
      </label>
      {look.feedback}
      {current === null ? null : <Matches preview={current} hidden={hidden} />}
      {save.feedback}
      <div className={bar}>
        <Button
          type="submit"
          variant="primary"
          busy={save.busy}
          busyLabel="Saving..."
          disabled={look.busy}
        >
          {hidden > 0 ? `Save and hide ${amount(hidden)}` : 'Save rule'}
        </Button>
        <Button
          busy={look.busy}
          busyLabel="Checking..."
          disabled={save.busy}
          onClick={() => {
            if (unreadable) setTried(true);
            else show();
          }}
        >
          See what it matches
        </Button>
        <Button variant="quiet" disabled={save.busy} onClick={close}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function Matches({ preview, hidden }: { preview: Preview; hidden: number }): ReactNode {
  const region = useRef<HTMLElement>(null);
  // Chrome returns a promise from scrollIntoView, and an effect may only return its cleanup.
  useEffect(() => {
    void region.current?.scrollIntoView({ block: 'nearest' });
  }, [preview]);
  const rest = preview.decided_resources - preview.items.length;
  return (
    <section
      ref={region}
      className="flex scroll-mb-20 flex-col gap-2"
      aria-label="What the rule matches"
    >
      <div role="status">
        <p className="text-sm font-semibold">
          Decides {amount(preview.decided_resources)} of {amount(preview.checked_resources)}{' '}
          resources
        </p>
        {hidden > 0 ? (
          <p className="text-sm text-warn">Lookups will no longer show {amount(hidden)} of them.</p>
        ) : null}
      </div>
      {preview.decided_by_earlier_rule.length === 0 ? null : (
        <p className={hint + ' ph-no-capture [overflow-wrap:anywhere]'}>
          It also matches {amount(preview.matched_resources - preview.decided_resources)} that an
          earlier rule decides:{' '}
          {preview.decided_by_earlier_rule
            .slice(0, 5)
            .map((rule) => `${rule.name} (${amount(rule.resources)})`)
            .join(', ')}
          .
        </p>
      )}
      {preview.items.length === 0 ? null : (
        <ul className={rows + ' max-h-60 overflow-y-auto'} tabIndex={0} aria-label="Matches">
          {preview.items.map((item) => (
            <li key={item.cloud_resource_id} className="px-3 py-2">
              <Text value={item.name} />{' '}
              <span className="text-muted">
                {KIND_TEXT[item.resource_kind]}, <Text value={item.cloud_project} />
              </span>
            </li>
          ))}
        </ul>
      )}
      {rest > 0 ? <p className={hint}>And {amount(rest)} more.</p> : null}
    </section>
  );
}

function Accounts({ admin, round }: { admin: boolean; round: number }): ReactNode {
  const { api, account, analytics } = useApp();
  const accounts = useLoad(
    () => loadAll<Account>(api, 'cloudposture.accounts_list', accountPage),
    `fleet-accounts:${account.id}:${String(round)}`,
    { keepOnReadFailure: true }
  );
  const tokens = useLoad(
    () => loadAll<ApiToken>(api, 'tokens.list', tokenPage),
    `fleet-tokens:${account.id}:${String(round)}`,
    { enabled: admin }
  );
  const [editing, setEditing] = useState<Account | null>(null);
  const [notice, setNotice] = useState('');
  if (accounts.data === null)
    return accounts.error ? (
      <ErrorNotice
        code={accounts.error}
        surface="page"
        capability="cloudposture.accounts_list"
        analytics={analytics}
      />
    ) : (
      <Loading what="accounts" />
    );
  const { items, more } = accounts.data;
  return (
    <section className={column} aria-label="Cloud accounts">
      <p className={hint + ' max-w-[70ch]'}>
        An API token can send an inventory only for the accounts that list it. Packages on an
        excluded path stay out of lookups.
      </p>
      <Notice text={notice} />
      {items.length === 0 ? (
        <Empty>No cloud accounts yet. The Google Cloud collector adds one for each project.</Empty>
      ) : (
        <ul className={rows}>
          {items.map((item) => (
            <li key={item.id} className="flex flex-wrap items-start justify-between gap-3 p-4">
              <div className="flex min-w-0 flex-col gap-1">
                <div className={bar}>
                  <h2 className="min-w-0 text-base font-semibold">
                    <Text value={item.display_name} />
                  </h2>
                  <StatusPill tone={item.enabled ? SCAN_TEXT[item.last_status].tone : 'neutral'}>
                    {item.enabled ? SCAN_TEXT[item.last_status].title : 'Off'}
                  </StatusPill>
                </div>
                <p className="text-muted">
                  {PROVIDER_TEXT[item.provider]}, {item.account_key}, {item.environment}.{' '}
                  {item.last_scanned_at === null
                    ? ''
                    : `Last collected ${formatTime(item.last_scanned_at)}. `}
                  {item.resources_snapshot_at === null
                    ? ''
                    : `Last full list sent ${formatTime(item.resources_snapshot_at)}.`}
                </p>
                <p>
                  <span className="text-muted">Tokens that may send:</span>{' '}
                  {item.ingest_token_ids.length === 0 ? 'none' : item.ingest_token_ids.length}
                </p>
                {item.exclude_path_globs.length === 0 ? null : (
                  <p>
                    <span className="text-muted">Excluded paths:</span>{' '}
                    {item.exclude_path_globs.slice(0, 5).join(', ')}
                    {item.exclude_path_globs.length > 5
                      ? ` and ${String(item.exclude_path_globs.length - 5)} more`
                      : ''}
                  </p>
                )}
              </div>
              {admin ? (
                <Button
                  aria-label={`Edit access for ${item.display_name.text}`}
                  onClick={() => {
                    setNotice('');
                    setEditing(item);
                  }}
                >
                  Edit access
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {more ? <p className={hint}>Only the newest 2,000 accounts are listed.</p> : null}
      <Dialog
        open={editing !== null}
        title={`Access for ${editing?.display_name.text ?? ''}`}
        onClose={() => setEditing(null)}
      >
        {editing === null ? null : (
          <AccessForm
            account={editing}
            tokens={tokens.data?.items ?? null}
            tokensFailed={tokens.error !== null}
            close={() => setEditing(null)}
            done={() => {
              setEditing(null);
              setNotice(
                'Access saved. A new excluded path applies to each host from its next package list.'
              );
              accounts.reload();
            }}
          />
        )}
      </Dialog>
    </section>
  );
}

function AccessForm({
  account,
  tokens,
  tokensFailed,
  close,
  done,
}: {
  account: Account;
  tokens: readonly ApiToken[] | null;
  tokensFailed: boolean;
  close: () => void;
  done: () => void;
}): ReactNode {
  const { api } = useApp();
  const [chosen, setChosen] = useState<readonly string[]>(account.ingest_token_ids);
  const [paths, setPaths] = useState(account.exclude_path_globs.join('\n'));
  const [tried, setTried] = useState(false);
  const [now] = useState(() => Date.now());
  const save = useAction();
  const problem = globsProblem(paths);
  const usable = (tokens ?? []).filter((token) => canIngest(token, now));
  const stale = account.ingest_token_ids.filter((id) => !usable.some((token) => token.id === id));
  const tick = (id: string, on: boolean) => {
    save.reset();
    setChosen((ids) => (on ? [...ids, id] : ids.filter((other) => other !== id)));
  };
  function submit(event: FormEvent): void {
    event.preventDefault();
    setTried(true);
    if (problem !== undefined) return;
    const globs = entriesOf(paths);
    const tokensChanged =
      chosen.length !== account.ingest_token_ids.length ||
      chosen.some((id) => !account.ingest_token_ids.includes(id));
    const pathsChanged = JSON.stringify(globs) !== JSON.stringify(account.exclude_path_globs);
    if (!tokensChanged && !pathsChanged) {
      close();
      return;
    }
    save.run(async () => {
      await api.call(
        'inventory.ingest_access_set',
        {
          provider: account.provider,
          account_key: account.account_key,
          ...(tokensChanged ? { ingest_token_ids: chosen } : {}),
          ...(pathsChanged ? { exclude_path_globs: globs } : {}),
        },
        accountSchema
      );
      done();
    });
  }
  const row = (id: string, title: string, detail: string) => (
    <li key={id} className="px-3">
      <label className={check}>
        <input
          type="checkbox"
          checked={chosen.includes(id)}
          onChange={(e) => tick(id, e.target.checked)}
        />
        <span className="min-w-0 py-1">
          {title} <span className="text-muted">{detail}</span>
        </span>
      </label>
    </li>
  );
  return (
    <form className={column} noValidate onSubmit={submit}>
      <fieldset className="flex min-w-0 flex-col gap-2" disabled={save.busy}>
        <legend className="mb-2 text-sm font-semibold">Tokens that may send its inventory</legend>
        {tokens === null ? (
          <p className={hint}>
            {tokensFailed ? 'The tokens could not be read. Paths can still change.' : 'Loading...'}
          </p>
        ) : usable.length + stale.length === 0 ? (
          <p className={hint}>
            No token can send one. Create an API token with the run scope under API tokens first.
          </p>
        ) : (
          <ul className={rows + ' max-h-60 overflow-y-auto'}>
            {usable.map((token) => row(token.id, token.name, `owned by ${token.owner_name}`))}
            {stale.map((id) =>
              row(id, `Token ${shortId(id)}`, 'expired, revoked or without the run scope')
            )}
          </ul>
        )}
      </fieldset>
      <fieldset className="min-w-0" disabled={save.busy}>
        <legend className="sr-only">Path exclusions</legend>
        <Lines
          title="Excluded paths (optional)"
          help="One pattern per line, such as /var/lib/docker/*. Packages found there stay out of lookups."
          value={paths}
          problem={tried ? problem : undefined}
          set={(value) => {
            save.reset();
            setPaths(value);
          }}
        />
      </fieldset>
      {save.feedback}
      <div className={bar}>
        <Button type="submit" variant="primary" busy={save.busy} busyLabel="Saving...">
          Save access
        </Button>
        <Button variant="quiet" disabled={save.busy} onClick={close}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function SettingsView({ admin, round }: { admin: boolean; round: number }): ReactNode {
  const { api, account, analytics } = useApp();
  const settings = useLoad(
    () => api.call('inventory.settings_get', {}, settingsSchema),
    `fleet-settings:${account.id}:${String(round)}`,
    { keepOnReadFailure: true }
  );
  const [saved, setSaved] = useState<{ round: number; settings: Settings } | null>(null);
  const [notice, setNotice] = useState('');
  const stored = saved?.round === round ? saved.settings : settings.data;
  if (stored === null)
    return settings.error ? (
      <ErrorNotice
        code={settings.error}
        surface="page"
        capability="inventory.settings_get"
        analytics={analytics}
      />
    ) : (
      <Loading what="settings" />
    );
  return (
    <section className={column} aria-label="Inventory settings">
      <SettingsForm
        key={JSON.stringify(stored)}
        stored={stored}
        admin={admin}
        notice={notice}
        edited={() => setNotice('')}
        done={(next) => {
          setSaved({ round, settings: next });
          setNotice(
            'Settings saved. Collected resources change at the next collection, others when they are next sent.'
          );
        }}
      />
    </section>
  );
}

const KEY_TEXT: Record<KeyList, { title: string; help: string }> = {
  trust_level_keys: {
    title: 'Trust level labels',
    help: 'One label per line. The first one a resource has decides.',
  },
  owner_keys: { title: 'Owner labels', help: 'Such as team or owner.' },
  environment_keys: { title: 'Environment labels', help: 'Such as env.' },
  resource_group_keys: {
    title: 'Resource group labels',
    help: 'Such as cluster. Resources with the same value are grouped.',
  },
};

function SettingsForm({
  stored,
  admin,
  notice,
  edited,
  done,
}: {
  stored: Settings;
  admin: boolean;
  notice: string;
  edited: () => void;
  done: (settings: Settings) => void;
}): ReactNode {
  const { api } = useApp();
  const id = useId();
  const [draft, setDraft] = useState<SettingsDraft>(() => settingsDraft(stored));
  const [tried, setTried] = useState(false);
  const save = useAction();
  const problems = settingsProblems(draft);
  const shown: Problems<SettingsField> = tried ? problems : {};
  const change = settingsInput(draft, stored);
  const changed = Object.keys(change).length > 0 || problems.environment_values !== undefined;
  const set = (next: Partial<SettingsDraft>) => {
    save.reset();
    edited();
    setDraft((value) => ({ ...value, ...next }));
  };
  function submit(event: FormEvent): void {
    event.preventDefault();
    setTried(true);
    if (Object.keys(problems).length > 0) return;
    save.run(async () => {
      done(await api.call('inventory.settings_set', change, settingsSchema));
    });
  }
  return (
    <form className="parity-panel" noValidate onSubmit={submit}>
      <fieldset className={column} disabled={!admin || save.busy}>
        <legend className="sr-only">Inventory settings</legend>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field
            label="Trust level when none is known"
            htmlFor={`${id}-default`}
            hint="Risk scores use it. The resource still shows no trust level."
          >
            <select
              id={`${id}-default`}
              className={INPUT}
              value={draft.default_trust_level}
              onChange={(e) =>
                set({ default_trust_level: z.enum(TRUST_LEVELS).parse(e.target.value) })
              }
            >
              {TRUST_LEVELS.map((level) => (
                <option key={level} value={level}>
                  {TRUST_TEXT[level]}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          {(Object.keys(KEY_TEXT) as KeyList[]).map((list) => (
            <Lines
              key={list}
              title={KEY_TEXT[list].title}
              help={KEY_TEXT[list].help}
              value={draft[list]}
              problem={shown[list]}
              set={(value) => set({ [list]: value })}
            />
          ))}
        </div>
        <Lines
          title="What each environment value means"
          help="One per line, such as live = production. Only a rule can mark a resource as sandbox."
          value={draft.environment_values}
          problem={shown.environment_values}
          placeholder="live = production"
          set={(environment_values) => set({ environment_values })}
        />
        <div>
          <label className={check}>
            <input
              type="checkbox"
              checked={draft.cve_reviews_enabled}
              onChange={(e) => set({ cve_reviews_enabled: e.target.checked })}
            />
            Review changed vulnerabilities on a schedule
          </label>
          <label className={check}>
            <input
              type="checkbox"
              checked={draft.rescans_enabled}
              onChange={(e) => set({ rescans_enabled: e.target.checked })}
            />
            Answer rescan requests
          </label>
        </div>
      </fieldset>
      <Notice text={notice} />
      {save.feedback}
      {admin ? (
        <div className={bar}>
          <Button
            type="submit"
            variant="primary"
            busy={save.busy}
            busyLabel="Saving..."
            disabled={!changed}
          >
            Save settings
          </Button>
        </div>
      ) : null}
    </form>
  );
}
