import { useEffect, useState } from 'react';
import { z } from 'zod';
import {
  detectionListSchema,
  enabledSchema,
  errorCodeOf,
  replayedSchema,
  ruleTestedSchema,
  type Detection,
  type RuleTested,
} from '../api.js';
import { formatTime, isoFromLocal, localInputValue, prettyJson } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  ScreenHeader,
  Text,
  useApp,
} from '../ui.js';
import { BehavioralIntelligencePanel } from './behavioral-intelligence-panel.js';

const card = 'min-w-0 rounded-[var(--radius-control)] border border-line bg-surface p-4 text-sm';
const link = 'text-accent underline-offset-2 hover:underline';
const outside = z.object({ untrusted: z.literal(true), text: z.string() });
const ruleSchema = z.object({
  document: outside,
  key: z.string(),
  version: z.int(),
  versions: z.array(
    z.object({ version: z.int(), created_at: z.string(), created_by_kind: z.string() })
  ),
});
const savedSchema = z.object({
  key: z.string(),
  version: z.int(),
  changed: z.boolean(),
  enabled: z.boolean(),
});
const validation = z.object({ valid: z.boolean(), issues: z.array(outside) });
const jobSchema = z.object({ job_id: z.guid(), deduplicated: z.boolean() });
const json = z.record(z.string(), z.unknown());
type RuleSubject = 'identity' | 'network' | 'target' | 'user_agent';
const ruleSubjectSchema = z.object({
  alert: z.object({
    subject: z.array(z.enum(['identity', 'network', 'target', 'user_agent'])),
  }),
});
const SUBJECT_LABELS: Record<RuleSubject, string> = {
  identity: 'Identity',
  network: 'Network',
  target: 'Target (target_kind:target_id)',
  user_agent: 'User-Agent',
};

export function ruleSubjectsOf(documentText: string): RuleSubject[] {
  try {
    const parsed = ruleSubjectSchema.safeParse(JSON.parse(documentText) as unknown);
    return parsed.success ? parsed.data.alert.subject : [];
  } catch {
    return [];
  }
}

export function formatRuleSubjects(subjects: readonly RuleSubject[]): string {
  return subjects.map((subject) => SUBJECT_LABELS[subject]).join(', ');
}
const day = 86400000;
type Action =
  | 'detections.set_enabled'
  | 'detections.replay'
  | 'detections.run'
  | 'detections.validate'
  | 'detections.test'
  | 'detections.save';

export function DetectionsScreen() {
  const { api, analytics } = useApp();
  const state = useLoad(
    () => api.call('detections.list', {}, detectionListSchema),
    'detection-list'
  );
  const [selected, setSelected] = useState(''),
    [revision, setRevision] = useState(0);
  const [message, setMessage] = useState('');
  const [editing, setEditing] = useState(false);
  const items = state.data?.items ?? [];
  const current = items.find((i) => i.key === selected) ?? items[0];
  function refresh() {
    state.reload();
    setRevision((n) => n + 1);
  }
  function saved(key: string, note: string) {
    setSelected(key);
    setMessage(note);
    refresh();
  }
  return (
    <div className="flex min-w-0 flex-col gap-5">
      <ScreenHeader title="Detections">
        <Link className={link + ' mr-2 self-center text-sm'} to="/hunts">
          Historical reviews
        </Link>
        <Button
          busy={state.loading}
          disabled={editing}
          busyLabel="Refreshing..."
          onClick={() => {
            setMessage('');
            refresh();
          }}
        >
          Refresh
        </Button>
      </ScreenHeader>
      <p className="max-w-[72ch] text-sm text-muted">
        Enabled rules create alerts from newly recorded application activity. Check a rule against
        its examples before enabling it.
      </p>
      {state.error ? (
        <ErrorNotice
          analytics={analytics}
          capability="detections.list"
          code={state.error}
          surface="page"
        />
      ) : !state.data ? (
        <p role="status" className="text-sm text-muted">
          Loading rules...
        </p>
      ) : !current ? (
        <p className="text-sm text-muted">No rules installed.</p>
      ) : (
        <div className="ph-no-capture flex min-w-0 flex-col gap-4">
          <Field
            htmlFor="rule-choice"
            label={
              'Application rule (' +
              items.filter((r) => r.enabled).length +
              ' of ' +
              items.length +
              ' enabled)'
            }
          >
            <select
              className={INPUT}
              id="rule-choice"
              disabled={state.loading || editing}
              value={current.key}
              onChange={(e) => {
                setSelected(e.target.value);
                setMessage('');
              }}
            >
              {items.map((r) => (
                <option key={r.key} value={r.key}>
                  {r.title.text} / {r.enabled ? 'Enabled' : 'Off'} / {r.key}
                </option>
              ))}
            </select>
          </Field>
          {message ? (
            <p role="status" className="text-sm text-muted">
              {message}
            </p>
          ) : null}
          <Rule
            key={current.key + '-' + String(current.version)}
            row={current}
            revision={revision}
            saved={saved}
            reload={state.reload}
            onEdit={setEditing}
          />
        </div>
      )}
      <BehavioralIntelligencePanel revision={revision} />
    </div>
  );
}

function Rule({
  row,
  revision,
  saved,
  reload,
  onEdit,
}: {
  row: Detection;
  revision: number;
  saved: (key: string, note: string) => void;
  reload: () => void;
  onEdit: (editing: boolean) => void;
}) {
  const { api, account, analytics } = useApp();
  const admin = account.role === 'admin';
  const [version, setVersion] = useState(row.version);
  const [draft, setDraft] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [target, setTarget] = useState<'editor' | 'range' | 'rule'>('editor');
  const [error, setError] = useState<{ code: string; action: Action } | null>(null);
  const [result, setResult] = useState<RuleTested | null>(null);
  const [busy, setBusy] = useState<Action | null>(null);
  const [since, setSince] = useState(() => localInputValue(new Date(Date.now() - day)));
  const [until, setUntil] = useState(() => localInputValue(new Date()));
  const input = { key: row.key, ...(version ? { version } : {}) };
  const state = useLoad(
    () => api.call('detections.get', input, ruleSchema),
    JSON.stringify([input, revision])
  );
  const locked = !!busy || state.loading || !state.data;
  const body = state.data ? prettyJson(state.data.document.text) : '';
  const subjects = state.data ? ruleSubjectsOf(state.data.document.text) : [];
  const value = draft ?? body;
  const dirty = draft !== null && draft !== body;
  useEffect(() => {
    onEdit(dirty || !!busy);
    return () => onEdit(false);
  }, [dirty, busy, onEdit]);
  const feedback = error ? (
    <ErrorNotice analytics={analytics} capability={error.action} code={error.code} surface="form" />
  ) : notice ? (
    <p role="status" className="text-sm font-medium">
      {notice}
    </p>
  ) : null;
  const start = isoFromLocal(since),
    end = isoFromLocal(until);
  const span = start && end ? Date.parse(end) - Date.parse(start) : 0;
  const valid = span > 0 && span <= 92 * day;
  function reset() {
    setNotice('');
    setResult(null);
    setError(null);
  }
  async function act(action: Action) {
    if (locked) return;
    reset();
    setTarget(
      action === 'detections.run'
        ? 'range'
        : action === 'detections.replay' || action === 'detections.set_enabled'
          ? 'rule'
          : 'editor'
    );
    setBusy(action);
    const key = row.key;
    try {
      if (action === 'detections.set_enabled') {
        const changed = await api.call(
          action,
          { key, enabled: !row.enabled, expected_version: row.version },
          enabledSchema
        );
        setNotice(changed.enabled ? 'Rule enabled for new activity.' : 'Rule paused.');
        reload();
      } else if (action === 'detections.replay') {
        const run = await api.call(action, { key }, replayedSchema);
        setNotice(
          run.passed
            ? 'All saved examples passed. Result recorded.'
            : 'Some examples failed. Result recorded.'
        );
        reload();
      } else if (action === 'detections.run') {
        if (!valid) return;
        const job = await api.call(action, { key, since: start, until: end }, jobSchema);
        setNotice(
          job.deduplicated ? 'This range is already queued.' : 'Range queued for evaluation.'
        );
      } else {
        let document: Record<string, unknown>;
        try {
          document = json.parse(JSON.parse(value) as unknown);
        } catch {
          setNotice('Enter a valid JSON object.');
          return;
        }
        if (action === 'detections.validate') {
          const checked = await api.call(action, { document }, validation);
          if (checked.valid) setNotice('Rule format is valid.');
          else setResult({ passed: false, issues: checked.issues, results: [] });
        } else if (action === 'detections.test') {
          setResult(await api.call(action, { document }, ruleTestedSchema));
        } else {
          if (row.builtin && document.key === key) {
            setNotice('Choose a new key before saving a copy.');
            return;
          }
          const rule = await api.call(
            action,
            { document, ...(document.key === key ? { expected_version: row.version } : {}) },
            savedSchema
          );
          setDraft(null);
          saved(
            rule.key,
            rule.changed
              ? 'Version ' + rule.version + ' saved. Review it before enabling.'
              : 'This version is already saved.'
          );
        }
      }
    } catch (caught) {
      setError({ code: errorCodeOf(caught), action });
    } finally {
      setBusy(null);
    }
  }
  return (
    <section
      className="grid min-w-0 items-start gap-4 [overflow-wrap:anywhere] xl:grid-cols-[minmax(18rem,2fr)_minmax(0,3fr)]"
      aria-label="Selected rule"
    >
      <div className="min-w-0 space-y-4">
        <div className={card + ' space-y-3'}>
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 className="text-base font-semibold">
              <Text value={row.title} />
            </h2>
            <Mark value={row.severity} />
          </div>
          <p className="text-xs text-muted">
            {row.builtin ? 'Built in' : 'Custom'} &middot; {row.key} &middot;{' '}
            {row.version ? 'v' + row.version : 'Pending installation'}
          </p>
          <p>
            <Text value={row.description} />
          </p>
          <p className="text-xs text-muted">Actions &middot; {row.actions.join(', ')}</p>
          <dl className="space-y-2 border-y border-line py-3">
            {subjects.length > 0 ? (
              <div>
                <dt className="text-xs text-muted">Alert subject</dt>
                <dd>{formatRuleSubjects(subjects)}</dd>
              </div>
            ) : null}
            <div>
              <dt className="text-xs text-muted">Source coverage</dt>
              <dd>
                {row.source.state === 'live'
                  ? row.source.views.join(', ') || 'Recent activity'
                  : 'No recent qualifying activity'}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted">Alerts</dt>
              <dd>
                {row.alerts_7d} in 7 days &middot; {row.alerts_30d} in 30 days
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted">Last evaluation</dt>
              <dd>{formatTime(row.last_run_at) || 'No runs yet'}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted">Saved examples ({row.tests})</dt>
              <dd>
                {row.last_replay_passed === null
                  ? 'No result recorded'
                  : (row.last_replay_passed ? 'Passed' : 'Failed') +
                    ' / ' +
                    formatTime(row.last_replay_at)}
              </dd>
            </div>
          </dl>
          <div className="flex flex-wrap items-center gap-2">
            {admin ? (
              <Button
                variant={row.enabled ? 'secondary' : 'primary'}
                busy={busy === 'detections.set_enabled'}
                busyLabel="Updating..."
                disabled={locked || dirty || version !== row.version}
                onClick={() => void act('detections.set_enabled')}
              >
                {row.enabled ? 'Pause rule' : 'Enable rule'}
              </Button>
            ) : null}
            <Button
              disabled={locked || dirty || version !== row.version}
              busy={busy === 'detections.replay'}
              busyLabel="Checking..."
              onClick={() => void act('detections.replay')}
            >
              Record example results
            </Button>
          </div>
          {target === 'rule' ? feedback : null}
          {!admin ? (
            <p className="text-xs text-muted">Only administrators can change or enable rules.</p>
          ) : null}
          {dirty || version !== row.version ? (
            <p className="text-xs text-muted">
              Return to the latest saved version to change activation or record results.
            </p>
          ) : null}
        </div>
        <details className={card}>
          <summary className="cursor-pointer font-medium">Evaluate stored activity</summary>
          <form
            className="mt-3 space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              if (valid) void act('detections.run');
            }}
          >
            <p className="text-muted">
              The worker uses the current saved rule and can open cases even when the rule is
              paused. To review matches first, use{' '}
              <Link to="/hunts" className={link}>
                historical reviews
              </Link>
              .
            </p>
            <Field label="From (local)" htmlFor="rule-since">
              <input
                id="rule-since"
                className={INPUT}
                type="datetime-local"
                required
                value={since}
                readOnly={!!busy}
                onChange={(e) => {
                  reset();
                  setSince(e.target.value);
                }}
              />
            </Field>
            <Field label="Until (local)" htmlFor="rule-until">
              <input
                id="rule-until"
                className={INPUT}
                type="datetime-local"
                required
                value={until}
                readOnly={!!busy}
                onChange={(e) => {
                  reset();
                  setUntil(e.target.value);
                }}
              />
            </Field>
            {!valid ? (
              <p role="alert" className="text-danger">
                Choose a positive interval of up to 92 days.
              </p>
            ) : null}
            <Button
              type="submit"
              disabled={!valid || locked || dirty || version !== row.version}
              busy={busy === 'detections.run'}
              busyLabel="Queueing..."
            >
              Queue evaluation
            </Button>
            {target === 'range' ? feedback : null}
          </form>
        </details>
      </div>
      <div className={card + ' space-y-3'}>
        {state.error ? (
          <ErrorNotice
            capability="detections.get"
            code={state.error}
            surface="page"
            analytics={analytics}
          />
        ) : !state.data ? (
          <p role="status" className="text-muted">
            Loading rule...
          </p>
        ) : (
          <>
            <Field htmlFor="rule-version" label="Saved version">
              <select
                className={INPUT}
                id="rule-version"
                value={version ?? ''}
                disabled={locked || dirty}
                onChange={(e) => {
                  reset();
                  setDraft(null);
                  setVersion(Number(e.target.value));
                }}
              >
                {state.data.versions.map((v) => (
                  <option key={v.version} value={v.version}>
                    v{v.version} / {formatTime(v.created_at)} / {v.created_by_kind}
                  </option>
                ))}
              </select>
            </Field>
            <Field
              htmlFor="rule-json"
              label="Rule JSON"
              hint={
                admin
                  ? 'Use a new key for a copy. Saving a changed custom rule pauses it until you enable it again.'
                  : 'Draft changes can be checked locally. An administrator can save a version.'
              }
            >
              <textarea
                id="rule-json"
                className={INPUT + ' h-80 resize-y font-mono text-xs leading-relaxed'}
                spellCheck={false}
                value={value}
                readOnly={locked}
                onChange={(e) => {
                  reset();
                  setDraft(e.target.value);
                }}
              />
            </Field>
            <div className="flex flex-wrap gap-2">
              <Button
                disabled={locked}
                busy={busy === 'detections.validate'}
                busyLabel="Validating..."
                onClick={() => void act('detections.validate')}
              >
                Validate
              </Button>
              <Button
                disabled={locked}
                busy={busy === 'detections.test'}
                busyLabel="Testing..."
                onClick={() => void act('detections.test')}
              >
                Test examples
              </Button>
              {admin ? (
                <Button
                  variant="primary"
                  disabled={locked || !dirty || !result?.passed}
                  busy={busy === 'detections.save'}
                  busyLabel="Saving..."
                  onClick={() => void act('detections.save')}
                >
                  {row.builtin ? 'Save a copy' : 'Save version'}
                </Button>
              ) : null}
              {dirty ? (
                <Button
                  variant="quiet"
                  disabled={locked}
                  onClick={() => {
                    reset();
                    setDraft(null);
                  }}
                >
                  Discard changes
                </Button>
              ) : null}
            </div>
            {dirty && admin && !result?.passed ? (
              <p className="text-xs text-muted">
                Test both matching and non-matching examples before saving.
              </p>
            ) : null}
            {target === 'editor' ? feedback : null}
            {result ? (
              <div className="space-y-2" role="status">
                <strong>
                  {result.passed ? 'All examples passed.' : 'Check the rule and examples.'}
                </strong>
                {result.issues.map((issue, i) => (
                  <p key={i} className="text-danger">
                    <Text value={issue} />
                  </p>
                ))}
                {result.results.map((r, i) => (
                  <p key={i}>
                    <Text value={r.name} /> &middot; {r.passed ? 'Passed' : 'Failed'} &middot;{' '}
                    {r.alerts} {r.alerts === 1 ? 'alert' : 'alerts'}
                  </p>
                ))}
              </div>
            ) : null}
          </>
        )}
      </div>
    </section>
  );
}
