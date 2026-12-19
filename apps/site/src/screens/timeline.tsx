import {
  ArrowClockwise,
  BellRinging,
  Briefcase,
  CheckCircle,
  ClockCounterClockwise,
  FileArrowDown,
  Flag,
  ListChecks,
  Note,
  NotePencil,
  PencilSimple,
  ShieldCheck,
  UserCircle,
} from '@phosphor-icons/react';
import { useEffect, useId, useRef, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf } from '../api.js';
import { label } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, ErrorNotice, Field, INPUT, Text, useApp } from '../ui.js';

const groups = {
  all: 'All changes',
  case: 'Case and ownership',
  alerts: 'Alerts',
  notes: 'Notes',
  tasks: 'Checklists and tasks',
  drafts: 'Investigation drafts',
  responses: 'Response decisions',
  conclusions: 'Signed conclusions',
};
const assessments = {
  expected: 'Expected activity',
  confirmed_issue: 'Confirmed issue',
  inconclusive: 'Inconclusive',
  follow_up: 'Follow-up needed',
};
const external = z.object({ untrusted: z.literal(true), text: z.string() });
const signed = z.object({
  author_id: z.guid(),
  signed_at: z.string(),
  brief: external,
  assessment: z.enum(['expected', 'confirmed_issue', 'inconclusive', 'follow_up']),
});
const entry = z.object({
  id: z.guid(),
  category: z.string(),
  record_id: z.guid(),
  at: z.string(),
  previous_state: z.string().nullable(),
  state: z.string(),
  actor_kind: z.string().nullable(),
  actor_id: z.guid().nullable(),
  assignee_id: z.guid().nullable(),
  severity: z.string().nullable(),
  event_count: z.int().nullable(),
  detail: external.nullable(),
  reconstructed: z.boolean(),
});
type Entry = z.infer<typeof entry>;
const history = z.object({
  items: z.array(entry),
  next_cursor: z.string().nullable(),
  revision: z.string(),
  export_limit: z.int(),
  latest: signed.nullable(),
  summary: z.object({
    operations: z.int(),
    reconstructed: z.int(),
    alerts: z.int(),
    reported_events: z.int(),
    retained_events: z.int(),
    first_activity: z.string().nullable(),
    last_activity: z.string().nullable(),
    notes: z.int(),
    tasks: z.int(),
    completed: z.int(),
    drafts: z.int(),
    accepted: z.int(),
    dismissed: z.int(),
    proposals: z.int(),
    approvals: z.int(),
    signoff: z.object({ later_changes: z.int() }).nullable(),
  }),
});
const download = z.object({
  format: z.enum(['json', 'markdown']),
  content: z.string(),
  operations: z.int(),
});
type Format = z.infer<typeof download>['format'];

function entryCount(n: number) {
  return n === 1 ? '1 entry' : n + ' entries';
}
function eventCount(n: number) {
  return n === 1 ? '1 event' : n + ' events';
}
function accountRef(id: string, me: string) {
  return id === me ? 'you' : 'account ' + shortId(id);
}
function description(row: Entry): string {
  const before = row.previous_state,
    after = row.state;
  const change = before && before !== after ? before + ' to ' + after : after;
  switch (row.category) {
    case 'opening':
      return 'Case opened';
    case 'status':
      return (row.reconstructed ? 'Recorded status / ' : 'Status changed to ') + after;
    case 'assignment':
      if (row.reconstructed) return 'Recorded assignment / ' + after;
      return after === 'unassigned'
        ? 'Assignment cleared'
        : after === 'reassigned'
          ? 'Case reassigned'
          : 'Case assigned';
    case 'severity':
      return 'Severity ' + change;
    case 'verdict':
      return 'Verdict ' + change;
    case 'alert':
      return 'Alert ' + shortId(row.record_id) + ' / ' + (before === after ? 'updated' : change);
    case 'note':
      return 'Note added';
    case 'checklist':
      return label(after) + ' checklist started';
    case 'task':
      return (
        'Task ' +
        shortId(row.record_id) +
        ' / ' +
        (row.reconstructed
          ? after
          : before === 'done'
            ? 'reopened'
            : after === 'done'
              ? 'completed'
              : 'added')
      );
    case 'draft':
      return (
        'Investigation ' +
        shortId(row.record_id) +
        ' / ' +
        (after === 'draft' ? 'ready for review' : after)
      );
    case 'proposal':
      return 'Proposal ' + shortId(row.record_id) + ' / ' + after.replaceAll('_', ' ');
    case 'conclusion':
      return 'Signed conclusion / ' + label(after);
    default:
      return label(row.category);
  }
}
function eventIcon(kind: string) {
  switch (kind) {
    case 'opening':
      return Briefcase;
    case 'alert':
      return BellRinging;
    case 'assignment':
      return UserCircle;
    case 'note':
      return Note;
    case 'checklist':
    case 'task':
      return ListChecks;
    case 'conclusion':
      return CheckCircle;
    case 'draft':
      return NotePencil;
    case 'severity':
      return Flag;
    case 'proposal':
      return ShieldCheck;
    default:
      return ClockCounterClockwise;
  }
}
function HistoryRow({ row, showText }: { row: Entry; showText: boolean }) {
  const { account } = useApp();
  const actor =
    row.actor_kind === 'account' && row.actor_id
      ? accountRef(row.actor_id, account.id)
      : row.actor_kind;
  const title = description(row);
  const Icon = eventIcon(row.category);
  return (
    <li className="history-entry" data-kind={row.category}>
      <span className="history-symbol" aria-hidden>
        <Icon size={15} />
      </span>
      <time dateTime={row.at} title={row.at}>
        {formatTime(row.at)}
      </time>
      <div className="min-w-0 text-sm [overflow-wrap:anywhere]">
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
          <span className="font-medium">{title}</span>
          {row.severity ? (
            <span className="text-xs text-muted">{label(row.severity)} severity</span>
          ) : null}
          {row.event_count !== null ? (
            <span className="text-xs text-muted">{eventCount(row.event_count)} reported</span>
          ) : null}
          {row.assignee_id ? (
            <span className="text-xs text-muted">To {accountRef(row.assignee_id, account.id)}</span>
          ) : null}
          {actor ? <span className="text-xs text-muted">By {actor}</span> : null}
          {row.reconstructed ? <span className="text-xs text-muted">Reconstructed</span> : null}
        </div>
        {showText && row.detail ? (
          <p className="ph-no-capture mt-1 whitespace-pre-wrap text-sm [overflow-wrap:anywhere]">
            <Text value={row.detail} />
          </p>
        ) : null}
      </div>
    </li>
  );
}
function Summary({ data }: { data: z.infer<typeof history> }) {
  const { account } = useApp();
  const s = data.summary,
    latest = data.latest,
    changes = s.signoff?.later_changes ?? 0;
  const totals = [
    ['Linked alerts', s.alerts],
    ['Retained events', s.retained_events],
    ['Notes', s.notes],
    ['Tasks complete', s.completed + ' of ' + s.tasks],
    ['Runs accepted', s.accepted + ' of ' + s.drafts],
    ['Approvals', s.approvals + ' of ' + s.proposals],
  ] as const;
  return (
    <div className="flex min-w-0 flex-col gap-3">
      <dl className="case-totals">
        {totals.map(([name, value]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      {s.retained_events || s.reported_events ? (
        <p className="text-xs text-muted">
          Alerts reported {eventCount(s.reported_events)}. Counts can overlap or exceed the retained
          sample.
          {s.first_activity && s.last_activity
            ? ' Retained activity spans ' +
              formatTime(s.first_activity) +
              ' to ' +
              formatTime(s.last_activity) +
              '.'
            : ''}
        </p>
      ) : null}
      {s.reconstructed > 0 ? (
        <p className="text-xs text-muted">
          This history includes {s.reconstructed} reconstructed{' '}
          {s.reconstructed === 1 ? 'entry' : 'entries'}. Some earlier changes are unknown.
        </p>
      ) : null}
      {latest ? (
        <div className="flex min-w-0 flex-col gap-1 rounded-[var(--radius-control)] bg-sunken p-3 text-sm">
          <p className="font-semibold">{assessments[latest.assessment]}</p>
          <p className="ph-no-capture whitespace-pre-wrap [overflow-wrap:anywhere]">
            <Text value={latest.brief} />
          </p>
          <p className="ph-no-capture text-xs text-muted">
            Signed by {accountRef(latest.author_id, account.id)} on{' '}
            <time dateTime={latest.signed_at} title={latest.signed_at}>
              {new Intl.DateTimeFormat(undefined, {
                dateStyle: 'medium',
                timeStyle: 'medium',
              }).format(new Date(latest.signed_at))}
            </time>
          </p>
          {changes > 0 ? (
            <p className="font-medium">
              {changes === 1 ? 'One change since signoff.' : changes + ' changes since signoff.'}{' '}
              Review the history before handing off.
            </p>
          ) : null}
        </div>
      ) : (
        <p className="text-sm text-muted">No signed conclusion yet.</p>
      )}
    </div>
  );
}
function saveFile(data: z.infer<typeof download>) {
  const json = data.format === 'json';
  const url = URL.createObjectURL(
    new Blob([data.content], {
      type: json ? 'application/json;charset=utf-8' : 'text/markdown;charset=utf-8',
    })
  );
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = 'incident-handoff.' + (json ? 'json' : 'md');
    link.click();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

export function CaseTimeline({
  caseId,
  source,
  refreshing,
}: {
  caseId: string;
  source: object;
  refreshing: boolean;
}) {
  const { api, analytics } = useApp();
  const id = useId();
  const [group, setGroup] = useState('all');
  const [pages, setPages] = useState<string[]>([]);
  const [active, setActive] = useState<'sign' | Format | null>(null);
  const [error, setError] = useState<{ code: string; capability: string } | null>(null);
  const [message, setMessage] = useState('');
  const [signing, setSigning] = useState<string | null>(null);
  const [assessment, setAssessment] = useState('');
  const [brief, setBrief] = useState('');
  const cursor = pages.at(-1);
  const input = { case_id: caseId, group, limit: 5, ...(cursor ? { cursor } : {}) };
  const state = useLoad(() => api.call('timeline.list', input, history), JSON.stringify(input));
  const { reload, data } = state;
  // A case change has two reads. Close the gap between the parent refresh
  // and the effect starting our own read, even when the old rows stay visible.
  const [historySource, setHistorySource] = useState(source);
  const loading = refreshing || source !== historySource || state.loading;
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  // The parent receives a fresh case after a note, state change or task update.
  useEffect(() => {
    if (source === historySource) return;
    setHistorySource(source);
    setPages([]);
    setMessage('');
    reload();
  }, [source, historySource, reload]);
  const busy = loading || active !== null;
  const stale = error?.code === 'conflict';
  const capped = !!data && data.summary.operations > data.export_limit;
  function refresh() {
    setPages([]);
    setMessage('');
    setError(null);
    reload();
  }
  function cancel() {
    if (active) return;
    setSigning(null);
    setAssessment('');
    setBrief('');
    setError(null);
  }
  async function sign() {
    if (!signing || busy || !assessment || !brief.trim()) return;
    setActive('sign');
    setMessage('');
    setError(null);
    try {
      await api.call(
        'timeline.conclude',
        { case_id: caseId, revision: signing, assessment, brief },
        signed
      );
      if (!mounted.current) return;
      setSigning(null);
      setBrief('');
      setAssessment('');
      setPages([]);
      setMessage('Conclusion signed.');
      reload();
    } catch (failure) {
      const code = errorCodeOf(failure);
      setError({ capability: 'timeline.conclude', code });
      if (code === 'conflict') setSigning(null);
    } finally {
      setActive(null);
    }
  }
  async function handoff(format: Format) {
    if (!data || busy || capped || stale) return;
    setActive(format);
    setError(null);
    setMessage('');
    try {
      const file = await api.call(
        'timeline.export',
        { case_id: caseId, revision: data.revision, format },
        download
      );
      if (!mounted.current) return;
      if (file.format !== format || file.operations !== data.summary.operations)
        throw new Error('Handoff incomplete.');
      saveFile(file);
      setMessage(
        (format === 'json' ? 'JSON' : 'Markdown') +
          ' handoff prepared with ' +
          entryCount(file.operations) +
          '.'
      );
    } catch (failure) {
      setError({ capability: 'timeline.export', code: errorCodeOf(failure) });
    } finally {
      setActive(null);
    }
  }
  const failure = error ? (
    <ErrorNotice
      code={error.code}
      surface="form"
      analytics={analytics}
      capability={error.capability}
    />
  ) : null;
  const next = data?.next_cursor;
  return (
    <section aria-labelledby="case-history" className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="case-history" tabIndex={-1} className="text-sm font-semibold">
          Case history and handoff
        </h2>
        <Button onClick={refresh} disabled={busy}>
          <ArrowClockwise size={15} aria-hidden /> Refresh history
        </Button>
      </div>
      <div className="case-ledger flex flex-col gap-4">
        {state.error ? (
          <ErrorNotice
            code={state.error}
            capability="timeline.list"
            surface="page"
            analytics={analytics}
          />
        ) : null}
        {state.error === 'conflict' ? (
          <p className="text-sm">History changed. Refresh history to return to the first page.</p>
        ) : null}
        {loading ? (
          <p role="status" className="text-sm text-muted">
            Loading case history...
          </p>
        ) : null}
        {data ? (
          <>
            <Summary data={data} />
            <div className="flex flex-wrap items-end justify-between gap-2 border-t border-line pt-3">
              <Field label="History filter" htmlFor={id + '-filter'}>
                <select
                  className={INPUT}
                  id={id + '-filter'}
                  value={group}
                  disabled={busy}
                  onChange={(e) => {
                    setPages([]);
                    setMessage('');
                    setGroup(e.currentTarget.value);
                  }}
                >
                  {Object.entries(groups).map(([value, name]) => (
                    <option key={value} value={value}>
                      {name}
                    </option>
                  ))}
                </select>
              </Field>
              <p className="text-xs text-muted">
                Oldest first. {entryCount(data.summary.operations)} in total.
              </p>
            </div>
            {data.items.length ? (
              <ol aria-label="Recorded changes" aria-busy={loading} className="min-w-0">
                {data.items.map((row) => (
                  <HistoryRow
                    key={row.id}
                    row={row}
                    showText={group !== 'all' || row.category === 'alert'}
                  />
                ))}
              </ol>
            ) : (
              <p className="text-sm text-muted">No entries match this filter.</p>
            )}
            {group === 'all' && data.summary.notes + data.summary.tasks > 0 ? (
              <p className="text-xs text-muted">
                Filter by notes or tasks to read their full text.
              </p>
            ) : null}
            {pages.length || next ? (
              <nav className="flex flex-wrap justify-end gap-2" aria-label="Case history pages">
                <Button
                  disabled={busy || !pages.length}
                  onClick={() => setPages((stack) => stack.slice(0, -1))}
                >
                  Earlier entries
                </Button>
                <Button
                  disabled={busy || !next}
                  onClick={() => {
                    if (next) setPages((stack) => [...stack, next]);
                  }}
                >
                  Later entries
                </Button>
              </nav>
            ) : null}
            <div className="case-handoff flex flex-col gap-2">
              <h3 className="text-base font-semibold">Incident handoff</h3>
              <p className="text-xs text-muted">
                Downloads include all changes, dates and assessments across every page and filter.
                They omit free text, personal details and provider records.
              </p>
              {capped ? (
                <p className="text-sm">
                  This history exceeds the {data.export_limit} entry limit. Review it here. Partial
                  downloads are disabled.
                </p>
              ) : null}
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="primary"
                  disabled={busy || stale}
                  onClick={() => {
                    setSigning(data.revision);
                    setMessage('');
                    setError(null);
                  }}
                >
                  <PencilSimple size={16} aria-hidden />{' '}
                  {brief ? 'Continue conclusion' : 'Write conclusion'}
                </Button>
                <Button
                  busy={active === 'json'}
                  busyLabel="Preparing JSON..."
                  disabled={busy || stale || capped}
                  onClick={() => void handoff('json')}
                >
                  <FileArrowDown size={16} aria-hidden /> Download JSON
                </Button>
                <Button
                  busy={active === 'markdown'}
                  busyLabel="Preparing Markdown..."
                  disabled={busy || stale || capped}
                  onClick={() => void handoff('markdown')}
                >
                  <FileArrowDown size={16} aria-hidden /> Download Markdown
                </Button>
              </div>
            </div>
          </>
        ) : null}
        {message ? (
          <p role="status" className="text-sm">
            {message}
          </p>
        ) : null}
        {stale ? (
          <p role="alert" className="text-sm text-danger">
            History changed. Refresh history and review the new entries.
            {brief ? ' Your draft is still here.' : ''}
          </p>
        ) : !signing ? (
          failure
        ) : null}
      </div>
      <Dialog open={signing !== null} title="Sign a case conclusion" onClose={cancel}>
        <p className="text-sm text-muted">
          This adds a permanent entry under your account. Signing leaves the case status and any
          proposals unchanged.
        </p>
        <Field label="Assessment" htmlFor={id + '-assessment'} hint="Included in the handoff.">
          <select
            className={INPUT}
            id={id + '-assessment'}
            value={assessment}
            disabled={!!active}
            onChange={(e) => setAssessment(e.currentTarget.value)}
          >
            <option value="">Choose an assessment</option>
            {Object.entries(assessments).map(([value, name]) => (
              <option key={value} value={value}>
                {name}
              </option>
            ))}
          </select>
        </Field>
        <Field
          label="Your conclusion"
          htmlFor={id + '-brief'}
          hint="Visible on this case only. Leave out sensitive information."
        >
          <textarea
            id={id + '-brief'}
            className={INPUT + ' ph-no-capture py-2'}
            rows={4}
            value={brief}
            maxLength={2000}
            disabled={!!active}
            onChange={(e) => setBrief(e.currentTarget.value)}
          />
        </Field>
        {failure}
        <div className="flex flex-wrap justify-end gap-2">
          <Button disabled={!!active} onClick={cancel}>
            Cancel
          </Button>
          <Button
            busy={active === 'sign'}
            busyLabel="Signing..."
            variant="primary"
            disabled={busy || !brief.trim() || !assessment}
            onClick={() => void sign()}
          >
            Sign conclusion
          </Button>
        </div>
      </Dialog>
    </section>
  );
}
