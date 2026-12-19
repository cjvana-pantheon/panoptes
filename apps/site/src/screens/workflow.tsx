import { useFilterReset } from './filter-reset.js';
import { workflowExportSize } from '@panoptes/core/workflow';
import {
  ArrowClockwise,
  ArrowDown,
  CalendarBlank,
  ChatCircleText,
  DownloadSimple,
  MagnifyingGlass,
  FolderSimple,
  UserCircle,
} from '@phosphor-icons/react';
import './work-list.css';
import { type ReactNode, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { inactiveOwnerLabel } from './ticket-owner.js';
import { pageOf } from '../api.js';
import { SEVERITIES, label } from '../enums.js';
import { shortId } from '../format.js';
import { navigate, useHistoryState } from '../navigation.js';
import { Button, Field, INPUT, Link, Mark, ScreenHeader, Text, useApp } from '../ui.js';
import { Deadlines, Exceptions } from './workflow-settings.js';
import { Rules } from './workflow-rules.js';
import {
  Deadline,
  Select,
  ack,
  bar,
  card,
  column,
  hint,
  outside,
  rows,
  useAction,
  useListState,
  useRows,
} from './workflow-ui.js';

const workTypes = ['finding', 'case'] as const;
const urls = z.object({
  view: z.enum(['queue', 'exceptions', 'rules', 'deadlines']).optional(),
  queue: z.enum(['mine', 'unassigned', 'all']).optional(),
  severity: z.enum(SEVERITIES).optional(),
  due: z.enum(['overdue', 'week', 'none']).optional(),
  kind: z.enum(workTypes).optional(),
  q: z.string().max(200).optional(),
  finding_id: z.guid().optional(),
});
const ticket = z.object({
  id: z.guid(),
  kind: z.enum(workTypes),
  title: outside,
  repository: outside.nullable(),
  workspace: outside.nullable(),
  severity: z.enum(SEVERITIES),
  owner_account_id: z.guid().nullable(),
  owner_inactive: z.boolean(),
  owner_name: outside.nullable(),
  status: z.string(),
  opened_at: z.string(),
  due_at: z.string().nullable(),
  overdue: z.boolean(),
  comments: z.int(),
  labels: z.array(outside),
});
const exportPage = pageOf(ticket).extend({ export_size: workflowExportSize.optional() });
const routes = {
  queue: 'Queue',
  exceptions: 'Exceptions',
  rules: 'Workflow rules',
  deadlines: 'Deadlines',
};

export function WorkflowScreen(): ReactNode {
  const { account } = useApp();
  const state = useHistoryState();
  const start = urls.safeParse(JSON.parse(state)).data;
  const admin = account.role === 'admin';
  const view = start?.view === 'rules' && !admin ? 'queue' : (start?.view ?? 'queue');
  return (
    <section className={column + ' workflow-screen work-surface'}>
      <ScreenHeader title="My work">
        <div className="work-views" role="group" aria-label="Work sections">
          {Object.entries(routes)
            .filter(([k]) => admin || k !== 'rules')
            .map(([k, name]) => (
              <button
                type="button"
                key={k}
                onKeyDown={(event) => {
                  const button = event.currentTarget;
                  const parent = button.parentElement;
                  const next = {
                    ArrowRight: button.nextElementSibling ?? parent?.firstElementChild,
                    ArrowLeft: button.previousElementSibling ?? parent?.lastElementChild,
                    Home: parent?.firstElementChild,
                    End: parent?.lastElementChild,
                  }[event.key];
                  if (next instanceof HTMLButtonElement) {
                    event.preventDefault();
                    next.focus();
                  }
                }}
                aria-pressed={view === k}
                onClick={() => navigate('/work', { state: { view: k } })}
              >
                {name}
              </button>
            ))}
        </div>
      </ScreenHeader>
      {view === 'rules' ? (
        <Rules />
      ) : view === 'deadlines' ? (
        <Deadlines />
      ) : view === 'exceptions' ? (
        <Exceptions key={state} findingId={start?.finding_id ?? null} />
      ) : (
        <Queue initial={start} />
      )}
    </section>
  );
}

function Queue({ initial }: { initial: z.output<typeof urls> | undefined }): ReactNode {
  const { api } = useApp();
  const resetFocus = useFilterReset();
  const queue = initial?.queue ?? 'mine';
  const severity = initial?.severity ?? '';
  const due = initial?.due ?? '';
  const kind = initial?.kind ?? '';
  const q = initial?.q ?? '';
  const [settled, setSettled] = useState(q);
  useEffect(() => {
    const timer = window.setTimeout(() => setSettled(q), 200);
    return () => window.clearTimeout(timer);
  }, [q]);
  const pending = settled !== q;
  const params = {
    queue,
    ...(kind ? { kind } : {}),
    ...(due ? { due } : {}),
    ...(severity ? { severity } : {}),
    ...(settled.trim() ? { q: settled.trim() } : {}),
  };
  const route = useListState();
  const page = useRows('workflow.tickets', params, ticket, route);
  const claim = useAction();
  const [claiming, setClaiming] = useState('');
  const [refresh, setRefresh] = useState(0);
  const result = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (claiming && !claim.busy) result.current?.focus();
  }, [claiming, claim.busy]);
  // Keep filters in the current history entry. Editing a field should not
  // create a browser history step or put the search in an address or log.
  function change(patch: Record<string, string>): void {
    const state: Record<string, string> = { view: 'queue', ...params, q, ...patch };
    for (const key of Object.keys(state)) if (!state[key]) delete state[key];
    navigate('/work', { state, replace: true });
    claim.reset();
  }
  function clear(): void {
    change({ kind: '', severity: '', due: '', q: '' });
  }
  function take(id: string, kind: string, inactiveOwner: string | null): void {
    setClaiming(id);
    claim.run(async () => {
      await api.call(
        'workflow.claim',
        { id, kind, ...(inactiveOwner ? { inactive_owner_id: inactiveOwner } : {}) },
        ack
      );
      page.reload();
      return 'Assigned to you. Open Mine to see your ticket.';
    });
  }
  return (
    <>
      <div className={bar + ' work-bar justify-between'}>
        <div role="group" aria-label="Assignment" className="option-track work-owner">
          {['mine', 'unassigned', 'all'].map((q) => (
            <button
              key={q}
              type="button"
              aria-pressed={queue === q}
              onClick={() => {
                change({ queue: q });
              }}
              disabled={claim.busy}
            >
              {q === 'all' ? 'All work' : label(q)}
            </button>
          ))}
        </div>
        <Button
          className="work-refresh"
          title="Refresh"
          onClick={() => {
            setRefresh((value) => value + 1);
            claim.reset();
            page.reload();
          }}
          disabled={pending || claim.busy}
          busy={page.busy}
        >
          <ArrowClockwise aria-hidden="true" size={16} /> <span>Refresh</span>
        </Button>
      </div>
      <fieldset disabled={claim.busy} className="work-filter queue-filters">
        <Field label="Search work" htmlFor="work-query">
          <div className="relative">
            <MagnifyingGlass
              aria-hidden="true"
              size={16}
              className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-muted"
            />
            <input
              id="work-query"
              ref={resetFocus.field}
              className={INPUT + ' pl-9'}
              type="search"
              maxLength={200}
              placeholder="Title or path"
              title="Search by title, owner, repository or workspace path"
              value={q}
              onChange={(e) => change({ q: e.target.value })}
            />
          </div>
        </Field>
        <Select
          title="Ticket type"
          name="kind"
          choices={workTypes}
          first="Any type"
          value={kind}
          set={(kind) => change({ kind })}
        />
        <Select
          title="Severity"
          name="severity"
          choices={SEVERITIES.toReversed()}
          first="Any severity"
          value={severity}
          set={(severity) => change({ severity })}
        />
        <Field label="Due" htmlFor="work-due">
          <select
            id="work-due"
            className={INPUT}
            value={due}
            onChange={(e) => change({ due: e.target.value })}
          >
            <option value="">Any deadline</option>
            <option value="overdue">Overdue</option>
            <option value="week">Next 7 days</option>
            <option value="none">No deadline</option>
          </select>
        </Field>
      </fieldset>
      <div className="work-export">
        <Button
          className="work-reset"
          variant="quiet"
          onClick={resetFocus.clear(clear)}
          disabled={claim.busy || (!severity && !kind && !due && !q)}
        >
          Reset filters
        </Button>
        <Export
          key={JSON.stringify([params, q, refresh, claim.busy])}
          params={params}
          disabled={pending || page.busy || !!page.state || page.empty || claim.busy}
        />
      </div>
      {claim.feedback ? (
        <div ref={result} tabIndex={-1}>
          {claim.feedback}
        </div>
      ) : null}
      {pending ? (
        <p role="status" className={hint}>
          Searching work...
        </p>
      ) : (
        (page.state ??
        (page.empty ? (
          <div className={card + ' text-sm text-muted'}>
            {kind || severity || due || q.trim()
              ? 'No tickets match these filters.'
              : queue === 'mine'
                ? 'You have no open tickets. Check Unassigned to claim work.'
                : queue === 'unassigned'
                  ? 'All open tickets have an owner.'
                  : 'No open tickets.'}
          </div>
        ) : (
          <ul ref={page.pageStart} aria-label="Active tickets" className={rows + ' work-list'}>
            {page.items.map((item) => (
              <li key={item.kind + item.id} className="work-entry">
                <div className="work-level">
                  <Mark value={item.severity} />
                  <span>{label(item.status)}</span>
                </div>
                <div className="work-title">
                  <Link
                    className="work-name"
                    to={`/${item.kind}s/${item.id}`}
                    {...(item.kind === 'finding' ? { state: { ...route, origin: 'work' } } : {})}
                  >
                    <Text value={item.title} />
                  </Link>
                  <div className="work-meta">
                    <span>
                      {label(item.kind)} <code title={item.id}>{shortId(item.id)}</code>
                    </span>
                    {item.repository && item.workspace ? (
                      <span className="work-source">
                        <FolderSimple size={14} aria-hidden="true" />
                        <span>
                          <Text value={item.repository} /> / <Text value={item.workspace} />
                        </span>
                      </span>
                    ) : null}
                    <span className="work-notes">
                      <ChatCircleText size={14} aria-hidden="true" />
                      {item.comments} {item.comments === 1 ? 'note' : 'notes'}
                    </span>
                    {item.labels.map((tag) => (
                      <span key={tag.text} className="rounded bg-sunken px-2 py-1">
                        <Text value={tag} />
                      </span>
                    ))}
                  </div>
                </div>
                <div className="work-deadline">
                  <CalendarBlank size={16} aria-hidden="true" />
                  <Deadline date={item.due_at} late={item.overdue} />
                </div>
                <div className="work-person">
                  {item.owner_inactive ? (
                    <span>{inactiveOwnerLabel}</span>
                  ) : item.owner_name ? (
                    <span>
                      <UserCircle aria-hidden="true" size={16} />
                      <Text value={item.owner_name} />
                    </span>
                  ) : (
                    <span>Unassigned</span>
                  )}
                  {!item.owner_account_id || item.owner_inactive ? (
                    <Button
                      disabled={claim.busy}
                      busy={claim.busy && claiming === item.id}
                      busyLabel="Claiming..."
                      onClick={() =>
                        take(item.id, item.kind, item.owner_inactive ? item.owner_account_id : null)
                      }
                    >
                      Claim
                    </Button>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        )))
      )}
      {pending ? null : page.pager}
    </>
  );
}

type Progress = { loaded: number; total: number };

function ExportProgress({ progress }: { progress: Progress | null }) {
  const detail = progress
    ? `${progress.loaded.toLocaleString()} of ${progress.total.toLocaleString()} tickets`
    : 'Counting tickets...';
  return (
    <div className="work-export-meter">
      <span aria-hidden="true">{detail}</span>
      <progress
        aria-label="Tickets loaded"
        aria-valuetext={detail}
        value={progress?.loaded}
        max={progress?.total}
      />
    </div>
  );
}

// Read every page with these exact filters. Stop before saving on a repeat,
// a count mismatch, a failed request or an abandoned selection.
function Export({ params, disabled }: { params: object; disabled: boolean }): ReactNode {
  const { api } = useApp();
  const trigger = useRef<HTMLButtonElement>(null);
  const cancelButton = useRef<HTMLButtonElement>(null);
  const pending = useRef<AbortController | null>(null);
  const task = useAction();
  const [notice, setNotice] = useState<'over_limit' | 'changed' | 'canceled' | null>(null);
  const [progress, setProgress] = useState<Progress | null>(null);
  useLayoutEffect(() => () => pending.current?.abort(), []);
  function cancel(): void {
    // A queued click can arrive between download completion and the next render.
    if (!pending.current || pending.current.signal.aborted) return;
    pending.current.abort();
    setNotice('canceled');
    trigger.current?.focus();
  }
  function start(): void {
    task.run(async () => {
      const controller = new AbortController();
      pending.current = controller;
      setNotice(null);
      setProgress(null);
      try {
        return await download(controller.signal);
      } catch (error) {
        if (!controller.signal.aborted) throw error;
      } finally {
        pending.current = null;
        if (cancelButton.current && cancelButton.current === document.activeElement) {
          trigger.current?.focus();
        }
      }
    });
  }
  async function download(signal: AbortSignal): Promise<string | void> {
    let cursor: string | null = null;
    const records: z.output<typeof ticket>[] = [];
    const ids = new Set<string>();
    let expected: number | undefined;
    do {
      const result: z.output<typeof exportPage> = await api.call(
        'workflow.tickets',
        { ...params, limit: 200, ...(cursor ? { cursor } : { prepare_export: true }) },
        exportPage,
        signal
      );
      if (signal.aborted) return;
      if (!cursor) {
        if (result.export_size === 'over_limit') {
          setNotice('over_limit');
          return;
        }
        expected = result.export_size;
      }
      if (!expected || !result.items.length || records.length + result.items.length > expected) {
        setNotice('changed');
        return;
      }
      for (const item of result.items) {
        const key = item.kind + item.id;
        if (ids.has(key)) {
          setNotice('changed');
          return;
        }
        ids.add(key);
        records.push(item);
      }
      cursor = result.next_cursor;
      if (cursor ? records.length >= expected : records.length !== expected) {
        setNotice('changed');
        return;
      }
      if (cursor) setProgress({ loaded: records.length, total: expected });
    } while (cursor);
    const blob = new Blob([JSON.stringify({ filters: params, tickets: records }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'work-queue.json';
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 30000);
    return `Exported ${records.length.toLocaleString()} ${records.length === 1 ? 'ticket' : 'tickets'}.`;
  }
  let feedback = task.feedback;
  if (task.busy) {
    feedback = (
      <div className="work-export-progress">
        <ExportProgress progress={progress} />
        <Button ref={cancelButton} onClick={cancel}>
          Cancel export
        </Button>
      </div>
    );
  } else if (notice === 'canceled') {
    feedback = (
      <p className={hint} role="status">
        Export canceled. No file saved.
      </p>
    );
  } else if (notice) {
    feedback = (
      <p className="text-sm text-danger" role="alert">
        {notice === 'over_limit'
          ? 'More than 10,000 tickets match. Narrow the filters and try again.'
          : 'The queue changed during export. Refresh and try again.'}
      </p>
    );
  }
  return (
    <>
      <Button
        ref={trigger}
        className="work-download"
        variant="primary"
        busy={task.busy}
        disabled={disabled}
        onClick={start}
      >
        <DownloadSimple size={16} aria-hidden="true" /> Export JSON
      </Button>
      {feedback ? (
        <div className="work-export-note">{feedback}</div>
      ) : (
        <p className={hint + ' inline-flex items-center gap-1.5'}>
          <ArrowDown size={14} aria-hidden="true" />
          Earliest deadline first
        </p>
      )}
    </>
  );
}
