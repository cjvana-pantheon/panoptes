import { useEffect, useRef, useState, type ReactNode } from 'react';
import type { JobState } from '@panoptes/core';
import { jobPageSchema } from '../api.js';
import { JOB_STATES, label } from '../enums.js';
import { formatAge, formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { Button, ErrorNotice, Mark, Pager, ScreenHeader, Text, useApp } from '../ui.js';
import './jobs.css';

const names: Readonly<Record<string, string>> = {
  'detections.evaluate': 'Evaluate activity',
  'detections.rerun': 'Replay a detection',
  'hunts.run': 'Run an activity query',
  'baselines.refresh': 'Refresh identity baselines',
};
const title = (kind: string) => names[kind] ?? 'Activity job';

export function JobsScreen(): ReactNode {
  const { api, analytics } = useApp();
  const [selected, setSelected] = useState<JobState | null>(null);
  const [stack, setStack] = useState<(string | null)[]>([null]);
  const moving = useRef(false);
  const firstJob = useRef<HTMLHeadingElement>(null);
  const refresh = useRef<HTMLButtonElement>(null);
  const cursor = stack.at(-1);
  const input = {
    limit: 25,
    ...(selected ? { state: selected } : {}),
    ...(cursor ? { cursor } : {}),
  };
  const page = useLoad(() => api.call('jobs.list', input, jobPageSchema), JSON.stringify(input));
  // Paging can remove or disable the focused control. A later response must
  // not steal focus if the operator moved to another control while waiting.
  useEffect(() => {
    if (!moving.current || page.loading) return;
    moving.current = false;
    if (document.activeElement !== document.body) return;
    const target = firstJob.current ?? refresh.current;
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: 'start' });
  }, [page.loading]);
  const next = page.data?.next_cursor;
  const waits = page.data?.oldest_queued_seconds ?? [];
  return (
    <div className="jobs-screen flex flex-col gap-5">
      <ScreenHeader title="Jobs">
        <Button
          ref={refresh}
          className="scroll-mt-20"
          busy={page.loading}
          busyLabel="Refreshing..."
          onClick={page.reload}
        >
          Refresh
        </Button>
      </ScreenHeader>
      <p className="max-w-[75ch] text-sm text-muted">
        Follow scheduled activity checks and saved queries. Failed attempts that are eligible for
        retry return to the queue.
      </p>
      {waits.length > 0 ? (
        <section
          aria-label="Oldest due jobs"
          className="rounded-[var(--radius-control)] border border-line bg-surface px-4 py-3"
        >
          <h2 className="text-sm font-semibold">Oldest due jobs</h2>
          <ul className="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-sm">
            {waits.map((wait) => (
              <li key={wait.kind}>
                {title(wait.kind)}{' '}
                <span className="text-muted">waiting {formatAge(wait.seconds)}</span>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      <div role="group" aria-label="Show jobs in state" className="job-states">
        {[null, ...JOB_STATES].map((state) => (
          <Button
            key={state ?? 'all'}
            aria-pressed={selected === state}
            variant={state === selected ? 'primary' : 'secondary'}
            onClick={() => {
              moving.current = false;
              setSelected(state);
              setStack([null]);
            }}
          >
            {state === null ? 'All states' : label(state)}
          </Button>
        ))}
      </div>
      {page.error ? (
        <ErrorNotice
          surface="page"
          capability="jobs.list"
          code={page.error}
          analytics={analytics}
        />
      ) : !page.data || page.loading ? (
        <p role="status" className="text-sm text-muted">
          Loading jobs...
        </p>
      ) : page.data.items.length === 0 ? (
        <p className="text-sm text-muted">
          {selected
            ? 'No ' + label(selected).toLowerCase() + ' jobs.'
            : 'No jobs have been scheduled yet.'}
        </p>
      ) : (
        <ol
          aria-label="Jobs"
          className="divide-y divide-line rounded-[var(--radius-control)] border border-line bg-surface"
        >
          {page.data.items.map((job, index) => (
            <li
              key={job.id}
              className="grid min-w-0 items-start gap-x-4 gap-y-2 px-4 py-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]"
            >
              <div className="min-w-0">
                <h2
                  className="scroll-mt-20 text-sm font-semibold"
                  ref={index === 0 ? firstJob : undefined}
                  tabIndex={index === 0 ? -1 : undefined}
                >
                  {title(job.kind)}
                </h2>
                <p className="mt-0.5 text-xs text-muted">
                  Attempts {job.attempts} of {job.max_attempts}
                </p>
              </div>
              <div className="text-xs text-muted">
                <p>Queued {formatTime(job.created_at)}</p>
                {job.finished_at ? (
                  <p className="mt-0.5">Finished {formatTime(job.finished_at)}</p>
                ) : job.state === 'queued' && job.run_after !== job.created_at ? (
                  <p className="mt-0.5">Eligible after {formatTime(job.run_after)}</p>
                ) : null}
              </div>
              <div>
                <Mark value={job.state} />
              </div>
              {job.error ? (
                <p className="ph-no-capture text-xs text-danger [overflow-wrap:anywhere] sm:col-span-3">
                  <Text value={job.error} />
                </p>
              ) : null}
            </li>
          ))}
        </ol>
      )}
      <Pager
        canPrevious={stack.length > 1}
        canNext={Boolean(next)}
        busy={page.loading}
        onPrevious={() => {
          if (stack.length <= 1) return;
          moving.current = true;
          setStack(stack.slice(0, -1));
        }}
        onNext={() => {
          if (!next) return;
          moving.current = true;
          setStack([...stack, next]);
        }}
      />
    </div>
  );
}
