// Answers "is this indicator still active?" from stored events, one host at a time.
import { type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { formatAge, formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { Button, ErrorNotice, Field, INPUT, Text, useApp } from '../ui.js';
import { StatusPill, type Tone } from './parity-ui.js';
import { outside } from './workflow-ui.js';

const STATUSES = ['active', 'unclear', 'watching', 'stopped'] as const;
const VERDICTS = [...STATUSES, 'not_seen', 'no_logs'] as const;

export const iocActivitySchema = z.object({
  checked_at: z.string(),
  verdict: z.enum(VERDICTS),
  hits: z.int(),
  hits_before_added: z.int(),
  hosts_total: z.int(),
  results_total: z.int(),
  results: z.array(
    z.object({
      host: outside.nullable(),
      source_type: z.string(),
      source_name: outside,
      status: z.enum(STATUSES),
      unclear_reason: z.enum(['log_behind', 'clock_ahead']).nullable(),
      hits: z.int(),
      refused: z.int(),
      outbound: z.int(),
      last_seen: z.string(),
      quiet_seconds: z.int(),
      required_quiet_seconds: z.int(),
      host_through: z.string(),
    })
  ),
  logs_searched_total: z.int(),
  logs_behind: z.int(),
  logs_searched: z.array(
    z.object({
      source_type: z.string(),
      source_name: outside,
      last_event_at: z.string(),
      behind: z.boolean(),
    })
  ),
});
export type IocActivity = z.output<typeof iocActivitySchema>;
type Result = IocActivity['results'][number];

const PERIODS = [
  { hours: 24, label: 'Last 24 hours' },
  { hours: 168, label: 'Last 7 days' },
  { hours: 720, label: 'Last 30 days' },
] as const;

const PILLS: Record<IocActivity['verdict'], { label: string; tone: Tone }> = {
  active: { label: 'Still active', tone: 'stop' },
  unclear: { label: "Can't tell", tone: 'warn' },
  watching: { label: 'Quiet, not long enough', tone: 'warn' },
  stopped: { label: 'Stopped', tone: 'go' },
  not_seen: { label: 'Not seen', tone: 'neutral' },
  no_logs: { label: 'No logs to search', tone: 'warn' },
};

const plural = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

export function verdictSentence(activity: IocActivity): string {
  const logs = activity.logs_searched_total;
  switch (activity.verdict) {
    case 'active': {
      const active = activity.results.filter((result) => result.status === 'active');
      const hosts = new Set(active.map((result) => result.host?.text)).size;
      const more =
        active.length === activity.results.length && active.length < activity.results_total;
      return `Still seen on ${more ? 'at least ' : ''}${plural(hosts, 'host')}.`;
    }
    case 'unclear':
      return activity.results.length > 0
        ? 'Some hosts may still use this indicator, but their logs cannot show it.'
        : 'Every log searched has sent nothing for over an hour, so newer activity would not show here.';
    case 'watching':
      return 'No recent activity, but it has been quiet for too short a time to call it stopped.';
    case 'stopped':
      return 'Stopped on every host where it was seen.';
    case 'not_seen':
      return (
        `No matches in the ${logs === 1 ? 'one log' : `${logs} logs`} searched. ` +
        (activity.logs_behind > 0
          ? `${activity.logs_behind} of them sent nothing for over an hour. `
          : '') +
        'Other logs may still hold some.'
      );
    case 'no_logs':
      return 'No log has events stored for this period, so this says nothing about the indicator.';
  }
}

export function resultNote(result: Result): string | null {
  if (result.unclear_reason === 'clock_ahead')
    return 'Some matches are dated in the future. Check the clock on this host.';
  if (result.unclear_reason === 'log_behind')
    return `Nothing recent from this host. Its newest event is from ${formatTime(result.host_through)}, so check that its log still arrives.`;
  if (result.status === 'active' && result.outbound > 0 && result.refused === result.hits)
    return 'Every try was refused, but something on this host is still making them.';
  return null;
}

function ResultRow({ result }: { result: Result }): ReactNode {
  const note = resultNote(result);
  return (
    <li className="flex flex-col gap-1 border-t border-line py-2 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono text-xs text-ink [overflow-wrap:anywhere]">
          {result.host ? <Text value={result.host} /> : 'No host in the log'}
        </span>
        <StatusPill tone={PILLS[result.status].tone} dot>
          {PILLS[result.status].label}
        </StatusPill>
      </div>
      <p className="text-xs text-muted">
        {plural(result.hits, 'event')}
        {result.refused > 0 ? `, ${result.refused.toLocaleString('en-US')} refused` : ''}. Last seen{' '}
        {formatTime(result.last_seen)}.
        {result.status === 'unclear'
          ? null
          : ` Quiet for ${formatAge(result.quiet_seconds)}${
              result.status === 'stopped'
                ? ''
                : `, counts as stopped after ${formatAge(result.required_quiet_seconds)}`
            }.`}
      </p>
      <p className="text-xs text-muted [overflow-wrap:anywhere]">
        Log: <Text value={result.source_name} />
      </p>
      {note ? <p className="text-xs text-ink">{note}</p> : null}
    </li>
  );
}

function Shown({ shown, total, noun }: { shown: number; total: number; noun: string }): ReactNode {
  if (shown >= total) return null;
  return (
    <p className="text-xs text-muted">
      Showing {shown.toLocaleString('en-US')} of {total.toLocaleString('en-US')} {noun}.
    </p>
  );
}

export function IocActivityResult({ activity }: { activity: IocActivity }): ReactNode {
  const pill = PILLS[activity.verdict];
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col items-start gap-2" role="status">
        <StatusPill tone={pill.tone} dot>
          {pill.label}
        </StatusPill>
        <p className="text-sm text-ink">{verdictSentence(activity)}</p>
      </div>
      {activity.hits_before_added > 0 ? (
        <p className="text-xs text-muted">
          {plural(activity.hits_before_added, 'match', 'matches')} happened before this indicator
          was added, so it raised no alert for {activity.hits_before_added === 1 ? 'that' : 'those'}
          .
        </p>
      ) : null}
      {activity.results.length > 0 ? (
        <ul className="ph-no-capture" aria-label="Hosts">
          {activity.results.map((result) => (
            <ResultRow
              key={JSON.stringify([
                result.source_type,
                result.source_name.text,
                result.host?.text ?? null,
              ])}
              result={result}
            />
          ))}
        </ul>
      ) : activity.logs_searched.length > 0 ? (
        <ul className="ph-no-capture text-xs text-muted" aria-label="Logs searched">
          {activity.logs_searched.map((log) => (
            <li
              key={JSON.stringify([log.source_type, log.source_name.text])}
              className="border-t border-line py-2 [overflow-wrap:anywhere]"
            >
              <Text value={log.source_name} />, newest event {formatTime(log.last_event_at)}
              {log.behind ? ' (behind)' : ''}
            </li>
          ))}
        </ul>
      ) : null}
      <Shown shown={activity.results.length} total={activity.results_total} noun="results" />
      {activity.results.length === 0 ? (
        <Shown
          shown={activity.logs_searched.length}
          total={activity.logs_searched_total}
          noun="logs"
        />
      ) : null}
      <p className="text-xs text-muted">Checked {formatTime(activity.checked_at)}.</p>
    </div>
  );
}

export function IocActivityCheck({ id }: { id: string }): ReactNode {
  const { api, account, analytics } = useApp();
  const [hours, setHours] = useState<number>(168);
  const periodId = useId();
  const load = useLoad(
    () => api.call('siem.ioc_activity', { id, hours }, iocActivitySchema),
    `${account.id}:ioc-activity:${id}:${hours}`
  );
  return (
    <div className="flex flex-col gap-3">
      <Field label="Period" htmlFor={periodId}>
        <select
          id={periodId}
          className={INPUT}
          value={hours}
          onChange={(event) => setHours(Number(event.target.value))}
        >
          {PERIODS.map((period) => (
            <option key={period.hours} value={period.hours}>
              {period.label}
            </option>
          ))}
        </select>
      </Field>
      {load.error ? (
        <div className="flex flex-wrap items-center gap-2">
          <ErrorNotice
            code={load.error}
            surface="dialog"
            capability="siem.ioc_activity"
            analytics={analytics}
          />
          <Button onClick={load.reload}>Retry</Button>
        </div>
      ) : load.data ? (
        <IocActivityResult activity={load.data} />
      ) : (
        <p className="text-sm text-muted" role="status">
          Searching stored events...
        </p>
      )}
    </div>
  );
}
