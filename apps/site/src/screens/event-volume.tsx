import { useId, useState, type KeyboardEvent, type PointerEvent } from 'react';
import { ArrowCounterClockwise, MagnifyingGlassPlus } from '@phosphor-icons/react';
import { z } from 'zod';
import { formatTime, formatWindow, localInputValue, isoFromLocal } from '../format.js';
import { useLoad } from '../load.js';
import { Button, useApp } from '../ui.js';

const amount = z.int().nonnegative();
const slice = z.object({
  since: z.iso.datetime(),
  until: z.iso.datetime(),
  success: amount,
  failure: amount,
  denied: amount,
});
const volume = z.object({ items: z.array(slice).max(36) });
type Slice = z.output<typeof slice>;
type Window = { since: string; until: string };
interface Controls {
  disabled: boolean;
  change: (range: Window) => void;
  undo: (() => void) | null;
}
const keys = ['success', 'failure', 'denied'] as const;
const names = { success: 'Successful', failure: 'Failed', denied: 'Denied' };
const total = (row: Slice) => row.success + row.failure + row.denied;

export function eventWindow({ since, until }: Window): Window | null {
  // datetime-local cannot express the second occurrence of a minute
  // after a fall clock change. Refuse a lossy selection.
  const local = {
    since: localInputValue(new Date(since)),
    until: localInputValue(new Date(until)),
  };
  if (isoFromLocal(local.since) !== since || isoFromLocal(local.until) !== until) return null;
  return local;
}
const offsetTime = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  month: 'short',
  day: 'numeric',
  hour: 'numeric',
  minute: '2-digit',
  timeZoneName: 'shortOffset',
});
function labelInterval(point: Slice) {
  const start = new Date(point.since);
  const end = new Date(point.until);
  if (start.getTimezoneOffset() !== end.getTimezoneOffset() || !eventWindow(point)) {
    return offsetTime.format(start) + ' to ' + offsetTime.format(end);
  }
  return formatWindow(point.since, point.until);
}

function valueText(point: Slice) {
  return (
    labelInterval(point) +
    ', ' +
    keys.map((k) => point[k].toLocaleString() + ' ' + names[k].toLowerCase()).join(', ')
  );
}
function Chart({ points, disabled, change }: Controls & { points: Slice[] }) {
  const [selection, choose] = useState<number | null>(null);
  const count = points.length;
  const hintId = useId();
  const high = Math.max(...points.map(total));
  const sum = points.reduce((n, point) => n + total(point), 0);
  const index = selection ?? points.findLastIndex((p) => total(p) === high);
  const at = points[index];
  const first = points.at(0);
  const last = points.at(-1);
  if (!at || !first || !last || !high) return null;
  const step = 720 / count;
  const width = Math.min(30, step * 0.7);
  const local = eventWindow(at);
  const keyboard = (event: KeyboardEvent) => {
    let next = index;
    switch (event.key) {
      case 'Home':
        next = 0;
        break;
      case 'End':
        next = count - 1;
        break;
      case 'ArrowLeft':
      case 'ArrowDown':
        next--;
        break;
      case 'ArrowRight':
      case 'ArrowUp':
        next++;
        break;
      case 'Escape':
        choose(null);
        return;
      default:
        return;
    }
    event.preventDefault();
    choose(Math.max(0, Math.min(count - 1, next)));
  };
  const pointAt = (event: PointerEvent<HTMLDivElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    choose(
      Math.max(
        0,
        Math.min(count - 1, Math.floor((count * (event.clientX - rect.left)) / rect.width))
      )
    );
  };
  return (
    <section aria-label="Event volume" className="volume">
      <div className="volume-totals">
        <h2>{sum === 1 ? 'Matching event' : 'Matching events'}</h2>
        <strong>{sum.toLocaleString()}</strong>
        <dl>
          {keys.map((k) => (
            <div key={k} data-outcome={k}>
              <dt>{names[k]}</dt>
              <dd>{points.reduce((n, r) => n + r[k], 0).toLocaleString()}</dd>
            </div>
          ))}
        </dl>
      </div>
      <div className="volume-histogram">
        <div className="volume-header">
          <div>
            <strong>{selection === null ? 'Busiest interval' : 'Selected interval'}</strong>
            <span>{labelInterval(at)}</span>
          </div>
          <Button
            onClick={() => {
              if (local) change(local);
            }}
            disabled={disabled || !local || count <= 1}
          >
            <MagnifyingGlassPlus aria-hidden size={15} />
            Filter interval
          </Button>
        </div>
        <div className="volume-chart">
          <div className="volume-scale" aria-hidden="true">
            <span>{high.toLocaleString()}</span>
            <span>0</span>
          </div>
          <div
            className="volume-bars"
            tabIndex={0}
            role="slider"
            aria-label="Event interval"
            aria-describedby={hintId}
            aria-valuemin={1}
            aria-valuemax={count}
            aria-valuenow={index + 1}
            aria-valuetext={valueText(at)}
            onKeyDown={keyboard}
            onPointerDown={(e) => {
              if (e.pointerType === 'mouse' && e.button !== 0) return;
              e.currentTarget.focus({ preventScroll: true });
              pointAt(e);
            }}
            onPointerMove={(e) => {
              if (e.buttons && e.pointerType === 'mouse') pointAt(e);
            }}
          >
            <svg
              aria-hidden="true"
              width="100%"
              height="103"
              viewBox="0 0 720 108"
              preserveAspectRatio="none"
            >
              {[5, 38, 71, 104].map((y) => (
                <path
                  key={y}
                  d={'M0 ' + y + 'H720'}
                  stroke="var(--line)"
                  strokeDasharray={y === 104 ? 'none' : '3 5'}
                  vectorEffect="non-scaling-stroke"
                />
              ))}
              {points.map((p, i) => {
                const center = step * (i + 0.5);
                let top = 104;
                return (
                  <g key={p.since} data-pick={i === index}>
                    {i === index ? (
                      <rect
                        x={center - step / 2 + 1}
                        y={1}
                        width={step - 2}
                        height={106}
                        rx={4}
                        fill="var(--accent-soft)"
                      />
                    ) : null}
                    {keys.map((k) => {
                      const h = (99 * p[k]) / high;
                      top -= h;
                      return h > 0 ? (
                        <rect
                          key={k}
                          data-outcome={k}
                          x={center - width / 2}
                          y={Math.min(103, top)}
                          width={width}
                          height={Math.max(1, h)}
                          rx={Math.min(2, h / 2)}
                        />
                      ) : null;
                    })}
                    {i === index && total(p) === 0 ? (
                      <path
                        d={'M' + (center - width / 2) + ' 103h' + width}
                        stroke="var(--accent)"
                        strokeWidth={2}
                      />
                    ) : null}
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
        <div className="volume-axis">
          <time dateTime={first.since}>{formatTime(first.since)}</time>
          <time dateTime={last.until}>{formatTime(last.until)}</time>
        </div>
        <div className="volume-readout">
          <strong>
            {total(at).toLocaleString()} {total(at) === 1 ? 'event' : 'events'}
          </strong>
          {keys.map((k) => (
            <span key={k} data-outcome={k}>
              {at[k].toLocaleString()} {names[k].toLowerCase()}
            </span>
          ))}
        </div>
        <p id={hintId} className="volume-hint">
          {count === 1
            ? 'All matches fall in one interval.'
            : 'Select a bar or use the arrow keys. Escape returns to the busiest interval.'}
        </p>
        <details className="volume-data">
          <summary>View interval totals</summary>
          <table>
            <caption>
              All matching events by local time. The end of each interval is excluded. The last
              interval can be shorter.
            </caption>
            <thead>
              <tr>
                <th scope="col">Interval</th>
                {keys.map((k) => (
                  <th key={k} scope="col">
                    {names[k]}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {points.map((p) => (
                <tr key={p.since}>
                  <th scope="row">{labelInterval(p)}</th>
                  {keys.map((k) => (
                    <td key={k}>
                      <span aria-hidden="true">{names[k]}</span>
                      {p[k].toLocaleString()}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </details>
        {!local ? (
          <p className="mt-1 text-xs text-muted">
            These clock times overlap or include seconds. Use the date fields to choose a different
            interval.
          </p>
        ) : null}
      </div>
    </section>
  );
}
export function EventVolume({ input, ...controls }: Controls & { input: Record<string, unknown> }) {
  const { api } = useApp();
  const data = useLoad(() => api.call('events.volume', input, volume), JSON.stringify(input));
  return (
    // Always one element, so the search form below keeps its place when there is nothing to chart.
    <div className="flex min-w-0 flex-col gap-4 empty:hidden">
      {data.error ? (
        <div className="volume-error" role="alert">
          Event totals are unavailable.<Button onClick={data.reload}>Retry totals</Button>
        </div>
      ) : data.loading ? (
        <p role="status" className="text-sm text-muted">
          Counting events...
        </p>
      ) : data.data?.items.length ? (
        <Chart {...controls} points={data.data.items} />
      ) : null}
      {controls.undo ? (
        <Button disabled={controls.disabled} className="self-start" onClick={controls.undo}>
          <ArrowCounterClockwise aria-hidden size={15} />
          Restore previous dates
        </Button>
      ) : null}
    </div>
  );
}
